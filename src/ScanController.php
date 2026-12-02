<?php
/**
 * Scan controller of the malware scanner.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine;

use ReportedIP\Scanner\Engine\Contracts\VerdictProviderInterface;
use ReportedIP\Scanner\Engine\Contracts\VerifierInterface;
use ReportedIP\Scanner\Engine\Database\DbWhitelistManager;
use ReportedIP\Scanner\Engine\Findings\FindingShape;
use ReportedIP\Scanner\Engine\Scanner\FileEnumerator;
use ReportedIP\Scanner\Engine\Verification\NullVerdictProvider;
use ReportedIP\Scanner\Engine\Verification\NullVerifier;

/**
 * State machine for the resumable chunk scanning. File and database scans run in small time budgets (default 10 s) over
 * several WP-Cron chunks instead of blocking an admin or cron request for minutes. The controller owns the scan state
 * (ScanState), advances the phases within the chunk budget, chains chunks through wp_schedule_single_event() and
 * finalizes the result exactly in the frozen widget data contract.
 *
 * - File phases: enumerating -> scanning -> verifying -> finalizing
 * - DB phases: posts -> options -> users -> crons -> verifying -> finalizing
 */
class ScanController {

	/**
	 * Time budget per chunk in seconds (filterable through reportedip_scanner_chunk_budget).
	 */
	public const CHUNK_TIME_BUDGET = 10;

	/**
	 * Chunk events per scan kind. Host event keys, resolved through HostInterface::hookName().
	 */
	public const CHUNK_HOOKS = array(
		ScanState::KIND_FILE => 'scan_chunk',
		ScanState::KIND_DB   => 'db_scan_chunk',
	);

	/**
	 * Chunks in a row that may end without saving before the scan is closed as timeout.
	 */
	private const MAX_DEAD_CHUNKS = 3;

	/**
	 * At most 5 checksum HTTP calls per verifying chunk.
	 */
	private const MAX_CHECKSUM_FETCHES_PER_CHUNK = 5;

	/**
	 * At most this many flagged plugins and themes are queued for checksums per scan, the most affected first; core is
	 * always fetched. A theme gets a request only from the theme provider of the host. The files of the others stay
	 * unverified; their checksums come with a later scan, after these are cached.
	 */
	public const MAX_VERIFY_SLUGS_PER_SCAN = 30;

	/**
	 * Keyset batch sizes and the category cap.
	 */
	private const DB_POSTS_BATCH   = 200;
	private const DB_OPTIONS_BATCH = 500;
	private const DB_CATEGORY_CAP  = 500;

	/**
	 * @var \ReportedIP\Scanner\Engine\Scanner\ScannerEngine Scanner engine (per-file logic and persistence)
	 */
	private $scannerEngine;

	/**
	 * @var \ReportedIP\Scanner\Engine\Database\DatabaseScanner DB scanner (per-row logic and persistence)
	 */
	private $databaseScanner;

	/**
	 * @var \ReportedIP\Scanner\Engine\Whitelist\WhitelistManager|null Whitelist and checksum management
	 */
	private $whitelistManager;

	/**
	 * @var ScanState State persistence
	 */
	private $scanState;

	/**
	 * @var FileEnumerator File enumeration (queue building)
	 */
	private $fileEnumerator;

	/**
	 * @var callable|null Callback after finalization: fn(string $kind, array $result)
	 */
	private $finalizeCallback;

	/**
	 * @var array<string, mixed>|null Last finalized result (for the inline completion of start())
	 */
	private $lastFinalResult;

	/**
	 * @var float Start time of the running chunk (for the elapsed bookkeeping)
	 */
	private $chunkStartedAt = 0.0;

	/**
	 * @var array<int, string>|null File queue cache for the running chunk
	 */
	private $queueCache;

	/**
	 * @var bool Whether the chunk before this one died: then the state is saved before each file, so a file that kills the
	 *           chunk again is known and skipped by the next chunk.
	 */
	private $carefulChunk = false;

	/**
	 * @var int Checksum HTTP calls already made in the running chunk
	 */
	private $checksumFetchesThisChunk = 0;

	/**
	 * @var string Trigger of the scan being finalized ('cron'|'manual')
	 */
	private $finalizingTrigger = 'cron';

	/**
	 * @var VerifierInterface Lookup and verification of findings, NullVerifier when the host passes none.
	 */
	private $verifier;

	/**
	 * @var bool Whether the hashes of uncovered files are collected for the verdict lookup; only a real verdict provider
	 *           reads them.
	 */
	private $collectLookupHashes;

	/**
	 * Constructor.
	 *
	 * @param \ReportedIP\Scanner\Engine\Scanner\ScannerEngine       $scannerEngine    Scanner-Engine.
	 * @param \ReportedIP\Scanner\Engine\Database\DatabaseScanner    $databaseScanner  DB-Scanner.
	 * @param \ReportedIP\Scanner\Engine\Whitelist\WhitelistManager|null $whitelistManager Whitelist-Manager.
	 * @param ScanState|null                                                $scanState        State persistence.
	 * @param FileEnumerator|null                                           $fileEnumerator   File enumeration.
	 * @param VerifierInterface|null                                       $verifier         Verifier, NullVerifier when null.
	 * @param VerdictProviderInterface|null                                $verdicts         Verdict provider, forwarded to the whitelist manager when both are given.
	 */
	public function __construct(
		$scannerEngine,
		$databaseScanner,
		$whitelistManager = null,
		?ScanState $scanState = null,
		?FileEnumerator $fileEnumerator = null,
		?VerifierInterface $verifier = null,
		?VerdictProviderInterface $verdicts = null
	) {
		$this->scannerEngine    = $scannerEngine;
		$this->databaseScanner  = $databaseScanner;
		$this->whitelistManager = $whitelistManager;
		$this->scanState        = $scanState ?? new ScanState();
		$this->fileEnumerator   = $fileEnumerator ?? new FileEnumerator();
		$this->verifier         = $verifier ?? new NullVerifier();

		$this->collectLookupHashes = $verdicts !== null && ! $verdicts instanceof NullVerdictProvider;
		if ( $verdicts !== null && $whitelistManager !== null && method_exists( $whitelistManager, 'set_verdict_cache' ) ) {
			$whitelistManager->set_verdict_cache( $verdicts );
		}
		$this->finalizeCallback = null;
		$this->lastFinalResult  = null;
		$this->queueCache       = null;
	}

	/**
	 * Is the detection data present that a meaningful scan needs?
	 *
	 * Since the whitelists no longer ship inside the plugin package but come exclusively through the central service, a
	 * freshly set up installation cannot suppress false alarms before the first sync. A scan in this state would report
	 * harmless files in bulk and alarm the customer, which is worse than not scanning at all. The state is temporary: the
	 * sync runs daily through cron.
	 *
	 * The verifier decides; without one the NullVerifier never blocks. Its readiness message lands in the host log, and the
	 * host shows it to the operator when start() refused.
	 *
	 * @return bool
	 */
	private function hasDetectionData(): bool {
		if ( $this->verifier->isReady() ) {
			return true;
		}

		\ReportedIP\Scanner\Engine\Runtime::host()->log(
			'Malware scanner: scan suspended: ' . $this->verifier->readinessMessage()
		);

		return false;
	}

	/**
	 * Sets the callback for the post finalization (host: API report and mails).
	 *
	 * @param callable $callback fn(string $kind, array $result): void
	 * @return void
	 */
	public function setFinalizeCallback( callable $callback ): void {
		$this->finalizeCallback = $callback;
	}

	/**
	 * Returns the current state of a scan kind (for status endpoints).
	 *
	 * @param string $kind Scan-Art (file|db).
	 * @return array<string, mixed>|null
	 */
	public function getState( string $kind ): ?array {
		return $this->scanState->loadState( $kind );
	}

	/**
	 * Gives access to the state persistence (for the host and status endpoints).
	 *
	 * @return ScanState
	 */
	public function getScanState(): ScanState {
		return $this->scanState;
	}

	/**
	 * Returns the verifier that decides whether a scan may start.
	 *
	 * @return VerifierInterface
	 */
	public function getVerifier(): VerifierInterface {
		return $this->verifier;
	}

	/**
	 * Returns the whitelist manager passed to the constructor, null when there is none.
	 *
	 * @return \ReportedIP\Scanner\Engine\Whitelist\WhitelistManager|null
	 */
	public function getWhitelistManager(): ?object {
		return $this->whitelistManager;
	}

	/**
	 * Returns the database whitelist manager of the database scanner, null when there is no scanner or it has none.
	 *
	 * @return DbWhitelistManager|null
	 */
	public function getDbWhitelistManager(): ?DbWhitelistManager {
		if ( ! is_object( $this->databaseScanner ) || ! method_exists( $this->databaseScanner, 'get_whitelist_manager' ) ) {
			return null;
		}

		$manager = $this->databaseScanner->get_whitelist_manager();

		return $manager instanceof DbWhitelistManager ? $manager : null;
	}

	/**
	 * Result finalized by the latest start() or runChunk() call of this instance, null when that call finished no scan.
	 *
	 * @return array<string, mixed>|null
	 */
	public function getLastFinalResult(): ?array {
		return $this->lastFinalResult;
	}

	/**
	 * Last persisted result of a scan kind, null when there is none.
	 *
	 * @param string $kind Scan kind (file|db).
	 * @return array<string, mixed>|null
	 */
	public function getStoredResult( string $kind ): ?array {
		if ( $kind === ScanState::KIND_FILE ) {
			$result = is_object( $this->scannerEngine ) && method_exists( $this->scannerEngine, 'get_last_scan_results' )
				? $this->scannerEngine->get_last_scan_results()
				: null;
		} else {
			$result = is_object( $this->databaseScanner ) && method_exists( $this->databaseScanner, 'get_last_db_scan_results' )
				? $this->databaseScanner->get_last_db_scan_results()
				: null;
		}

		return is_array( $result ) ? $result : null;
	}

	/**
	 * Whether another process holds the chunk lock of a scan kind right now.
	 *
	 * @param string $kind Scan kind (file|db).
	 * @return bool
	 */
	public function isLocked( string $kind ): bool {
		$lock = self::acquireLock( $this->scanState, $kind );
		self::releaseLock( $lock );

		return $lock === false;
	}

	/**
	 * Drops a running or orphaned scan: keeps its partial result like a stale finalization, then deletes state, queue and
	 * lock file. A chunk that is still running in another process can write its state back afterwards.
	 *
	 * @param string $kind Scan kind (file|db).
	 * @return void
	 */
	public function abort( string $kind ): void {
		$this->finalizeStale( $kind );
		$this->scanState->deleteState( $kind );

		$lockFile = $this->scanState->lockFilePath( $kind );
		if ( $lockFile !== '' && file_exists( $lockFile ) ) {
			@unlink( $lockFile );
		}
	}

	/**
	 * Whether this site is a sub site that leaves the scheduled file scan to the main site of its network. A host whose
	 * plugin is not active on the main site turns it off with the filter reportedip_scanner_network_owns_file_scan, so
	 * the sub site scans the files on schedule itself.
	 *
	 * @since 1.0.9
	 *
	 * @return bool
	 */
	public static function defersFileScan(): bool {
		return is_multisite() && ! is_main_site() && (bool) apply_filters( 'reportedip_scanner_network_owns_file_scan', true );
	}

	/**
	 * Starts a new scan and runs the first chunk inline.
	 *
	 * Refuses to start when a fresh state already exists (a scan is running); an orphaned state is stale-finalized first.
	 *
	 * @param string               $kind    Scan-Art (file|db).
	 * @param string               $trigger Trigger ('cron'|'manual').
	 * @param array<string, mixed> $options Scan options (from the settings).
	 * @return array<string, mixed>|null Final result when the scan finished in the first chunk; otherwise null (keeps
	 *                                   running).
	 */
	public function start( string $kind, string $trigger, array $options = array() ): ?array {
		/**
		 * One file scan per network: the sites share the file tree and the ledger, so only the main site scans it on
		 * schedule. A sub site drops its own file scan schedule the first time it fires; a manual scan still runs there.
		 */
		if ( $kind === ScanState::KIND_FILE && $trigger === 'cron' && self::defersFileScan() ) {
			wp_unschedule_hook( Runtime::host()->hookName( 'scan' ) );
			return null;
		}

		if ( ! $this->hasDetectionData() ) {
			$this->invalidateLastResult( $kind );
			return null;
		}

		$existing = $this->scanState->loadState( $kind );
		if ( $existing !== null ) {
			if ( ! $this->scanState->isStale( $existing ) ) {
				/** A fresh scan is already running: do not start a second one. */
				return null;
			}
			$this->finalizeStale( $kind );
		}

		if ( $kind === ScanState::KIND_FILE ) {
			$scanId  = 'scan_' . date( 'Y_m_d_His' ) . '_' . wp_generate_password( 8, false );
			$options = array_merge(
				array(
					'scan_uploads'   => Settings::get( 'scan_uploads' ),
					'sensitivity'    => Settings::get( 'sensitivity' ),
					'excluded_paths' => Settings::get( 'excluded_paths' ),
					'max_file_size'  => 5 * 1024 * 1024,
				),
				$options
			);
			$state   = $this->scanState->createFileState( $scanId, $trigger, $options );
		} else {
			$scanId  = 'db_scan_' . time() . '_' . wp_generate_password( 8, false );
			$options = array_merge(
				array(
					'sensitivity'         => Settings::get( 'sensitivity' ),
					'check_posts'         => true,
					'check_options'       => true,
					'check_users'         => true,
					'check_crons'         => true,
					'user_days_threshold' => 30,
				),
				$options
			);
			$state   = $this->scanState->createDbState( $scanId, $trigger, $options );
		}

		$this->scanState->saveState( $kind, $state );
		$this->runChunk( $kind, $scanId );

		return $this->lastFinalResult;
	}

	/**
	 * Runs one chunk (cron handler and poll kicker).
	 *
	 * Refuses to run for a foreign scan_id. Concurrency (poll versus cron chunk) is secured by a file based flock lock,
	 * deliberately NOT by a transient: the Redis object cache does not reliably release a lock transient across requests, so
	 * the scan hung per chunk request until the TTL expired. A flock bypasses the cache and is released by the OS when the
	 * process ends (also on FPM timeout or fatal error).
	 *
	 * @param string $kind   Scan-Art (file|db).
	 * @param string $scanId Expected scan ID (ownership check).
	 * @return void
	 */
	public function runChunk( string $kind, string $scanId ): void {
		$this->lastFinalResult          = null;
		$this->queueCache               = null;
		$this->checksumFetchesThisChunk = 0;

		/** The state is read under the lock: read before it, it can be the stale copy of a chunk that just finished. */
		$lock = self::acquireLock( $this->scanState, $kind );
		if ( $lock === false ) {
			/** Another chunk holds the lock: secure the follow-up chunk of an owned scan through cron. */
			$held = $this->scanState->loadState( $kind );
			if ( $held !== null && $held['scan_id'] === $scanId && ScanState::ownedByCurrentSite( $held ) ) {
				$this->scheduleNextChunk( $kind, $scanId );
			}
			return;
		}

		try {
			$state = $this->scanState->loadState( $kind );
			if ( $state === null || (string) ( $state['scan_id'] ?? '' ) !== $scanId || ! ScanState::ownedByCurrentSite( $state ) ) {
				return;
			}

			/**
			 * A chunk killed by the host (wall clock, memory, a foreign fatal) saves nothing. Its successor is planned before the
			 * work, and after MAX_DEAD_CHUNKS such deaths in a row the scan ends as timeout instead of retrying for ever.
			 */
			$started            = $this->scanState->markChunkStarted( $kind, $scanId );
			$this->carefulChunk = $started > 1;
			if ( $started > self::MAX_DEAD_CHUNKS ) {
				Runtime::host()->log( 'Malware scanner: ' . $kind . ' scan ' . $scanId . ' ended as timeout, its last ' . self::MAX_DEAD_CHUNKS . ' chunks died.', 'warning' );
				if ( $kind === ScanState::KIND_FILE ) {
					$this->finalizeFileScan( $state, true, false );
				} else {
					$this->finalizeDbScan( $state, true, false );
				}
				return;
			}
			$this->scheduleNextChunk( $kind, $scanId );

			$budget               = (int) apply_filters( 'reportedip_scanner_chunk_budget', self::CHUNK_TIME_BUDGET );
			$this->chunkStartedAt = microtime( true );
			$deadline             = $this->chunkStartedAt + max( 0, $budget );

			$state['chunks_run'] = isset( $state['chunks_run'] ) ? ( (int) $state['chunks_run'] ) + 1 : 1;

			if ( $kind === ScanState::KIND_FILE ) {
				$state = $this->processFileChunk( $state, $deadline );
			} else {
				$state = $this->processDbChunk( $state, $deadline );
			}

			if ( $state !== null ) {
				$state['elapsed'] = $this->currentElapsed( $state );
				$this->scanState->saveState( $kind, $state );
			}
		} finally {
			self::releaseLock( $lock );
		}
	}

	/**
	 * Acquires the chunk lock through a flock file.
	 *
	 * @param ScanState $scanState State persistence.
	 * @param string    $kind      Scan-Art (file|db).
	 * @return resource|false|null File handle on success (lock held);
	 *                             false when another chunk holds the lock;
	 *                             null when no lock was possible, the caller then
	 *                             scans on without a lock (progress before perfect
	 *                             serialization; scan_id plus saveState mitigate races).
	 */
	private static function acquireLock( ScanState $scanState, string $kind ) {
		$lockFile = $scanState->lockFilePath( $kind );
		if ( $lockFile === '' ) {
			return null;
		}

		$handle = @fopen( $lockFile, 'c' );
		if ( $handle === false ) {
			return null;
		}

		if ( ! flock( $handle, LOCK_EX | LOCK_NB ) ) {
			fclose( $handle );
			return false;
		}

		return $handle;
	}

	/**
	 * Releases the chunk lock (release the flock and close the handle). Null and false safe.
	 *
	 * @param resource|false|null $handle Handle from acquireLock().
	 * @return void
	 */
	private static function releaseLock( $handle ): void {
		if ( is_resource( $handle ) ) {
			flock( $handle, LOCK_UN );
			fclose( $handle );
		}
	}

	/**
	 * Plans the next chunk of a running scan whose chunk event got lost (WP-Cron writers that overwrite the cron option drop
	 * single events). A host calls it on an admin or cron request. Skips a scan whose event exists and one whose chunk holds
	 * the lock (that chunk plans its own successor); the check repeats under the lock, so two requests plan one event. It
	 * only plans, the chunk itself runs through WP-Cron as usual.
	 *
	 * @since 1.0.7
	 *
	 * @param ScanState|null $scanState State persistence, the default store when null.
	 * @return array<int, string> Scan kinds planned again.
	 */
	public static function resumeLostChunks( ?ScanState $scanState = null ): array {
		$scanState = $scanState ?? new ScanState();
		$resumed   = array();
		foreach ( self::CHUNK_HOOKS as $kind => $event ) {
			$state = $scanState->loadState( $kind );
			if ( $state === null || ! ScanState::ownedByCurrentSite( $state ) ) {
				continue;
			}

			$lock = self::acquireLock( $scanState, $kind );
			if ( $lock === false ) {
				continue;
			}
			try {
				/** Read again under the lock: the chunk that held it may have finished the scan or planned its successor. */
				$hook = Runtime::host()->hookName( $event );
				$args = array( (string) ( $scanState->loadState( $kind )['scan_id'] ?? '' ) );
				if ( $args[0] !== '' && ! wp_next_scheduled( $hook, $args ) ) {
					wp_schedule_single_event( time() + 60, $hook, $args );
					$resumed[] = $kind;
				}
			} finally {
				self::releaseLock( $lock );
			}
		}

		return $resumed;
	}

	/**
	 * Finalizes an orphaned state: persists a partial result with status=timeout and deletes the state (no afterFinalize: no
	 * mails or API reports are triggered for an incomplete result).
	 *
	 * @param string $kind Scan-Art (file|db).
	 * @return void
	 */
	public function finalizeStale( string $kind ): void {
		$state = $this->scanState->loadState( $kind );
		if ( $state === null ) {
			return;
		}

		if ( $kind === ScanState::KIND_FILE ) {
			$this->finalizeFileScan( $state, true, false );
		} else {
			$this->finalizeDbScan( $state, true, false );
		}
	}

	/**
	 * Delegates to the injected verifier; the CloudVerifier works as follows.
	 *
	 * Batch verification: exactly ONE verify-batch call with all candidates of the scan; the verdicts are fed back into the
	 * state.
	 *
	 * File scan: unverified suspicious_files as hash items; 'approved' => the finding drops out and the hash moves to the
	 * user whitelist (legacy semantics of query_api_for_hash), 'rejected' => severity floor high. DB scan: findings with a
	 * content_fingerprint; 'approved' => the finding drops out and the fingerprint goes to the local approved store,
	 * 'rejected' => severity floor high. pending and unknown stay unchanged; remaining entries additively receive
	 * verify_status.
	 *
	 * @param array<string, mixed> $state State.
	 * @return array<string, mixed> Advanced state.
	 */
	protected function verifyFindings( array $state ): array {
		$kind = isset( $state['kind'] ) ? (string) $state['kind'] : ScanState::KIND_FILE;

		if ( $kind === ScanState::KIND_FILE ) {
			return $this->verifier->verifyFileFindings( $state );
		}

		return $this->verifier->verifyDbFindings( $state );
	}

	/**
	 * Post finalization hook.
	 *
	 * Runs what the host does after a scan (V2 API report plus high/critical mails), wired through the finalize callback of
	 * the host.
	 *
	 * @param string               $kind   Scan-Art (file|db).
	 * @param array<string, mixed> $result Final scan result.
	 * @return void
	 */
	protected function afterFinalize( string $kind, array $result ): void {
		if ( $this->finalizeCallback !== null ) {
			call_user_func( $this->finalizeCallback, $kind, $result, $this->finalizingTrigger );
		}
	}

	/**
	 * Scan time elapsed so far including the running chunk.
	 *
	 * @param array<string, mixed> $state State.
	 * @return float Seconds.
	 */
	private function currentElapsed( array $state ): float {
		$elapsed = isset( $state['elapsed'] ) ? (float) $state['elapsed'] : 0.0;
		if ( $this->chunkStartedAt > 0 ) {
			$elapsed += microtime( true ) - $this->chunkStartedAt;
		}

		return $elapsed;
	}

	/**
	 * Schedules the follow-up chunk in 60 seconds through WP-Cron.
	 *
	 * Applies to cron AND manual scans: for a manual scan the browser polling (status endpoint) mainly drives the chunks,
	 * but the cron event is the fallback so the scan also finishes with a closed tab. The per-chunk lock (including the
	 * release in the shutdown handler) safely serializes the poll chunk and the cron chunk: the second one is a no-op.
	 *
	 * @param string $kind   Scan-Art (file|db).
	 * @param string $scanId Scan ID (event argument, secures ownership).
	 * @return void
	 */
	private function scheduleNextChunk( string $kind, string $scanId ): void {
		$event = self::CHUNK_HOOKS[ $kind ] ?? '';
		if ( $event === '' ) {
			return;
		}
		$hook = Runtime::host()->hookName( $event );

		if ( ! wp_next_scheduled( $hook, array( $scanId ) ) ) {
			wp_schedule_single_event( time() + 60, $hook, array( $scanId ) );
		}
	}

	/**
	 * Removes the successor chunk event a finished scan planned before its last chunk ran.
	 *
	 * @param string $kind   Scan-Art (file|db).
	 * @param string $scanId Scan ID (event argument).
	 * @return void
	 */
	private function unscheduleNextChunk( string $kind, string $scanId ): void {
		$event = self::CHUNK_HOOKS[ $kind ] ?? '';
		if ( $event !== '' && $scanId !== '' ) {
			wp_clear_scheduled_hook( Runtime::host()->hookName( $event ), array( $scanId ) );
		}
	}

	/**
	 * Processes a file chunk: advances the phases until the budget is used up or the scan is finalized.
	 *
	 * @param array<string, mixed> $state    State.
	 * @param float                $deadline Chunk deadline (microtime).
	 * @return array<string, mixed>|null Advanced state, or null (finalized).
	 */
	private function processFileChunk( array $state, float $deadline ): ?array {
		do {
			switch ( $state['phase'] ) {
				case 'enumerating':
					$state = $this->runFileEnumeration( $state );
					break;

				case 'scanning':
					$state = $this->runFileScanning( $state, $deadline );
					break;

				case 'verifying':
					$state = $this->runFileVerifying( $state, $deadline );
					if ( $state['phase'] === 'verifying' && $this->checksumFetchesThisChunk >= self::MAX_CHECKSUM_FETCHES_PER_CHUNK ) {
						/**
						 * HTTP budget of this chunk used up: hand the chunk over, the next chunk continues the verifying phase.
						 */
						return $state;
					}
					break;

				case 'finalizing':
					$this->finalizeFileScan( $state, false, true );
					return null;

				default:
					/** Unknown phase (corrupt state): finalize defensively as a timeout instead of running on forever. */
					$this->finalizeFileScan( $state, true, false );
					return null;
			}
		} while ( microtime( true ) < $deadline );

		return $state;
	}

	/**
	 * Phase enumerating: builds and persists the file queue.
	 *
	 * @param array<string, mixed> $state State.
	 * @return array<string, mixed> State (phase: scanning).
	 */
	private function runFileEnumeration( array $state ): array {
		$options = is_array( $state['options'] ) ? $state['options'] : array();

		$paths = $this->fileEnumerator->get_default_scan_paths();
		if ( ! empty( $options['scan_uploads'] ) ) {
			$uploadDir = wp_upload_dir();
			if ( ! empty( $uploadDir['basedir'] ) ) {
				$paths[] = $uploadDir['basedir'];
			}
		}

		$enumeration = $this->fileEnumerator->enumerate( $paths, $options );

		$this->scanState->saveQueue( $enumeration['files'] );
		$this->queueCache = $enumeration['files'];

		$state['total_files']    = count( $enumeration['files'] );
		$state['scan_paths']     = $enumeration['scan_paths'];
		$state['excluded_paths'] = $enumeration['excluded_paths'];
		$state['cursor']         = 0;
		$state['phase']          = 'scanning';

		return $state;
	}

	/**
	 * Phase scanning: checks files from the cursor on without any HTTP (checksum fetching is disabled, cache misses land in
	 * checksum_slugs_pending). At least one file is processed per call (guaranteed progress).
	 *
	 * @param array<string, mixed> $state    State.
	 * @param float                $deadline Chunk deadline (microtime).
	 * @return array<string, mixed> Advanced state.
	 */
	private function runFileScanning( array $state, float $deadline ): array {
		if ( $this->queueCache === null ) {
			$this->queueCache = $this->scanState->loadQueue();
		}
		$queue = $this->queueCache;

		$options     = is_array( $state['options'] ) ? $state['options'] : array();
		$maxFileSize = isset( $options['max_file_size'] ) ? (int) $options['max_file_size'] : 5 * 1024 * 1024;

		$cursor = isset( $state['cursor'] ) ? (int) $state['cursor'] : 0;
		$total  = count( $queue );

		if ( $this->whitelistManager !== null ) {
			$this->whitelistManager->set_checksum_fetching( false );
		}

		try {
			while ( $cursor < $total ) {
				$file = $queue[ $cursor ];
				if ( ( $state['pending_file'] ?? null ) === $cursor ) {
					/** The chunk before died on this file: skip it with a finding instead of dying on it again. */
					unset( $state['pending_file'] );
					++$cursor;
					$state['suspicious_files'][] = FindingShape::unscannedFile( (string) $file );
					Runtime::host()->log( 'Malware scanner: skipped ' . (string) $file . ', the scan stopped on it.', 'warning' );
					continue;
				}
				if ( $this->carefulChunk ) {
					$state['cursor']       = $cursor;
					$state['pending_file'] = $cursor;
					$this->scanState->saveState( ScanState::KIND_FILE, $this->withPendingChecksumSlugs( $state ) );
				}
				++$cursor;

				if ( is_string( $file ) && file_exists( $file ) && is_readable( $file ) ) {
					if ( filesize( $file ) > $maxFileSize ) {
						/** Skip files that are too large without counting them (like the single pass). */
						continue;
					}

					$result                 = $this->scannerEngine->scan_single_file( $file, $options );
					$state['scanned_files'] = ( (int) $state['scanned_files'] ) + 1;

					/**
					 * Every file without wp.org coverage becomes a candidate for the verdict lookup, not just the heuristic hits. Otherwise
					 * malware that triggers no local signature would stay undetected. The path lets a malware verdict become a finding in
					 * this scan.
					 */
					if ( $this->collectLookupHashes && empty( $result['hash_verified'] ) && ! empty( $result['hash'] ) ) {
						$state['lookup_hashes'][ (string) $result['hash'] ] = (string) ( $result['file'] ?? '' );
					}

					if ( ! empty( $result['matches'] ) ) {
						$state['suspicious_files'][] = $result;
					}
				}
				unset( $state['pending_file'] );

				if ( microtime( true ) >= $deadline ) {
					break;
				}
			}
		} finally {
			if ( $this->whitelistManager !== null ) {
				/** Take the pending slugs (cache misses of this chunk) over into the state. */
				$pending                         = $this->whitelistManager->get_pending_checksum_slugs();
				$known                           = is_array( $state['checksum_slugs_pending'] ) ? $state['checksum_slugs_pending'] : array();
				$state['checksum_slugs_pending'] = array_values( array_unique( array_merge( $known, $pending ) ) );

				$this->whitelistManager->set_checksum_fetching( true );
			}
		}

		$state['cursor'] = $cursor;

		if ( $cursor >= $total ) {
			$state['phase'] = 'verifying';
		}

		if ( $this->carefulChunk ) {
			/** No file is open any more: a death later in this chunk (verifying) must not blame the last file. */
			unset( $state['pending_file'] );
			$this->scanState->saveState( ScanState::KIND_FILE, $state );
		}

		return $state;
	}

	/**
	 * The state with the checksum slugs this chunk found missing so far, as the end of the scanning loop merges them, so a
	 * careful save that the chunk does not survive keeps them.
	 *
	 * @param array<string, mixed> $state State.
	 * @return array<string, mixed>
	 */
	private function withPendingChecksumSlugs( array $state ): array {
		if ( $this->whitelistManager !== null ) {
			$known                           = is_array( $state['checksum_slugs_pending'] ?? null ) ? $state['checksum_slugs_pending'] : array();
			$state['checksum_slugs_pending'] = array_values( array_unique( array_merge( $known, $this->whitelistManager->get_pending_checksum_slugs() ) ) );
		}

		return $state;
	}

	/**
	 * Phase verifying: fetches wp.org checksums only for slugs that were actually flagged (at most 5 HTTP calls per chunk)
	 * and re-evaluates the affected findings.
	 *
	 * @param array<string, mixed> $state    State.
	 * @param float                $deadline Chunk deadline (microtime).
	 * @return array<string, mixed> Advanced state.
	 */
	/**
	 * Final phase of the file scan: checksums, verdicts, reporting path.
	 *
	 * @param array<string, mixed> $state    State.
	 * @param float                $deadline Chunk deadline (microtime).
	 * @return array<string, mixed> Advanced state.
	 */
	private function runFileVerifying( array $state, float $deadline ): array {
		$suspicious = is_array( $state['suspicious_files'] ) ? $state['suspicious_files'] : array();
		$pending    = is_array( $state['checksum_slugs_pending'] ) ? $state['checksum_slugs_pending'] : array();

		if ( ! isset( $state['checksum_slugs_skipped'] ) ) {
			/**
			 * First verifying chunk: the queue of flagged slugs, most affected first, persists across the chunks. Core is one
			 * request and also covers uploads, root and mu-plugins files, so the cap only counts plugins and themes.
			 */
			$queue                           = array_values( array_intersect( array_keys( $this->determineFlaggedSlugs( $suspicious ) ), $pending ) );
			$packages                        = array_values( array_diff( $queue, array( 'core' ) ) );
			$state['checksum_slugs_pending'] = array_merge( array_values( array_intersect( $queue, array( 'core' ) ) ), array_slice( $packages, 0, self::MAX_VERIFY_SLUGS_PER_SCAN ) );
			$state['checksum_slugs_skipped'] = array_slice( $packages, self::MAX_VERIFY_SLUGS_PER_SCAN );
		}
		$pendingFlagged = $state['checksum_slugs_pending'];

		if ( empty( $pendingFlagged ) || $this->whitelistManager === null ) {
			$state['checksum_slugs_pending'] = array();
			$skipped                         = array_flip( (array) $state['checksum_slugs_skipped'] );
			$awaiting                        = array();
			foreach ( $suspicious as $index => $file ) {
				$slugKey = is_array( $file ) ? $this->slugKeyForPath( (string) ( $file['file'] ?? '' ) ) : '';
				/** A fresh wordpress.org release whose set is not published yet: its files wait like those of a skipped slug. */
				$waits = ! isset( $skipped[ $slugKey ] ) && is_array( $file ) && ! self::hasStrongClassMatch( $file ) && $this->awaitsChecksums( $slugKey, $awaiting );
				if ( $waits && ! in_array( $slugKey, $state['checksum_slugs_skipped'], true ) ) {
					$state['checksum_slugs_skipped'][] = $slugKey;
				}
				if ( $waits || isset( $skipped[ $slugKey ] ) ) {
					$state['suspicious_files'][ $index ]['verify_status'] = ScanStatusEvaluator::VERIFY_UNVERIFIED;
					$state['suspicious_files'][ $index ]['verify_reason'] = 'checksums_pending';
				}
			}
			/**
			 * Look up the verdicts before rating. Since 6.5.30 the client no longer holds an approval list; without this step there
			 * would be no basis to tell a heuristic hit from a known harmless file.
			 */
			$state          = $this->verifier->lookupVerdicts( $state );
			$state          = $this->verifyFindings( $state );
			$state['phase'] = 'finalizing';
			return $state;
		}

		$fetched = 0;
		/** Only fetch_checksums_for_slug() may go out: the lazy loaders would fetch every uncached package of a fresh process. */
		$this->whitelistManager->set_checksum_fetching( false );
		try {
			foreach ( $pendingFlagged as $slugKey ) {
				if ( $this->checksumFetchesThisChunk >= self::MAX_CHECKSUM_FETCHES_PER_CHUNK ) {
					break;
				}
				if ( $fetched > 0 && microtime( true ) >= $deadline ) {
					break;
				}

				$parts    = explode( ':', $slugKey, 2 );
				$slugKind = $parts[0];
				$slug     = $parts[1] ?? $slugKind;

				$this->whitelistManager->fetch_checksums_for_slug( $slugKind, $slug );
				++$this->checksumFetchesThisChunk;
				++$fetched;

				$state['checksum_slugs_pending'] = array_values( array_diff( $state['checksum_slugs_pending'], array( $slugKey ) ) );

				$state = $this->reevaluateSuspiciousFiles( $state, $slugKey );
			}
		} finally {
			$this->whitelistManager->set_checksum_fetching( true );
		}

		return $state;
	}

	/**
	 * Whether a plugin is a fresh wordpress.org release still without its checksum set; asked once per slug and scan.
	 *
	 * @param string              $slugKey  Slug key.
	 * @param array<string, bool> $answers  Answers so far, by slug key.
	 * @return bool
	 */
	private function awaitsChecksums( string $slugKey, array &$answers ): bool {
		if ( ! isset( $answers[ $slugKey ] ) ) {
			$answers[ $slugKey ] = $this->whitelistManager !== null && method_exists( $this->whitelistManager, 'checksums_pending_for' ) && $this->whitelistManager->checksums_pending_for( $slugKey );
		}

		return $answers[ $slugKey ];
	}

	/**
	 * Counts the suspicious files per slug ('plugin:<slug>' / 'theme:<slug>' / 'core'), the most affected slug first.
	 *
	 * @param array<int, array<string, mixed>> $suspiciousFiles Suspicious files.
	 * @return array<string, int> Slug key => number of suspicious files.
	 */
	private function determineFlaggedSlugs( array $suspiciousFiles ): array {
		$slugs = array();
		foreach ( $suspiciousFiles as $file ) {
			$slug           = $this->slugKeyForPath( isset( $file['file'] ) ? (string) $file['file'] : '' );
			$slugs[ $slug ] = ( $slugs[ $slug ] ?? 0 ) + 1;
		}
		arsort( $slugs );

		return $slugs;
	}

	/**
	 * Determines the slug key for a (relative) file path.
	 *
	 * @param string $path Relative path (from the scan result).
	 * @return string 'plugin:<slug>' | 'theme:<slug>' | 'core'
	 */
	private function slugKeyForPath( string $path ): string {
		if ( preg_match( '#wp-content/plugins/([^/]+)/#', $path, $m ) ) {
			return 'plugin:' . $m[1];
		}

		if ( preg_match( '#wp-content/themes/([^/]+)/#', $path, $m ) ) {
			return 'theme:' . $m[1];
		}

		return 'core';
	}

	/**
	 * Re-evaluates the suspicious files of a slug after the checksums were fetched.
	 *
	 * If a checksum verifies the file, the finding is removed (in the single pass the file would not have reached
	 * suspicious_files at all through is_whitelisted()); otherwise hash_verified and hash_source are updated.
	 *
	 * @param array<string, mixed> $state   State.
	 * @param string               $slugKey Slug key ('plugin:x'|'theme:y'|'core').
	 * @return array<string, mixed> Advanced state.
	 */
	private function reevaluateSuspiciousFiles( array $state, string $slugKey ): array {
		if ( $this->whitelistManager === null ) {
			return $state;
		}

		$suspicious = is_array( $state['suspicious_files'] ) ? $state['suspicious_files'] : array();
		$kept       = array();

		foreach ( $suspicious as $file ) {
			$relative = isset( $file['file'] ) ? (string) $file['file'] : '';
			if ( $relative === '' || $this->slugKeyForPath( $relative ) !== $slugKey ) {
				$kept[] = $file;
				continue;
			}

			$absolute = FindingShape::absolutePathFor( $relative );
			$hash     = isset( $file['hash'] ) ? (string) $file['hash'] : '';
			if ( $hash === '' || ! file_exists( $absolute ) ) {
				$kept[] = $file;
				continue;
			}

			$verification = $this->whitelistManager->get_hash_verification( $absolute, $hash );
			if ( ! empty( $verification['verified'] ) ) {
				/** A checksum confirms the original file: drop the finding. */
				continue;
			}

			$file['hash_verified'] = false;
			$file['hash_source']   = isset( $verification['source'] ) ? $verification['source'] : 'none';
			$kept[]                = $file;
		}

		/**
		 * wordpress.org did not answer: files a checksum could have cleared wait for the next scan instead of counting as
		 * signature verdicts. Only a file wordpress.org could vouch for qualifies: a core path of the release, or a plugin path
		 * of a set it delivered before. A foreign file in a package folder, uploads, root, mu-plugins and premium code have no
		 * checksum either way, and a strong class (backdoor, web shell, feed hash) never waits. The verifier decides what the
		 * reason means; the NullVerifier makes them unverified and caps them at medium.
		 */
		if ( method_exists( $this->whitelistManager, 'has_checksum_outage' ) && $this->whitelistManager->has_checksum_outage( $slugKey ) ) {
			foreach ( $kept as $index => $file ) {
				$relative = (string) ( $file['file'] ?? '' );
				if (
					$this->slugKeyForPath( $relative ) === $slugKey
					&& ( $slugKey !== 'core' || preg_match( '#^wp-(admin|includes)/#', $relative ) === 1 )
					&& ! self::hasStrongClassMatch( $file )
					&& ( ! method_exists( $this->whitelistManager, 'is_known_package_path' ) || $this->whitelistManager->is_known_package_path( FindingShape::absolutePathFor( $relative ) ) )
				) {
					$kept[ $index ]['verify_reason'] = 'checksums_unavailable';
				}
			}
			if ( method_exists( $this->whitelistManager, 'get_checksum_outage_reason' ) && '' !== $this->whitelistManager->get_checksum_outage_reason() ) {
				$state['checksum_outage_reason'] = $this->whitelistManager->get_checksum_outage_reason();
			}
		}

		$state['suspicious_files'] = $kept;

		return $state;
	}

	/**
	 * Signature categories whose hit never waits for the checksums: code that runs what an attacker sends.
	 *
	 * @var array<int, string>
	 */
	private const STRONG_CATEGORIES = array( 'backdoor', 'shell' );

	/**
	 * Whether a file finding carries a hash of the malware feed, a signature of a strong category or the scan_aborted marker
	 * of a file the scan died on (no checksum can clear a file that was never read).
	 *
	 * @param array<string, mixed> $file File finding.
	 * @return bool
	 */
	private static function hasStrongClassMatch( array $file ): bool {
		foreach ( (array) ( $file['matches'] ?? array() ) as $match ) {
			if ( is_array( $match ) && ( in_array( $match['type'] ?? '', array( 'feed_confirmed_malware', 'scan_aborted' ), true ) || in_array( $match['category'] ?? '', self::STRONG_CATEGORIES, true ) ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Finalizes the file scan: assembles the result exactly in the frozen shape, persists it through the engine
	 * (scans/<id>.json plus latest_scan.json plus transient plus cleanup), runs afterFinalize and deletes state and queue.
	 *
	 * @param array<string, mixed> $state    State.
	 * @param bool                 $timedOut True on stale finalization (status=timeout).
	 * @param bool                 $notify   Run afterFinalize?
	 * @return void
	 */
	private function finalizeFileScan( array $state, bool $timedOut, bool $notify ): void {
		$suspicious = is_array( $state['suspicious_files'] ) ? array_values( $state['suspicious_files'] ) : array();

		$status = ScanStatusEvaluator::fileStatus( $suspicious );

		if ( $timedOut ) {
			$status = 'timeout';
		}

		$result = array(
			'timestamp'        => current_time( 'mysql' ),
			'scan_id'          => isset( $state['scan_id'] ) ? (string) $state['scan_id'] : '',
			'status'           => $status,
			'scanned_files'    => isset( $state['scanned_files'] ) ? (int) $state['scanned_files'] : 0,
			'execution_time'   => round( $this->currentElapsed( $state ), 2 ),
			'suspicious_files' => $suspicious,
			'scan_paths'       => is_array( $state['scan_paths'] ?? null ) ? array_values( $state['scan_paths'] ) : array(),
			'excluded_paths'   => is_array( $state['excluded_paths'] ?? null ) ? array_values( $state['excluded_paths'] ) : array(),
			'timed_out'        => $timedOut,
			'options'          => is_array( $state['options'] ?? null ) ? $state['options'] : array(),
		);

		/**
		 * Additive block: what is this result based on? Without it a "clean" cannot be told apart from "nobody answered", both
		 * look the same in the report. Since 6.5.30 the rating depends on the lookup at the central service; if it stayed
		 * silent, the result has to say so.
		 */
		$result['verification'] = $this->verificationSummary( $state );

		$this->scannerEngine->persist_scan_result( $result );

		$this->finalizingTrigger = isset( $state['trigger'] ) ? (string) $state['trigger'] : 'cron';

		/**
		 * Delete the state BEFORE the HTTP heavy follow-up work: if afterFinalize (API report plus mail) hits the FPM timeout,
		 * the scan is still complete (result persisted, state gone), so no finalizing loop and no double mails.
		 */
		$this->scanState->deleteState( ScanState::KIND_FILE );
		$this->unscheduleNextChunk( ScanState::KIND_FILE, isset( $state['scan_id'] ) ? (string) $state['scan_id'] : '' );

		if ( $notify ) {
			$this->afterFinalize( ScanState::KIND_FILE, $result );
		}

		$this->lastFinalResult = $result;
	}

	/**
	 * Invalidates a stored result when verification no longer takes place.
	 *
	 * Without detection data the scanner suspends, but the stored result stays and keeps being shown as the current finding.
	 *
	 * On an installation without an API key "infected" with five confirmed findings stood in the dashboard since 2026-08-21:
	 * a theme, a page builder class map and a generated SEO plugin file, all harmless. The run that produced them had
	 * neither patterns nor lookup, so nothing that could invalidate a heuristic hit.
	 *
	 * The findings do not disappear, they count as unverified: that matches the situation and switches off every report
	 * through the existing logic at the same time (unverified never counts as confirmed).
	 *
	 * @param string $kind Scan-Art.
	 * @return void
	 */
	private function invalidateLastResult( string $kind ): void {
		if ( $kind !== ScanState::KIND_FILE || $this->scannerEngine === null ) {
			return;
		}

		if ( ! method_exists( $this->scannerEngine, 'get_last_scan_results' )
			|| ! method_exists( $this->scannerEngine, 'persist_scan_result' ) ) {
			return;
		}

		$result = $this->scannerEngine->get_last_scan_results();

		if ( ! is_array( $result ) || empty( $result['suspicious_files'] ) ) {
			return;
		}

		/** Already invalidated? Then do not rewrite on every attempt. */
		/** A result stored by 6.5.84 carries the old key erreichbar. */
		if ( ( $result['verification']['reachable'] ?? $result['verification']['erreichbar'] ?? null ) === false ) {
			return;
		}

		$files = is_array( $result['suspicious_files'] ) ? $result['suspicious_files'] : array();

		foreach ( $files as $index => $file ) {
			if ( is_array( $file ) ) {
				$files[ $index ]['verify_status'] = ScanStatusEvaluator::VERIFY_UNVERIFIED;
			}
		}

		$result['suspicious_files'] = array_values( $files );
		$result['status']           = ScanStatusEvaluator::fileStatus( $result['suspicious_files'] );
		$result['verification']     = array(
			'reachable'    => false,
			'geprueft'     => 0,
			'ungeprueft'   => count( $result['suspicious_files'] ),
			'anfragen'     => 0,
			'teilergebnis' => true,
		);

		$this->scannerEngine->persist_scan_result( $result );
	}

	/**
	 * Summarizes the verification figures of a run.
	 *
	 * @param array<string, mixed> $state State.
	 * @return array<string, mixed>
	 */
	private function verificationSummary( array $state ): array {
		$raw = is_array( $state['verification'] ?? null ) ? $state['verification'] : array();

		$reachable = (bool) ( $raw['reachable'] ?? $raw['erreichbar'] ?? true );

		$summary = array(
			'reachable'    => $reachable,
			'geprueft'     => (int) ( $raw['geprueft'] ?? 0 ),
			'ungeprueft'   => (int) ( $raw['ungeprueft'] ?? 0 ),
			'anfragen'     => (int) ( $raw['anfragen'] ?? 0 ),
			'teilergebnis' => ! $reachable,
		);

		/** Additive and only when the cap struck, so the frozen key set of a normal result stays as it is. */
		$skipped = is_array( $state['checksum_slugs_skipped'] ?? null ) ? count( $state['checksum_slugs_skipped'] ) : 0;
		if ( $skipped > 0 ) {
			$summary['checksums_pending'] = $skipped;
		}

		/** Additive like checksums_pending: findings wordpress.org could have cleared, and why its checksums did not arrive. */
		$unavailable = 0;
		foreach ( is_array( $state['suspicious_files'] ?? null ) ? $state['suspicious_files'] : array() as $file ) {
			if ( is_array( $file ) && 'checksums_unavailable' === ( $file['verify_reason'] ?? '' ) ) {
				++$unavailable;
			}
		}
		if ( $unavailable > 0 ) {
			$summary['checksums_unavailable']        = $unavailable;
			$summary['checksums_unavailable_reason'] = (string) ( $state['checksum_outage_reason'] ?? '' );
		}

		return $summary;
	}

	/**
	 * Processes a DB chunk: advances the category phases until the budget is used up or the scan is finalized.
	 *
	 * @param array<string, mixed> $state    State.
	 * @param float                $deadline Chunk deadline (microtime).
	 * @return array<string, mixed>|null Advanced state, or null (finalized).
	 */
	private function processDbChunk( array $state, float $deadline ): ?array {
		$options = is_array( $state['options'] ) ? $state['options'] : array();

		return $this->processDbChunkPhases( $state, $deadline, $options );
	}

	/**
	 * Phase loop of the DB chunk (split out for the lookup gate).
	 *
	 * @param array<string, mixed> $state    State.
	 * @param float                $deadline Chunk deadline (microtime).
	 * @param array<string, mixed> $options  Scan options.
	 * @return array<string, mixed>|null Advanced state, or null (finalized).
	 */
	private function processDbChunkPhases( array $state, float $deadline, array $options ): ?array {
		do {
			switch ( $state['phase'] ) {
				case 'posts':
					if ( empty( $options['check_posts'] ) ) {
						$state['phase'] = 'options';
						break;
					}
					$state = $this->runDbPostsPhase( $state, $deadline );
					break;

				case 'options':
					if ( empty( $options['check_options'] ) ) {
						$state['phase'] = 'users';
						break;
					}
					$state = $this->runDbOptionsPhase( $state, $deadline );
					break;

				case 'users':
					if ( ! empty( $options['check_users'] ) ) {
						$threshold = isset( $options['user_days_threshold'] ) ? (int) $options['user_days_threshold'] : 30;
						$findings  = $this->databaseScanner->check_recent_admin_users( $threshold );
						$state     = $this->storeDbCategory( $state, 'users', is_array( $findings ) ? $findings : array() );
					}
					$state['phase'] = 'crons';
					break;

				case 'crons':
					if ( ! empty( $options['check_crons'] ) ) {
						$findings = $this->databaseScanner->check_suspicious_crons();
						$state    = $this->storeDbCategory( $state, 'crons', is_array( $findings ) ? $findings : array() );
					}
					$state['phase'] = 'verifying';
					break;

				case 'verifying':
					$state          = $this->verifyFindings( $state );
					$state['phase'] = 'finalizing';
					break;

				case 'finalizing':
					$this->finalizeDbScan( $state, false, true );
					return null;

				default:
					/** Unknown phase (corrupt state): finalize defensively as a timeout. */
					$this->finalizeDbScan( $state, true, false );
					return null;
			}
		} while ( microtime( true ) < $deadline );

		return $state;
	}

	/**
	 * Phase posts: keyset pagination over all post patterns (WHERE ID > cursor ... ORDER BY ID ASC LIMIT 200).
	 *
	 * @param array<string, mixed> $state    State.
	 * @param float                $deadline Chunk deadline (microtime).
	 * @return array<string, mixed> Advanced state.
	 */
	private function runDbPostsPhase( array $state, float $deadline ): array {
		$patterns    = $this->databaseScanner->get_post_patterns();
		$patternKeys = array_keys( $patterns );

		$cursor = isset( $state['cursor']['posts'] ) && is_array( $state['cursor']['posts'] )
			? $state['cursor']['posts']
			: array(
				'pattern' => 0,
				'last_id' => 0,
			);

		$patternTotal = count( $patternKeys );
		while ( $cursor['pattern'] < $patternTotal ) {
			$patternKey  = $patternKeys[ $cursor['pattern'] ];
			$patternData = $patterns[ $patternKey ];

			$rows = $this->databaseScanner->fetch_posts_batch( $patternData, (int) $cursor['last_id'], self::DB_POSTS_BATCH );

			foreach ( $rows as $row ) {
				$cursor['last_id'] = (int) $row->ID;

				if ( count( $state['categories']['posts'] ) >= self::DB_CATEGORY_CAP ) {
					$state                    = $this->markDbCategoryTruncated( $state, 'posts' );
					$state['cursor']['posts'] = $cursor;
					$state['phase']           = 'options';
					return $state;
				}

				$finding = $this->databaseScanner->inspect_post_row( $row, $patternKey, $patternData );
				if ( $finding !== null ) {
					$state['categories']['posts'][] = $finding;
				}
			}

			if ( count( $rows ) < self::DB_POSTS_BATCH ) {
				/** Pattern done: next pattern, reset the cursor. */
				++$cursor['pattern'];
				$cursor['last_id'] = 0;
			}

			if ( microtime( true ) >= $deadline ) {
				break;
			}
		}

		$state['cursor']['posts'] = $cursor;

		if ( $cursor['pattern'] >= count( $patternKeys ) ) {
			$state['phase'] = 'options';
		}

		return $state;
	}

	/**
	 * Phase options: keyset pagination over all option patterns (WHERE option_id > cursor ... ORDER BY option_id ASC LIMIT
	 * 500).
	 *
	 * @param array<string, mixed> $state    State.
	 * @param float                $deadline Chunk deadline (microtime).
	 * @return array<string, mixed> Advanced state.
	 */
	private function runDbOptionsPhase( array $state, float $deadline ): array {
		$patterns    = $this->databaseScanner->get_option_patterns();
		$patternKeys = array_keys( $patterns );

		$cursor = isset( $state['cursor']['options'] ) && is_array( $state['cursor']['options'] )
			? $state['cursor']['options']
			: array(
				'pattern' => 0,
				'last_id' => 0,
			);

		$patternTotal = count( $patternKeys );
		while ( $cursor['pattern'] < $patternTotal ) {
			$patternKey  = $patternKeys[ $cursor['pattern'] ];
			$patternData = $patterns[ $patternKey ];

			$rows = $this->databaseScanner->fetch_options_batch( $patternData, (int) $cursor['last_id'], self::DB_OPTIONS_BATCH );

			foreach ( $rows as $row ) {
				$cursor['last_id'] = (int) $row->option_id;

				if ( count( $state['categories']['options'] ) >= self::DB_CATEGORY_CAP ) {
					$state                      = $this->markDbCategoryTruncated( $state, 'options' );
					$state['cursor']['options'] = $cursor;
					$state['phase']             = 'users';
					return $state;
				}

				$finding = $this->databaseScanner->inspect_option_row( $row, $patternKey, $patternData );
				if ( $finding !== null ) {
					$state['categories']['options'][] = $finding;
				}
			}

			if ( count( $rows ) < self::DB_OPTIONS_BATCH ) {
				++$cursor['pattern'];
				$cursor['last_id'] = 0;
			}

			if ( microtime( true ) >= $deadline ) {
				break;
			}
		}

		$state['cursor']['options'] = $cursor;

		if ( $cursor['pattern'] >= count( $patternKeys ) ) {
			$state['phase'] = 'users';
		}

		return $state;
	}

	/**
	 * Saves a whole category (users/crons) with the category cap of 500.
	 *
	 * @param array<string, mixed>             $state    State.
	 * @param string                           $category Category name.
	 * @param array<int, array<string, mixed>> $findings Findings.
	 * @return array<string, mixed> Advanced state.
	 */
	private function storeDbCategory( array $state, string $category, array $findings ): array {
		if ( count( $findings ) > self::DB_CATEGORY_CAP ) {
			$findings = array_slice( $findings, 0, self::DB_CATEGORY_CAP );
			$state    = $this->markDbCategoryTruncated( $state, $category );
		}

		$state['categories'][ $category ] = array_values( $findings );

		return $state;
	}

	/**
	 * Marks a category as truncated (additive hint in the result).
	 *
	 * @param array<string, mixed> $state    State.
	 * @param string               $category Category name.
	 * @return array<string, mixed> Advanced state.
	 */
	private function markDbCategoryTruncated( array $state, string $category ): array {
		$truncated = is_array( $state['truncated'] ?? null ) ? $state['truncated'] : array();
		if ( ! in_array( $category, $truncated, true ) ) {
			$truncated[] = $category;
		}
		$state['truncated'] = $truncated;

		return $state;
	}

	/**
	 * Finalizes the DB scan: assembles the result exactly in the frozen DB shape, persists it through the DatabaseScanner
	 * (db-scans files plus latest_db_scan.json plus transient), runs afterFinalize and deletes the state.
	 *
	 * @param array<string, mixed> $state    State.
	 * @param bool                 $timedOut True on stale finalization (status=timeout).
	 * @param bool                 $notify   Run afterFinalize?
	 * @return void
	 */
	private function finalizeDbScan( array $state, bool $timedOut, bool $notify ): void {
		$categories = is_array( $state['categories'] ?? null ) ? $state['categories'] : array();
		$findings   = array(
			'posts'   => is_array( $categories['posts'] ?? null ) ? array_values( $categories['posts'] ) : array(),
			'options' => is_array( $categories['options'] ?? null ) ? array_values( $categories['options'] ) : array(),
			'users'   => is_array( $categories['users'] ?? null ) ? array_values( $categories['users'] ) : array(),
			'crons'   => is_array( $categories['crons'] ?? null ) ? array_values( $categories['crons'] ) : array(),
		);

		$totalFindings = count( $findings['posts'] ) + count( $findings['options'] )
			+ count( $findings['users'] ) + count( $findings['crons'] );

		$status = ScanStatusEvaluator::dbStatus( $findings );

		if ( $timedOut ) {
			$status = 'timeout';
		}

		$result = array(
			'timestamp'      => current_time( 'mysql' ),
			'scan_id'        => isset( $state['scan_id'] ) ? (string) $state['scan_id'] : '',
			'status'         => $status,
			'total_findings' => $totalFindings,
			'execution_time' => round( $this->currentElapsed( $state ), 2 ),
			'categories'     => $findings,
			'options'        => is_array( $state['options'] ?? null ) ? $state['options'] : array(),
			'timeout'        => $timedOut,
		);

		/** Additive hint: truncated categories (cap 500), only when present. */
		$truncated = is_array( $state['truncated'] ?? null ) ? array_values( array_unique( $state['truncated'] ) ) : array();
		if ( ! empty( $truncated ) ) {
			$result['truncated_categories'] = $truncated;
		}

		$this->databaseScanner->persist_scan_result( $result );

		$this->finalizingTrigger = isset( $state['trigger'] ) ? (string) $state['trigger'] : 'cron';

		/**
		 * Delete the state BEFORE the HTTP heavy follow-up work: if afterFinalize (API report plus mail) hits the FPM timeout,
		 * the scan is still complete (result persisted, state gone), so no finalizing loop and no double mails.
		 */
		$this->scanState->deleteState( ScanState::KIND_DB );
		$this->unscheduleNextChunk( ScanState::KIND_DB, isset( $state['scan_id'] ) ? (string) $state['scan_id'] : '' );

		if ( $notify ) {
			$this->afterFinalize( ScanState::KIND_DB, $result );
		}

		$this->lastFinalResult = $result;
	}
}
