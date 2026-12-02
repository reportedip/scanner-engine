<?php
/**
 * WP-CLI command group scan.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Cli
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Cli;

use ReportedIP\Scanner\Engine\Database\FindingNormalizer;
use ReportedIP\Scanner\Engine\Diagnostics\Doctor;
use ReportedIP\Scanner\Engine\Findings\FindingShape;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\ScanState;
use ReportedIP\Scanner\Engine\Settings;
use ReportedIP\Scanner\Engine\Storage\StoragePaths;

/**
 * Runs, inspects, aborts and schedules scans.
 */
final class ScanCommand {

	/**
	 * Columns of the findings table.
	 */
	private const FINDING_FIELDS = array( 'severity', 'path', 'signatures', 'verified', 'type', 'identifier' );

	/**
	 * Columns of the status table.
	 */
	private const STATUS_FIELDS = array( 'kind', 'phase', 'progress', 'started', 'last_result', 'next_run' );

	/**
	 * Host cron events of the scheduled scans, per scan kind.
	 */
	private const SCAN_EVENTS = array(
		ScanState::KIND_FILE => 'scan',
		ScanState::KIND_DB   => 'db_scan',
	);

	/**
	 * Seconds the loop waits for a chunk lock held by another process before it gives up.
	 */
	private const MAX_STALL_SECONDS = 30;

	/**
	 * Chunks the loop runs per scan before it gives up, so an engine bug cannot keep the command spinning.
	 */
	private const MAX_CHUNKS = 5000;

	/**
	 * Runs a full scan in the foreground and lists the findings.
	 *
	 * Checks first that the verifier is ready, the storage is writable and no other scan holds the lock. The chunk engine
	 * then runs in a loop until the scan is finished.
	 *
	 * Exit codes: 0 no finding at or above --fail-on, 1 findings, 2 not started (the reason names the command that solves it).
	 *
	 * ## OPTIONS
	 *
	 * [--files]
	 * : Scan the files. Without --files and --db both scans run.
	 *
	 * [--db]
	 * : Scan the database.
	 *
	 * [--budget=<seconds>]
	 * : Time budget per chunk in seconds, at least 1.
	 * ---
	 * default: 10
	 * ---
	 *
	 * [--fail-on=<severity>]
	 * : Lowest severity that makes the command exit with 1.
	 * ---
	 * default: high
	 * options:
	 *   - low
	 *   - medium
	 *   - high
	 *   - critical
	 * ---
	 *
	 * [--format=<format>]
	 * : Output format of the findings.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - yaml
	 *   - csv
	 *   - summary
	 * ---
	 *
	 * [--porcelain]
	 * : Print only the scan IDs; the exit code still reports the findings.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner scan run
	 *     wp reportedip-scanner scan run --files --fail-on=medium --format=json
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function run( array $args, array $assoc_args ): void {
		$kinds      = $this->kinds( $assoc_args );
		$failOn     = (string) ( $assoc_args['fail-on'] ?? 'high' );
		$format     = (string) ( $assoc_args['format'] ?? 'table' );
		$porcelain  = ! empty( $assoc_args['porcelain'] );
		$budget     = max( 1, (int) ( $assoc_args['budget'] ?? ScanController::CHUNK_TIME_BUDGET ) );
		$controller = Context::controller();

		$refusal = $this->refusal( $controller, $kinds );
		if ( $refusal !== '' ) {
			Output::error( $refusal );
			Output::halt( ExitCode::NOT_STARTED );
			return;
		}

		$budgetFilter = static fn(): int => $budget;
		add_filter( 'reportedip_scanner_chunk_budget', $budgetFilter );

		$results = array();
		try {
			foreach ( $kinds as $kind ) {
				$result = $this->drive( $controller, $kind, ! $porcelain );
				if ( is_string( $result ) ) {
					Output::error( $result );
					Output::halt( ExitCode::NOT_STARTED );
					return;
				}
				$results[ $kind ] = $result;
			}
		} finally {
			remove_filter( 'reportedip_scanner_chunk_budget', $budgetFilter );
		}

		$rows = array_merge(
			$this->fileRows( $results[ ScanState::KIND_FILE ] ?? array() ),
			$this->dbRows( $results[ ScanState::KIND_DB ] ?? array() )
		);
		usort(
			$rows,
			static fn( array $a, array $b ): int => ( FindingShape::SEVERITY_RANK[ $b['severity'] ] ?? 0 ) <=> ( FindingShape::SEVERITY_RANK[ $a['severity'] ] ?? 0 )
		);

		if ( $porcelain ) {
			foreach ( $results as $result ) {
				Output::line( (string) ( $result['scan_id'] ?? '' ) );
			}
		} elseif ( $rows === array() && $format === 'table' ) {
			Output::success( 'No findings.' );
		} else {
			Output::items( $format, $rows, self::FINDING_FIELDS, $this->summary( $results, $rows, $failOn ) );
		}

		$whitelist    = $controller->getWhitelistManager();
		$unverifiable = is_object( $whitelist ) && method_exists( $whitelist, 'get_unverifiable_file_count' ) ? (int) $whitelist->get_unverifiable_file_count() : 0;
		if ( $unverifiable > 0 ) {
			Output::warning( sprintf( 'checksums unavailable, %d files marked unverifiable', $unverifiable ) );
		}

		$checksumsPending = $this->checksumsPending( $results[ ScanState::KIND_FILE ] ?? array() );
		if ( $checksumsPending > 0 ) {
			Output::warning( sprintf( 'checksums pending for %d packages, their findings stay unverified until the next scan', $checksumsPending ) );
		}

		$threshold = FindingShape::SEVERITY_RANK[ $failOn ] ?? FindingShape::SEVERITY_RANK['high'];
		foreach ( $rows as $row ) {
			if ( ( FindingShape::SEVERITY_RANK[ $row['severity'] ] ?? 0 ) >= $threshold ) {
				Output::halt( ExitCode::FINDINGS );
				return;
			}
		}

		Output::halt( ExitCode::CLEAN );
	}

	/**
	 * Shows the running or last scan of both kinds and the next scheduled run.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - yaml
	 *   - csv
	 *   - summary
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner scan status
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function status( array $args, array $assoc_args ): void {
		$controller = Context::controller();
		$rows       = array();
		$summary    = array();

		foreach ( self::SCAN_EVENTS as $kind => $event ) {
			$state = $controller->getState( $kind );
			$last  = $controller->getStoredResult( $kind );
			$next  = wp_next_scheduled( Runtime::host()->hookName( $event ) );

			$row = array(
				'kind'        => $kind,
				'phase'       => $state === null ? 'idle' : (string) $state['phase'],
				'progress'    => $state === null ? '-' : $this->progressText( $state ),
				'started'     => $state === null ? '-' : wp_date( 'Y-m-d H:i', (int) ( $state['started_at'] ?? 0 ) ),
				'last_result' => $last === null ? '-' : $this->resultText( $last ),
				'next_run'    => $next === false ? 'not scheduled' : wp_date( 'Y-m-d H:i', (int) $next ),
			);

			$rows[]                     = $row;
			$summary[ $kind ]           = $row['phase'] . ( $state === null ? '' : ', ' . $row['progress'] );
			$summary[ $kind . '_last' ] = $row['last_result'];
			$summary[ $kind . '_next' ] = $row['next_run'];
		}

		Output::items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, self::STATUS_FIELDS, $summary );
	}

	/**
	 * Drops a running or orphaned scan of both kinds and releases the chunk locks.
	 *
	 * The partial result is kept with status timeout; no mail is sent for it.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner scan abort
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function abort( array $args, array $assoc_args ): void {
		unset( $args, $assoc_args );

		$controller = Context::controller();
		$aborted    = array();

		foreach ( array_keys( self::SCAN_EVENTS ) as $kind ) {
			$state = $controller->getState( $kind );
			if ( $state !== null ) {
				$aborted[] = $kind . ' scan ' . $state['scan_id'];
			}
			$controller->abort( $kind );
		}

		Output::success(
			$aborted === array()
				? 'No scan was running, locks released.'
				: 'Aborted ' . implode( ', ', $aborted ) . ', the partial result is kept with status timeout.'
		);
	}

	/**
	 * Schedules the file and database scans through WP-Cron, or switches them off.
	 *
	 * The host owns the schedule: the command fires its schedule action with the frequency and the disabled flag, the
	 * host stores the choice and plans its jobs (start minute, database scan offset, digest), and the command reports the
	 * next file scan the host planned.
	 *
	 * ## OPTIONS
	 *
	 * [--frequency=<frequency>]
	 * : How often to scan. Default: the frequency setting of the host.
	 * ---
	 * options:
	 *   - daily
	 *   - weekly
	 * ---
	 *
	 * [--disable]
	 * : Remove the scheduled scans.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner scan schedule --frequency=daily
	 *     wp reportedip-scanner scan schedule --disable
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function schedule( array $args, array $assoc_args ): void {
		$disabled  = ! empty( $assoc_args['disable'] );
		$frequency = (string) ( $assoc_args['frequency'] ?? Settings::get( 'frequency' ) );

		do_action( Runtime::host()->hookName( 'schedule' ), $frequency, $disabled ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- the host names its own hook

		$next = wp_next_scheduled( Runtime::host()->hookName( ScanController::defersFileScan() ? 'db_scan' : 'scan' ) );

		if ( $disabled === ( $next !== false ) ) {
			Output::error( $disabled ? 'The host kept the scans scheduled.' : 'The host scheduled no scan. On multisite only the main site schedules the scans.' );
			Output::halt( ExitCode::NOT_STARTED );
			return;
		}

		if ( $disabled ) {
			Output::success( sprintf( 'Scheduled scans disabled. `%s scan schedule` turns them on again.', $this->wp() ) );
			return;
		}

		Output::success( sprintf( 'Scans scheduled %s, next run %s.', $frequency, wp_date( 'Y-m-d H:i', (int) $next ) ) );
	}

	/**
	 * Scan kinds selected by --files and --db; neither or both select both.
	 *
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return array<int, string>
	 */
	private function kinds( array $assoc_args ): array {
		$files = ! empty( $assoc_args['files'] );
		$db    = ! empty( $assoc_args['db'] );

		if ( $files === $db ) {
			return array( ScanState::KIND_FILE, ScanState::KIND_DB );
		}

		return $files ? array( ScanState::KIND_FILE ) : array( ScanState::KIND_DB );
	}

	/**
	 * Why a scan must not start, '' when it may.
	 *
	 * @param ScanController     $controller Controller.
	 * @param array<int, string> $kinds      Scan kinds.
	 * @return string
	 */
	private function refusal( ScanController $controller, array $kinds ): string {
		$verifier = $controller->getVerifier();
		if ( ! $verifier->isReady() ) {
			return sprintf( 'The verifier is not ready: %s. `%s doctor` shows the next step.', rtrim( $verifier->readinessMessage(), '.' ), $this->wp() );
		}

		if ( ! Doctor::storageWritable() ) {
			return sprintf( 'The storage directory %s is not writable. Make it writable for the PHP user, `%s doctor` checks it.', StoragePaths::baseDir(), $this->wp() );
		}

		foreach ( $kinds as $kind ) {
			$state = $controller->getState( $kind );
			$fresh = $state !== null && ! $controller->getScanState()->isStale( $state );
			if ( ! $fresh && ! $controller->isLocked( $kind ) ) {
				continue;
			}

			$since = $state === null
				? 'holds the lock'
				: sprintf(
					'holds the lock since %d minutes (phase %s)',
					(int) floor( ( time() - (int) ( $state['started_at'] ?? time() ) ) / MINUTE_IN_SECONDS ),
					(string) $state['phase']
				);

			return sprintf( 'A %s scan %s, `%s scan abort` releases it.', $kind, $since, $this->wp() );
		}

		return '';
	}

	/**
	 * Starts a scan and runs its chunks back to back until it is finished.
	 *
	 * Before every chunk the cron fallback event of the previous chunk is removed, so WP-Cron does not run the same chunk a
	 * second time; runChunk() schedules a fresh one, which keeps the cron fallback alive if this process dies.
	 *
	 * @param ScanController $controller Controller.
	 * @param string         $kind       Scan kind.
	 * @param bool           $progress   Show progress bars.
	 * @return array<string, mixed>|string Final result, or the reason why the scan did not finish.
	 */
	private function drive( ScanController $controller, string $kind, bool $progress ): array|string {
		$unfinished = sprintf(
			'The %1$s scan did not finish: it was refused (see the host log) or another process holds its lock. `%2$s scan status` shows the state, `%2$s scan abort` releases it.',
			$kind,
			$this->wp()
		);

		$final = $controller->start( $kind, 'manual' );
		$state = $controller->getState( $kind );
		if ( $final !== null ) {
			return $final;
		}
		if ( $state === null ) {
			return $unfinished;
		}

		$scanId = (string) $state['scan_id'];
		$hook   = Runtime::host()->hookName( ScanController::CHUNK_HOOKS[ $kind ] );
		$bar    = null;
		$phase  = '';
		$stalls = 0;
		$runs   = 0;

		while ( $state !== null && (string) ( $state['scan_id'] ?? '' ) === $scanId ) {
			if ( ++$runs > self::MAX_CHUNKS ) {
				return sprintf( 'scan did not finish after %d chunks, run `%s scan status`', self::MAX_CHUNKS, $this->wp() );
			}

			if ( $progress && $phase !== (string) $state['phase'] ) {
				if ( $bar !== null ) {
					$bar->finish();
				}
				$phase = (string) $state['phase'];
				$bar   = Output::progress( $kind . ' scan: ' . $phase, $phase === 'scanning' ? (int) ( $state['total_files'] ?? 0 ) : 0 );
			}

			$chunks   = (int) ( $state['chunks_run'] ?? 0 );
			$position = $this->position( $state );

			wp_clear_scheduled_hook( $hook, array( $scanId ) );
			$controller->runChunk( $kind, $scanId );
			$final = $controller->getLastFinalResult();
			$state = $controller->getState( $kind );

			if ( $state !== null && (int) ( $state['chunks_run'] ?? 0 ) === $chunks ) {
				if ( ++$stalls > self::MAX_STALL_SECONDS ) {
					return $unfinished;
				}
				sleep( 1 );
				continue;
			}
			$stalls = 0;

			if ( $bar !== null ) {
				$bar->tick( $state === null ? 1 : max( 1, $this->position( $state ) - $position ) );
			}
		}

		if ( $bar !== null ) {
			$bar->finish();
		}

		return $final ?? $unfinished;
	}

	/**
	 * Progress position of a state: the file cursor, or the chunk count for the database scan.
	 *
	 * @param array<string, mixed> $state Scan state.
	 * @return int
	 */
	private function position( array $state ): int {
		return is_int( $state['cursor'] ?? null ) ? $state['cursor'] : (int) ( $state['chunks_run'] ?? 0 );
	}

	/**
	 * Table rows of a file result.
	 *
	 * @param array<string, mixed> $result File result.
	 * @return array<int, array<string, string>>
	 */
	private function fileRows( array $result ): array {
		$rows = array();
		foreach ( (array) ( $result['suspicious_files'] ?? array() ) as $file ) {
			if ( ! is_array( $file ) ) {
				continue;
			}
			$rows[] = array(
				'severity'   => FindingShape::maxSeverity( $file ),
				'path'       => (string) ( $file['file'] ?? '' ),
				'signatures' => implode( ',', FindingShape::matchTypeIds( $file ) ),
				'verified'   => $this->verified( $file ),
				'type'       => 'file',
				'identifier' => '',
			);
		}

		return $rows;
	}

	/**
	 * Table rows of a database result.
	 *
	 * @param array<string, mixed> $result Database result.
	 * @return array<int, array<string, string>>
	 */
	private function dbRows( array $result ): array {
		$rows = array();
		foreach ( (array) ( $result['categories'] ?? array() ) as $category => $findings ) {
			foreach ( (array) $findings as $finding ) {
				if ( ! is_array( $finding ) ) {
					continue;
				}
				$rows[] = array(
					'severity'   => (string) ( $finding['severity'] ?? '' ),
					'path'       => '',
					'signatures' => FindingNormalizer::patternIdFor( $finding ),
					'verified'   => $this->verified( $finding ),
					'type'       => (string) ( $finding['type'] ?? $category ),
					'identifier' => FindingNormalizer::identifierFor( (string) $category, $finding ),
				);
			}
		}

		return $rows;
	}

	/**
	 * Whether the central service judged a finding; pending means it answered without knowing it, unknown that no verdict
	 * exists and the signature alone decided.
	 *
	 * @param array<string, mixed> $finding Finding.
	 * @return string yes or no.
	 */
	private function verified( array $finding ): string {
		return in_array( (string) ( $finding['verify_status'] ?? '' ), array( '', 'unverified', 'pending', 'unknown' ), true ) ? 'no' : 'yes';
	}

	/**
	 * Flagged packages a file result left without checksums because of the per-scan cap.
	 *
	 * @param array<string, mixed> $result File result.
	 * @return int
	 */
	private function checksumsPending( array $result ): int {
		return (int) ( $result['verification']['checksums_pending'] ?? 0 );
	}

	/**
	 * Key value pairs for the format summary.
	 *
	 * @param array<string, array<string, mixed>> $results Results per scan kind.
	 * @param array<int, array<string, string>>   $rows    Finding rows.
	 * @param string                              $failOn  Fail-on severity.
	 * @return array<string, mixed>
	 */
	private function summary( array $results, array $rows, string $failOn ): array {
		$summary = array();
		foreach ( $results as $kind => $result ) {
			$summary[ $kind . '_status' ] = (string) ( $result['status'] ?? '' );
		}
		if ( isset( $results[ ScanState::KIND_FILE ] ) ) {
			$summary['files_scanned'] = (int) ( $results[ ScanState::KIND_FILE ]['scanned_files'] ?? 0 );
			if ( $this->checksumsPending( $results[ ScanState::KIND_FILE ] ) > 0 ) {
				$summary['checksums_pending'] = $this->checksumsPending( $results[ ScanState::KIND_FILE ] );
			}
		}

		$summary['findings'] = count( $rows );
		foreach ( array_keys( FindingShape::SEVERITY_RANK ) as $severity ) {
			$summary[ $severity ] = count( array_keys( array_column( $rows, 'severity' ), $severity, true ) );
		}
		$summary['fail_on'] = $failOn;

		return $summary;
	}

	/**
	 * Progress of a running scan.
	 *
	 * @param array<string, mixed> $state Scan state.
	 * @return string
	 */
	private function progressText( array $state ): string {
		if ( ( $state['kind'] ?? '' ) === ScanState::KIND_FILE ) {
			$files = sprintf( '%d/%d files', (int) ( $state['cursor'] ?? 0 ), (int) ( $state['total_files'] ?? 0 ) );

			return ( $state['phase'] ?? '' ) === 'verifying'
				? sprintf( '%s, checksums of %d packages to fetch', $files, count( (array) ( $state['checksum_slugs_pending'] ?? array() ) ) )
				: $files;
		}

		return sprintf( '%d chunks', (int) ( $state['chunks_run'] ?? 0 ) );
	}

	/**
	 * One line about a stored result.
	 *
	 * @param array<string, mixed> $result Stored result.
	 * @return string
	 */
	private function resultText( array $result ): string {
		$findings = isset( $result['suspicious_files'] ) ? count( (array) $result['suspicious_files'] ) : (int) ( $result['total_findings'] ?? 0 );

		$text    = sprintf( '%s, %d findings, %s', (string) ( $result['status'] ?? '' ), $findings, (string) ( $result['timestamp'] ?? '' ) );
		$pending = $this->checksumsPending( $result );

		return $pending > 0 ? sprintf( '%s, checksums pending for %d packages', $text, $pending ) : $text;
	}

	/**
	 * The wp command with the host prefix, for hints.
	 *
	 * @return string
	 */
	private function wp(): string {
		return 'wp ' . Context::prefix();
	}
}
