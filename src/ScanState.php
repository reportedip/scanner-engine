<?php
/**
 * Scan state DTO and persistence for the resumable chunk scanning.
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

use ReportedIP\Scanner\Engine\Storage\ResultStore;

/**
 * State DTO and persistence for the resumable chunk scanning.
 *
 * Manages the state files of the two scan kinds. The .json names used here are logical keys; the ResultStore stores
 * them as guarded .php files (see GuardedJson). The state lives under StoragePaths::baseDir()/state/; a cheap options
 * mirror (option scan_state_meta) allows staleness checks without file I/O.
 *
 * - file: state/file-scan-state.json + state/file-scan-queue.json (the path list is kept separate, so the actual state
 *   stays small and cheap to write)
 * - db:   state/db-scan-state.json
 */
class ScanState {

	/**
	 * Scan kind: file scan.
	 */
	public const KIND_FILE = 'file';

	/**
	 * Scan kind: database scan.
	 */
	public const KIND_DB = 'db';

	/**
	 * A state counts as orphaned when updated_at is older than 2 hours.
	 */
	public const STALE_AFTER = 2 * HOUR_IN_SECONDS;

	/**
	 * Options mirror for cheap staleness checks (autoload off). Host option key, resolved through
	 * HostInterface::optionName().
	 */
	public const META_OPTION = 'scan_state_meta';

	/**
	 * File names per scan kind.
	 */
	private const STATE_FILES = array(
		self::KIND_FILE => 'file-scan-state.json',
		self::KIND_DB   => 'db-scan-state.json',
	);

	/**
	 * File name of the file queue (relevant for KIND_FILE only).
	 */
	private const QUEUE_FILE = 'file-scan-queue.json';

	/**
	 * flock lock files per scan kind (process lock of the chunk scanner).
	 */
	private const LOCK_FILES = array(
		self::KIND_FILE => 'file-scan.lock',
		self::KIND_DB   => 'db-scan.lock',
	);

	/**
	 * @var ResultStore JSON persistence.
	 */
	private $store;

	/**
	 * Constructor.
	 *
	 * @param ResultStore|null $store Persistence backend (default: state/ directory).
	 */
	public function __construct( ?ResultStore $store = null ) {
		$this->store = $store ?? new ResultStore();
	}

	/**
	 * Creates a new file scan state (phase: enumerating).
	 *
	 * @param string               $scan_id Scan ID (pattern like ScannerEngine).
	 * @param string               $trigger Trigger: 'cron' or 'manual'.
	 * @param array<string, mixed> $options Scan options (sensitivity, scan_uploads, ...).
	 * @return array<string, mixed> Fresh state.
	 */
	public function createFileState( string $scan_id, string $trigger, array $options ): array {
		return array(
			'kind'                   => self::KIND_FILE,
			'scan_id'                => $scan_id,
			'blog_id'                => self::currentBlogId(),
			'phase'                  => 'enumerating',
			'started_at'             => time(),
			'updated_at'             => time(),
			'trigger'                => $trigger,
			'options'                => $options,
			'cursor'                 => 0,
			'total_files'            => 0,
			'scanned_files'          => 0,
			'suspicious_files'       => array(),
			'scan_paths'             => array(),
			'excluded_paths'         => array(),
			'checksum_slugs_pending' => array(),
			'chunks_run'             => 0,
			'elapsed'                => 0.0,
			'errors'                 => array(),
		);
	}

	/**
	 * Creates a new database scan state (phase: posts).
	 *
	 * @param string               $scan_id Scan ID (pattern like DatabaseScanner).
	 * @param string               $trigger Trigger: 'cron' or 'manual'.
	 * @param array<string, mixed> $options Scan options (check_posts, check_options, ...).
	 * @return array<string, mixed> Fresh state.
	 */
	public function createDbState( string $scan_id, string $trigger, array $options ): array {
		return array(
			'kind'       => self::KIND_DB,
			'scan_id'    => $scan_id,
			'blog_id'    => self::currentBlogId(),
			'phase'      => 'posts',
			'started_at' => time(),
			'updated_at' => time(),
			'trigger'    => $trigger,
			'options'    => $options,
			/**
			 * Keyset cursor per category: pattern = index into the pattern list, last_id = last processed ID (posts.ID or
			 * options.option_id).
			 */
			'cursor'     => array(
				'posts'   => array(
					'pattern' => 0,
					'last_id' => 0,
				),
				'options' => array(
					'pattern' => 0,
					'last_id' => 0,
				),
			),
			'categories' => array(
				'posts'   => array(),
				'options' => array(),
				'users'   => array(),
				'crons'   => array(),
			),
			'truncated'  => array(),
			'chunks_run' => 0,
			'elapsed'    => 0.0,
			'errors'     => array(),
		);
	}

	/**
	 * Loads the state.
	 *
	 * @param string $kind Scan-Art (KIND_FILE|KIND_DB).
	 * @return array<string, mixed>|null State, or null (no state or a corrupt one).
	 */
	public function loadState( string $kind ): ?array {
		$filename = self::siteFile( self::STATE_FILES, $kind );
		if ( $filename === null ) {
			return null;
		}

		$state = $this->store->read( $filename );
		if ( $state === null || ! isset( $state['scan_id'], $state['phase'] ) ) {
			return null;
		}

		return $state;
	}

	/**
	 * Saves the state (updates updated_at and the options mirror).
	 *
	 * @param string               $kind  Scan-Art (KIND_FILE|KIND_DB).
	 * @param array<string, mixed> $state State.
	 * @return array<string, mixed> The saved state (with a fresh updated_at).
	 */
	public function saveState( string $kind, array $state ): array {
		$filename = self::siteFile( self::STATE_FILES, $kind );
		if ( $filename === null ) {
			return $state;
		}

		$state['updated_at'] = time();
		$this->store->write( $filename, $state );
		$this->updateMeta( $kind, $state );

		return $state;
	}

	/**
	 * Deletes the state (and the queue for file scans) and removes the mirror entry.
	 *
	 * @param string $kind Scan-Art (KIND_FILE|KIND_DB).
	 * @return void
	 */
	public function deleteState( string $kind ): void {
		$filename = self::siteFile( self::STATE_FILES, $kind );
		if ( $filename === null ) {
			return;
		}

		$this->store->delete( $filename );
		if ( $kind === self::KIND_FILE ) {
			$this->store->delete( self::QUEUE_FILE );
		}

		$meta = get_option( Runtime::host()->optionName( self::META_OPTION ), array() );
		if ( is_array( $meta ) && isset( $meta[ $kind ] ) ) {
			unset( $meta[ $kind ] );
			update_option( Runtime::host()->optionName( self::META_OPTION ), $meta, false );
		}
	}

	/**
	 * Saves the file queue (ordered path list).
	 *
	 * @param array<int, string> $paths Absolute file paths.
	 * @return bool Whether the operation succeeded.
	 */
	public function saveQueue( array $paths ): bool {
		return $this->store->write( self::QUEUE_FILE, array( 'paths' => array_values( $paths ) ) );
	}

	/**
	 * Loads the file queue.
	 *
	 * @return array<int, string> Path list (empty when no queue exists).
	 */
	public function loadQueue(): array {
		$data = $this->store->read( self::QUEUE_FILE );
		if ( $data === null || ! isset( $data['paths'] ) || ! is_array( $data['paths'] ) ) {
			return array();
		}

		return array_values( array_filter( $data['paths'], 'is_string' ) );
	}

	/**
	 * Checks whether a state is orphaned (updated_at older than 2 hours).
	 *
	 * @param array<string, mixed> $state State.
	 * @return bool True when stale.
	 */
	public function isStale( array $state ): bool {
		$updated = isset( $state['updated_at'] ) ? (int) $state['updated_at'] : 0;
		return ( time() - $updated ) > self::STALE_AFTER;
	}

	/**
	 * Returns the absolute path of the flock lock file of a scan kind (the directory is ensured).
	 *
	 * @param string $kind Scan-Art (KIND_FILE|KIND_DB).
	 * @return string Absolute path, or '' for an unknown scan kind.
	 */
	public function lockFilePath( string $kind ): string {
		$name = (string) self::siteFile( self::LOCK_FILES, $kind );
		if ( $name === '' ) {
			return '';
		}

		return $this->store->lock_file_path( $name );
	}

	/**
	 * Counts a chunk start of a scan in the options mirror; the next saveState() resets the count.
	 *
	 * @param string $kind    Scan-Art.
	 * @param string $scan_id Scan ID.
	 * @return int Chunks of this scan started since its state was last saved, this one included.
	 */
	public function markChunkStarted( string $kind, string $scan_id ): int {
		$option = Runtime::host()->optionName( self::META_OPTION );
		$meta   = get_option( $option, array() );
		$meta   = is_array( $meta ) ? $meta : array();
		$entry  = is_array( $meta[ $kind ] ?? null ) ? $meta[ $kind ] : array();

		$entry['started'] = ( ( $entry['scan_id'] ?? '' ) === $scan_id ? (int) ( $entry['started'] ?? 0 ) : 0 ) + 1;
		$entry['scan_id'] = $scan_id;
		$meta[ $kind ]    = $entry;
		update_option( $option, $meta, false );

		return $entry['started'];
	}

	/**
	 * Whether the state belongs to the current site. On a network every site runs its own scan chain through its own
	 * cron option, so a site must not resume or run a scan another site started. A state written before 1.0.10 carries
	 * no site: on a network it may be any site's, so no site runs it and it ends as stale; outside a network it is the site's.
	 *
	 * @since 1.0.10
	 *
	 * @param array<string, mixed> $state State.
	 * @return bool
	 */
	public static function ownedByCurrentSite( array $state ): bool {
		if ( ! isset( $state['blog_id'] ) ) {
			return ! is_multisite();
		}
		return (int) $state['blog_id'] === self::currentBlogId();
	}

	/**
	 * ID of the current site, 1 outside a network.
	 *
	 * @return int
	 */
	private static function currentBlogId(): int {
		return is_multisite() ? (int) get_current_blog_id() : 1;
	}

	/**
	 * File name of a scan kind. The database scan reads the tables of its own site, so on a network each sub site keeps
	 * its database state and lock beside the main site's; the file tree is shared, its state stays one per network.
	 *
	 * @param array<string, string> $files File names per scan kind.
	 * @param string                $kind  Scan kind.
	 * @return string|null File name, or null for an unknown scan kind.
	 */
	private static function siteFile( array $files, string $kind ): ?string {
		$name = $files[ $kind ] ?? null;
		if ( $name === null || $kind !== self::KIND_DB || ! is_multisite() || is_main_site() ) {
			return $name;
		}

		$dot = (int) strrpos( $name, '.' );
		return substr( $name, 0, $dot ) . '-' . self::currentBlogId() . substr( $name, $dot );
	}

	/**
	 * Updates the options mirror: {file: {scan_id, phase, updated_at}, db: {...}}.
	 *
	 * @param string               $kind  Scan-Art.
	 * @param array<string, mixed> $state State.
	 * @return void
	 */
	private function updateMeta( string $kind, array $state ): void {
		$meta = get_option( Runtime::host()->optionName( self::META_OPTION ), array() );
		if ( ! is_array( $meta ) ) {
			$meta = array();
		}

		$meta[ $kind ] = array(
			'scan_id'    => isset( $state['scan_id'] ) ? (string) $state['scan_id'] : '',
			'phase'      => isset( $state['phase'] ) ? (string) $state['phase'] : '',
			'updated_at' => isset( $state['updated_at'] ) ? (int) $state['updated_at'] : time(),
		);

		update_option( Runtime::host()->optionName( self::META_OPTION ), $meta, false );
	}
}
