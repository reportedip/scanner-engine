<?php
/**
 * Tests for the ScanController (chunk scanning).
 *
 * @package    ReportedIP\Scanner
 * @subpackage Tests\Unit
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Tests\Unit;

use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use ReportedIP\Scanner\Engine\Contracts\VerifierInterface;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\ScanState;
use ReportedIP\Scanner\Engine\Scanner\FileEnumerator;
use ReportedIP\Scanner\Engine\Storage\GuardedJson;
use ReportedIP\Scanner\Engine\Storage\ResultStore;
use ReportedIP\Scanner\Engine\Tests\Support\FakeHost;
use ReportedIP\Scanner\Engine\Tests\Support\FakeVerifier;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Tests for the ScanController (chunk scanning).
 *
 * Covers the resume at the cursor, the chunk chaining through wp_schedule_single_event, scan_id ownership, finalization
 * (state cleanup) and stale finalization (status=timeout).
 */
final class ScanControllerTest extends TestCase {

	/** @var string */
	private $tmpDir;

	/** @var string */
	private $filesDir;

	/** @var array<int, string> Plugin folders created below ABSPATH. */
	private $abspathDirs = array();

	protected function setUp(): void {
		parent::setUp();

		$this->tmpDir   = sys_get_temp_dir() . '/cmsadmins-scanctrl-' . uniqid( '', true );
		$this->filesDir = $this->tmpDir . '/files';
		mkdir( $this->filesDir, 0777, true );

		Functions\when( 'wp_mkdir_p' )->alias(
			static function ( $dir ) {
				return is_dir( $dir ) || mkdir( $dir, 0777, true );
			}
		);
		Functions\when( 'get_option' )->justReturn( array() );
		Functions\when( 'update_option' )->justReturn( true );
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );
		Functions\when( 'delete_transient' )->justReturn( true );
		Functions\when( 'wp_next_scheduled' )->justReturn( false );
		Functions\when( 'wp_clear_scheduled_hook' )->justReturn( 0 );
		/**
		 * Deliberately do NOT stub wp_schedule_single_event here: catch-all stubs would shadow the specific expectations of
		 * individual tests.
		 */
		Functions\when( 'current_time' )->justReturn( '2026-07-17 12:00:00' );
	}

	protected function tearDown(): void {
		$this->removeDir( $this->tmpDir );
		foreach ( $this->abspathDirs as $dir ) {
			$this->removeDir( $dir );
		}
		parent::tearDown();
	}

	private function removeDir( string $dir ): void {
		if ( ! is_dir( $dir ) ) {
			return;
		}
		$items = scandir( $dir );
		if ( is_array( $items ) ) {
			foreach ( $items as $item ) {
				if ( $item === '.' || $item === '..' ) {
					continue;
				}
				$path = $dir . '/' . $item;
				if ( is_dir( $path ) ) {
					$this->removeDir( $path );
				} else {
					@unlink( $path );
				}
			}
		}
		@rmdir( $dir );
	}

	private function scanState(): ScanState {
		return new ScanState( new ResultStore( $this->tmpDir . '/state' ) );
	}

	/**
	 * @return object Engine fake that records scans and persistence.
	 */
	private function fakeEngine(): object {
		return new class() {
			/** @var array<int, string> */
			public $scanned = array();

			/** @var array<string, mixed>|null */
			public $persisted = null;

			/** @return array<string, mixed> */
			public function scan_single_file( string $file, array $options = array() ): array {
				$this->scanned[] = $file;
				return array(
					'file'          => basename( $file ),
					'size'          => 10,
					'modified'      => '2026-07-17 10:00:00',
					'matches'       => array(),
					'hash'          => md5( $file ),
					'hash_verified' => false,
					'hash_source'   => 'none',
				);
			}

			/**
			 * Records the persisted result.
			 */
			public function persist_scan_result( array $result ): void {
				$this->persisted = $result;
			}
		};
	}

	/**
	 * @return object DB scanner fake (empty categories, persistence recording).
	 */
	private function fakeDbScanner(): object {
		return new class() {
			/** @var array<string, mixed>|null */
			public $persisted = null;

			/** @return array<string, mixed> */
			public function get_post_patterns(): array {
				return array();
			}

			/** @return array<string, mixed> */
			public function get_option_patterns(): array {
				return array();
			}

			/**
			 * Returns no admin findings.
			 */
			public function check_recent_admin_users( int $days = 30 ): array {
				return array();
			}

			/**
			 * Returns no cron findings.
			 */
			public function check_suspicious_crons(): array {
				return array();
			}

			/**
			 * Records the persisted result.
			 */
			public function persist_scan_result( array $result ): void {
				$this->persisted = $result;
			}
		};
	}

	/**
	 * @return object Whitelist manager fake without HTTP.
	 */
	private function fakeWhitelistManager(): object {
		return new class() {
			/** @var bool */
			public $fetchingEnabled = true;

			/**
			 * Records the fetching switch.
			 */
			public function set_checksum_fetching( bool $enabled ): void {
				$this->fetchingEnabled = $enabled;
			}

			/** @return array<int, string> */
			public function get_pending_checksum_slugs(): array {
				return array();
			}

			/**
			 * Fetches nothing.
			 */
			public function fetch_checksums_for_slug( string $kind, string $slug ): bool {
				return false;
			}

			/** @return array<string, mixed> */
			public function get_hash_verification( string $path, string $hash ): array {
				return array(
					'verified' => false,
					'source'   => 'none',
				);
			}
		};
	}

	/**
	 * Whitelist manager double that counts the checksum fetches and records how it was asked.
	 *
	 * @param array<string, bool> $verified Absolute paths whose checksum matches.
	 * @return object
	 */
	private function countingWhitelistManager( array $verified = array() ): object {
		return new class( $verified ) {
			/** @var array<int, string> Fetched slug keys in call order. */
			public $fetched = array();

			/** @var array<string, bool> Slug keys whose fetch went unanswered. */
			public $outages = array();

			/** @var array<string, bool> Slug keys of a fresh wordpress.org release still without its checksum set. */
			public $awaiting = array();

			/** @var array<int, string>|null Relative paths wordpress.org could vouch for; null for every path. */
			public $known = null;

			/** @var bool */
			public $fetchingEnabled = true;

			/** @var array<int, array{0: string, 1: bool}> Asked paths with the fetching switch at that moment. */
			public $asked = array();

			/** @var array<string, bool> */
			private $verified;

			/**
			 * @param array<string, bool> $verified Absolute paths whose checksum matches.
			 */
			public function __construct( array $verified ) {
				$this->verified = $verified;
			}

			/**
			 * Records the fetching switch.
			 */
			public function set_checksum_fetching( bool $enabled ): void {
				$this->fetchingEnabled = $enabled;
			}

			/** @return array<int, string> */
			public function get_pending_checksum_slugs(): array {
				return array();
			}

			/**
			 * Counts the fetch; wordpress.org stays unreachable.
			 */
			public function fetch_checksums_for_slug( string $kind, string $slug ): bool {
				$this->fetched[] = $kind . ':' . $slug;
				return false;
			}

			/**
			 * Whether the fetch of a slug went unanswered.
			 */
			public function has_checksum_outage( string $slugKey ): bool {
				return isset( $this->outages[ $slugKey ] );
			}

			/**
			 * Whether the release of a slug waits for its checksum set.
			 */
			public function checksums_pending_for( string $slugKey ): bool {
				return isset( $this->awaiting[ $slugKey ] );
			}

			/**
			 * Whether wordpress.org could vouch for the path.
			 */
			public function is_known_package_path( string $path ): bool {
				if ( null === $this->known ) {
					return true;
				}
				foreach ( $this->known as $relative ) {
					if ( substr( str_replace( '\\', '/', $path ), -strlen( $relative ) ) === $relative ) {
						return true;
					}
				}
				return false;
			}

			/**
			 * Reason of the outage.
			 */
			public function get_checksum_outage_reason(): string {
				return array() === $this->outages ? '' : 'cURL error 7: Failed to connect';
			}

			/** @return array<string, mixed> */
			public function get_hash_verification( string $path, string $hash ): array {
				$this->asked[] = array( $path, $this->fetchingEnabled );
				return array(
					'verified' => isset( $this->verified[ $path ] ),
					'source'   => isset( $this->verified[ $path ] ) ? 'wp_plugin' : 'none',
				);
			}
		};
	}

	/**
	 * File state in the verifying phase: one critical signature finding per file, every slug still without checksums.
	 *
	 * @param ScanState          $scanState    State persistence.
	 * @param string             $scanId       Scan ID.
	 * @param array<string, int> $filesPerSlug Plugin slug => number of flagged files.
	 * @return array<string, mixed>
	 */
	private function verifyingState( ScanState $scanState, string $scanId, array $filesPerSlug ): array {
		$state          = $scanState->createFileState( $scanId, 'cron', array() );
		$state['phase'] = 'verifying';

		foreach ( $filesPerSlug as $slug => $count ) {
			for ( $i = 0; $i < $count; $i++ ) {
				$state['suspicious_files'][] = array(
					'file'    => 'wp-content/plugins/' . $slug . '/file-' . $i . '.php',
					'hash'    => md5( $slug . $i ),
					'matches' => array(
						array(
							'type'     => 'php_eval',
							'severity' => 'critical',
						),
					),
				);
			}
			$state['checksum_slugs_pending'][] = 'plugin:' . $slug;
		}

		$scanState->saveState( ScanState::KIND_FILE, $state );

		return $state;
	}

	/**
	 * @return array<int, string> Created test file paths.
	 */
	private function createScanFiles( int $count ): array {
		$paths = array();
		for ( $i = 0; $i < $count; $i++ ) {
			$path = $this->filesDir . '/file-' . $i . '.php';
			file_put_contents( $path, "<?php echo {$i};\n" );
			$paths[] = $path;
		}
		return $paths;
	}

	/**
	 * Chunk resumes at the cursor and schedules the next chunk.
	 *
	 * @return void
	 */
	public function test_chunk_resumes_at_the_cursor_and_schedules_the_next_chunk(): void {
		/** Budget 0: guarantees exactly one file per chunk (minimum progress). */
		Filters\expectApplied( 'reportedip_scanner_chunk_budget' )->andReturn( 0 );

		Functions\expect( 'wp_schedule_single_event' )
			->once()
			->with( \Mockery::type( 'int' ), 'test_scan_chunk', array( 'scan_resume' ) )
			->andReturn( true );

		$scanState = $this->scanState();
		$files     = $this->createScanFiles( 3 );

		$state                  = $scanState->createFileState( 'scan_resume', 'cron', array( 'max_file_size' => 5 * 1024 * 1024 ) );
		$state['phase']         = 'scanning';
		$state['cursor']        = 1;
		$state['scanned_files'] = 1;
		$state['total_files']   = 3;
		$scanState->saveState( ScanState::KIND_FILE, $state );
		$scanState->saveQueue( $files );

		$engine     = $this->fakeEngine();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $this->fakeWhitelistManager(), $scanState );

		$controller->runChunk( ScanState::KIND_FILE, 'scan_resume' );

		/** Exactly the file at the cursor was scanned, the cursor advanced by 1. */
		self::assertSame( array( $files[1] ), $engine->scanned );

		$reloaded = $scanState->loadState( ScanState::KIND_FILE );
		self::assertIsArray( $reloaded );
		self::assertSame( 2, $reloaded['cursor'] );
		self::assertSame( 2, $reloaded['scanned_files'] );
		self::assertSame( 'scanning', $reloaded['phase'] );
	}

	/**
	 * Lets get_option() and update_option() keep their values for the test, as the dead-chunk count needs.
	 *
	 * @return void
	 */
	private function persistentOptions(): void {
		$options = array();
		Functions\when( 'get_option' )->alias(
			static function ( string $name, $fallback = false ) use ( &$options ) {
				return $options[ $name ] ?? $fallback;
			}
		);
		Functions\when( 'update_option' )->alias(
			static function ( string $name, $value ) use ( &$options ): bool {
				$options[ $name ] = $value;
				return true;
			}
		);
	}

	/**
	 * A chunk that dies schedules its successor before the work, and the fourth attempt after three dead ones closes the
	 * scan as timeout instead of retrying every minute. Shown with the database scan, whose phases have no file to skip.
	 *
	 * @return void
	 */
	public function test_dead_chunks_keep_a_successor_and_end_as_timeout(): void {
		$this->persistentOptions();
		Functions\expect( 'wp_schedule_single_event' )
			->times( 3 )
			->with( \Mockery::type( 'int' ), 'test_db_scan_chunk', array( 'db_dies' ) )
			->andReturn( true );

		$scanState = $this->scanState();
		$state     = $scanState->createDbState( 'db_dies', 'cron', array( 'check_posts' => true ) );
		$scanState->saveState( ScanState::KIND_DB, $state );

		$dbScanner  = new class() {
			/** @var array<string, mixed>|null */
			public $persisted = null;

			/**
			 * Dies like a request killed by the host.
			 *
			 * @return array<string, mixed>
			 * @throws \RuntimeException Always.
			 */
			public function get_post_patterns(): array {
				throw new \RuntimeException( 'killed' );
			}

			/**
			 * Records the persisted result.
			 */
			public function persist_scan_result( array $result ): void {
				$this->persisted = $result;
			}
		};
		$controller = new ScanController( $this->fakeEngine(), $dbScanner, $this->fakeWhitelistManager(), $scanState );

		for ( $attempt = 1; $attempt <= 3; $attempt++ ) {
			try {
				$controller->runChunk( ScanState::KIND_DB, 'db_dies' );
				self::fail( 'the chunk should have died' );
			} catch ( \RuntimeException $error ) {
				self::assertSame( 'killed', $error->getMessage() );
			}
		}
		self::assertNull( $dbScanner->persisted );

		$controller->runChunk( ScanState::KIND_DB, 'db_dies' );

		self::assertIsArray( $dbScanner->persisted );
		self::assertSame( 'timeout', $dbScanner->persisted['status'] );
		self::assertNull( $scanState->loadState( ScanState::KIND_DB ) );
	}

	/**
	 * A file that kills the chunk (here an exception, on a host a fatal for memory or time) cannot pin the scan: the chunk
	 * after a death saves the state before each file, so the file it dies on is known, and the next chunk skips that file
	 * with the finding scan_aborted and scans the rest.
	 *
	 * @return void
	 */
	public function test_a_file_that_kills_the_chunk_is_skipped_with_a_finding(): void {
		$this->persistentOptions();
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );
		Functions\when( 'wp_normalize_path' )->alias( static fn( string $path ): string => str_replace( '\\', '/', $path ) );

		$scanState      = $this->scanState();
		$files          = $this->createScanFiles( 3 );
		$state          = $scanState->createFileState( 'scan_killer', 'cron', array( 'max_file_size' => 5 * 1024 * 1024 ) );
		$state['phase'] = 'scanning';
		$scanState->saveState( ScanState::KIND_FILE, $state );
		$scanState->saveQueue( $files );

		$engine     = new class( $files[1] ) {
			/** @var array<int, string> */
			public $scanned = array();

			/**
			 * Builds the double.
			 *
			 * @param string $killer The file that kills every chunk.
			 */
			public function __construct( private string $killer ) {
			}

			/**
			 * Dies on the killer file like a chunk the host ends, scans every other file clean.
			 *
			 * @return array<string, mixed>
			 * @throws \RuntimeException On the killer file.
			 */
			public function scan_single_file( string $file, array $options = array() ): array {
				if ( $file === $this->killer ) {
					throw new \RuntimeException( 'killed' );
				}
				$this->scanned[] = $file;

				return array(
					'file'    => basename( $file ),
					'matches' => array(),
					'hash'    => md5( $file ),
				);
			}

			/**
			 * Records nothing.
			 */
			public function persist_scan_result( array $result ): void {
			}
		};
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $this->fakeWhitelistManager(), $scanState );

		foreach ( array( 'first chunk', 'careful chunk' ) as $chunk ) {
			try {
				$controller->runChunk( ScanState::KIND_FILE, 'scan_killer' );
				self::fail( 'the ' . $chunk . ' should have died' );
			} catch ( \RuntimeException $error ) {
				self::assertSame( 'killed', $error->getMessage() );
			}
		}
		$died = $scanState->loadState( ScanState::KIND_FILE );
		self::assertIsArray( $died );
		self::assertSame( 1, $died['pending_file'], 'the careful chunk saved the file it died on' );

		Filters\expectApplied( 'reportedip_scanner_chunk_budget' )->andReturn( 0 );
		$controller->runChunk( ScanState::KIND_FILE, 'scan_killer' );

		$after = $scanState->loadState( ScanState::KIND_FILE );
		self::assertIsArray( $after );
		self::assertArrayNotHasKey( 'pending_file', $after );
		self::assertSame( 3, $after['cursor'], 'the killer is skipped and the file behind it scanned' );
		self::assertSame( array( $files[0], $files[0], $files[2] ), $engine->scanned );
		$skipped = $after['suspicious_files'][0];
		self::assertSame( 'scan_aborted', $skipped['matches'][0]['type'] );
		self::assertSame( 'high', $skipped['matches'][0]['severity'] );
		self::assertSame( md5_file( $files[1] ), $skipped['hash'] );
		self::assertStringEndsWith( 'file-1.php', $skipped['file'] );
	}

	/**
	 * A careful chunk that scanned its last file and dies later (here in verifying, where the checksum and verdict calls
	 * run) blames no file: it saves once more after the loop without pending_file, so two deaths in verifying never turn
	 * the last file into scan_aborted.
	 *
	 * @return void
	 */
	public function test_a_death_after_the_files_blames_no_file(): void {
		$this->persistentOptions();
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );
		Functions\when( 'wp_normalize_path' )->alias( static fn( string $path ): string => str_replace( '\\', '/', $path ) );

		$scanState      = $this->scanState();
		$files          = $this->createScanFiles( 2 );
		$state          = $scanState->createFileState( 'scan_verify_dies', 'cron', array( 'max_file_size' => 5 * 1024 * 1024 ) );
		$state['phase'] = 'scanning';
		$scanState->saveState( ScanState::KIND_FILE, $state );
		$scanState->saveQueue( $files );

		$verifier   = new class() implements \ReportedIP\Scanner\Engine\Contracts\VerifierInterface {
			/** @var int */
			public $calls = 0;

			/**
			 * Always ready.
			 */
			public function isReady(): bool {
				return true;
			}

			/**
			 * No reason to refuse.
			 */
			public function readinessMessage(): string {
				return '';
			}

			/**
			 * Dies twice like a chunk the host kills during the verdict calls.
			 *
			 * @param array<string, mixed> $state State.
			 * @return array<string, mixed>
			 * @throws \RuntimeException The first two times.
			 */
			public function lookupVerdicts( array $state ): array {
				if ( ++$this->calls <= 2 ) {
					throw new \RuntimeException( 'killed' );
				}
				return $state;
			}

			/**
			 * Leaves the file findings as they are.
			 *
			 * @param array<string, mixed> $state State.
			 * @return array<string, mixed>
			 */
			public function verifyFileFindings( array $state ): array {
				return $state;
			}

			/**
			 * Leaves the database findings as they are.
			 *
			 * @param array<string, mixed> $state State.
			 * @return array<string, mixed>
			 */
			public function verifyDbFindings( array $state ): array {
				return $state;
			}
		};
		$engine     = $this->fakeEngine();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $this->fakeWhitelistManager(), $scanState, null, $verifier );

		foreach ( array( 'first chunk', 'careful chunk' ) as $chunk ) {
			try {
				$controller->runChunk( ScanState::KIND_FILE, 'scan_verify_dies' );
				self::fail( 'the ' . $chunk . ' should have died' );
			} catch ( \RuntimeException $error ) {
				self::assertSame( 'killed', $error->getMessage() );
			}
		}
		$died = $scanState->loadState( ScanState::KIND_FILE );
		self::assertIsArray( $died );
		self::assertArrayNotHasKey( 'pending_file', $died, 'the careful chunk cleared the mark after its last file' );
		self::assertSame( 'verifying', $died['phase'] );

		$controller->runChunk( ScanState::KIND_FILE, 'scan_verify_dies' );

		self::assertIsArray( $engine->persisted );
		self::assertNotContains( 'scan_aborted', array_column( array_merge( ...array_column( (array) ( $engine->persisted['suspicious_files'] ?? array() ), 'matches' ) ?: array( array() ) ), 'type' ) );
		self::assertSame( array( $files[0], $files[1], $files[0], $files[1] ), $engine->scanned, 'each chunk scanned both files, none was skipped' );
	}

	/**
	 * The checksum slugs a careful chunk found missing before it died survive in its saves, so the files of that package
	 * still get the checksum relief after the skip.
	 *
	 * @return void
	 */
	public function test_pending_checksum_slugs_survive_a_careful_death(): void {
		$this->persistentOptions();
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );
		Functions\when( 'wp_normalize_path' )->alias( static fn( string $path ): string => str_replace( '\\', '/', $path ) );

		$scanState      = $this->scanState();
		$files          = $this->createScanFiles( 3 );
		$state          = $scanState->createFileState( 'scan_slugs', 'cron', array( 'max_file_size' => 5 * 1024 * 1024 ) );
		$state['phase'] = 'scanning';
		$scanState->saveState( ScanState::KIND_FILE, $state );
		$scanState->saveQueue( $files );

		$whitelist  = new class() {
			/** @var array<int, string> */
			public $pending = array();

			/**
			 * Ignores the fetching switch.
			 */
			public function set_checksum_fetching( bool $enabled ): void {
			}

			/** @return array<int, string> */
			public function get_pending_checksum_slugs(): array {
				return $this->pending;
			}
		};
		$engine     = new class( $files[1], $whitelist ) {
			/**
			 * Builds the double.
			 *
			 * @param string $killer    File that kills every chunk.
			 * @param object $whitelist Whitelist double that records a missing checksum per scanned file.
			 */
			public function __construct( private string $killer, private object $whitelist ) {
			}

			/**
			 * The first file misses the checksums of plugin:alpha; the killer dies.
			 *
			 * @return array<string, mixed>
			 * @throws \RuntimeException On the killer file.
			 */
			public function scan_single_file( string $file, array $options = array() ): array {
				if ( $file === $this->killer ) {
					throw new \RuntimeException( 'killed' );
				}
				$this->whitelist->pending = array( 'plugin:alpha' );

				return array(
					'file'    => basename( $file ),
					'matches' => array(),
					'hash'    => md5( $file ),
				);
			}

			/**
			 * Records nothing.
			 */
			public function persist_scan_result( array $result ): void {
			}
		};
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $whitelist, $scanState );

		foreach ( array( 'first chunk', 'careful chunk' ) as $chunk ) {
			try {
				$controller->runChunk( ScanState::KIND_FILE, 'scan_slugs' );
				self::fail( 'the ' . $chunk . ' should have died' );
			} catch ( \RuntimeException $error ) {
				self::assertSame( 'killed', $error->getMessage() );
			}
		}
		$died = $scanState->loadState( ScanState::KIND_FILE );
		self::assertIsArray( $died );
		self::assertSame( array( 'plugin:alpha' ), $died['checksum_slugs_pending'], 'the careful save kept the slug of the first file' );

		$whitelist->pending = array();
		Filters\expectApplied( 'reportedip_scanner_chunk_budget' )->andReturn( 0 );
		$controller->runChunk( ScanState::KIND_FILE, 'scan_slugs' );

		$after = $scanState->loadState( ScanState::KIND_FILE );
		self::assertIsArray( $after );
		self::assertSame( 'scan_aborted', $after['suspicious_files'][0]['matches'][0]['type'] );
		self::assertContains( 'plugin:alpha', $after['checksum_slugs_pending'] );
	}

	/**
	 * A running scan whose next chunk event got lost gets it planned again, once: not while the event exists, not while a
	 * chunk holds the lock, not without a running scan.
	 *
	 * @return void
	 */
	public function test_a_lost_chunk_event_is_planned_again_once(): void {
		$planned = array();
		Functions\when( 'wp_schedule_single_event' )->alias(
			static function ( int $time, string $hook, array $args ) use ( &$planned ): bool {
				$planned[] = array( $hook, $args );
				return true;
			}
		);
		Functions\when( 'wp_next_scheduled' )->alias(
			static function ( string $hook, array $args = array() ) use ( &$planned ) {
				return in_array( array( $hook, $args ), $planned, true ) ? time() + 60 : false;
			}
		);

		$scanState = $this->scanState();
		self::assertSame( array(), ScanController::resumeLostChunks( $scanState ), 'no running scan' );

		$scanState->saveState( ScanState::KIND_DB, $scanState->createDbState( 'db_scan_lost', 'cron', array() ) );

		$lock = fopen( $scanState->lockFilePath( ScanState::KIND_DB ), 'c' );
		self::assertIsResource( $lock );
		flock( $lock, LOCK_EX );
		self::assertSame( array(), ScanController::resumeLostChunks( $scanState ), 'a chunk holds the lock' );
		flock( $lock, LOCK_UN );
		fclose( $lock );

		self::assertSame( array( ScanState::KIND_DB ), ScanController::resumeLostChunks( $scanState ) );
		self::assertSame( array(), ScanController::resumeLostChunks( $scanState ), 'planned already' );
		self::assertSame( array( array( 'test_db_scan_chunk', array( 'db_scan_lost' ) ) ), $planned );
	}

	/**
	 * Chunk refuses a foreign scan id.
	 *
	 * @return void
	 */
	public function test_chunk_refuses_a_foreign_scan_id(): void {
		Functions\expect( 'wp_schedule_single_event' )->never();

		$scanState = $this->scanState();
		$files     = $this->createScanFiles( 1 );

		$state          = $scanState->createFileState( 'scan_owner', 'cron', array() );
		$state['phase'] = 'scanning';
		$scanState->saveState( ScanState::KIND_FILE, $state );
		$scanState->saveQueue( $files );

		$engine     = $this->fakeEngine();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $this->fakeWhitelistManager(), $scanState );

		$controller->runChunk( ScanState::KIND_FILE, 'scan_fremd' );

		self::assertSame( array(), $engine->scanned );

		$reloaded = $scanState->loadState( ScanState::KIND_FILE );
		self::assertIsArray( $reloaded );
		self::assertSame( 0, $reloaded['cursor'] );
	}

	/**
	 * Finalize deletes state and calls the callback.
	 *
	 * @return void
	 */
	public function test_finalize_deletes_state_and_calls_the_callback(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );
		/** The successor planned before the last chunk would only run into a missing state. */
		$cleared = array();
		Functions\when( 'wp_clear_scheduled_hook' )->alias(
			static function ( string $hook, array $args ) use ( &$cleared ): int {
				$cleared[] = array( $hook, $args );
				return 1;
			}
		);

		$scanState = $this->scanState();

		$state                   = $scanState->createFileState( 'scan_final', 'manual', array( 'sensitivity' => 'standard' ) );
		$state['phase']          = 'finalizing';
		$state['scanned_files']  = 7;
		$state['total_files']    = 7;
		$state['scan_paths']     = array( '/wp' );
		$state['excluded_paths'] = array( '/vendor/' );
		$scanState->saveState( ScanState::KIND_FILE, $state );

		$engine     = $this->fakeEngine();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $this->fakeWhitelistManager(), $scanState );

		$callbackCalls = array();
		$controller->setFinalizeCallback(
			static function ( string $kind, array $result, string $trigger ) use ( &$callbackCalls ): void {
				$callbackCalls[] = array( $kind, $result['status'], $trigger );
			}
		);

		$controller->runChunk( ScanState::KIND_FILE, 'scan_final' );

		/** Persisted through the engine, state deleted, callback with trigger. */
		self::assertIsArray( $engine->persisted );
		self::assertSame( 'scan_final', $engine->persisted['scan_id'] );
		self::assertSame( 'clean', $engine->persisted['status'] );
		self::assertFalse( $engine->persisted['timed_out'] );
		self::assertNull( $scanState->loadState( ScanState::KIND_FILE ) );
		self::assertSame( array( array( 'file', 'clean', 'manual' ) ), $callbackCalls );
		self::assertSame( array( array( 'test_scan_chunk', array( 'scan_final' ) ) ), $cleared );
	}

	/**
	 * Stale finalize produces a timeout without callback.
	 *
	 * @return void
	 */
	public function test_stale_finalize_produces_a_timeout_without_callback(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );

		$scanState = $this->scanState();

		$state                  = $scanState->createFileState( 'scan_stale', 'cron', array() );
		$state['phase']         = 'scanning';
		$state['scanned_files'] = 3;
		$scanState->saveState( ScanState::KIND_FILE, $state );

		/**
		 * Age updated_at artificially (saveState would stamp it fresh otherwise). The store is guarded as .php (see
		 * GuardedJson).
		 */
		$storage           = $this->tmpDir . '/state/file-scan-state.php';
		$raw               = GuardedJson::decode( (string) file_get_contents( $storage ) );
		$raw['updated_at'] = time() - ( 3 * HOUR_IN_SECONDS );
		file_put_contents( $storage, (string) GuardedJson::encode( $raw ) );

		$engine     = $this->fakeEngine();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $this->fakeWhitelistManager(), $scanState );

		$callbackCalls = 0;
		$controller->setFinalizeCallback(
			static function () use ( &$callbackCalls ): void {
				$callbackCalls++;
			}
		);

		self::assertTrue( $scanState->isStale( $scanState->loadState( ScanState::KIND_FILE ) ) );

		$controller->finalizeStale( ScanState::KIND_FILE );

		self::assertIsArray( $engine->persisted );
		self::assertSame( 'timeout', $engine->persisted['status'] );
		self::assertTrue( $engine->persisted['timed_out'] );
		self::assertSame( 3, $engine->persisted['scanned_files'] );
		self::assertNull( $scanState->loadState( ScanState::KIND_FILE ) );
		self::assertSame( 0, $callbackCalls );
	}

	/**
	 * The verifying phase of both scan kinds goes through the injected verifier.
	 *
	 * @return void
	 */
	public function test_verifying_phase_delegates_to_the_verifier(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );
		$scanState = $this->scanState();
		$verifier  = new FakeVerifier();

		$state          = $scanState->createFileState( 'scan_verify', 'cron', array() );
		$state['phase'] = 'verifying';
		$scanState->saveState( ScanState::KIND_FILE, $state );

		$engine     = $this->fakeEngine();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $this->fakeWhitelistManager(), $scanState, null, $verifier );
		$controller->runChunk( ScanState::KIND_FILE, 'scan_verify' );

		self::assertSame( array( 'lookupVerdicts', 'verifyFileFindings' ), $verifier->calls );
		self::assertIsArray( $engine->persisted );

		$state          = $scanState->createDbState( 'db_scan_verify', 'cron', array() );
		$state['phase'] = 'verifying';
		$scanState->saveState( ScanState::KIND_DB, $state );

		$controller->runChunk( ScanState::KIND_DB, 'db_scan_verify' );

		self::assertSame( array( 'lookupVerdicts', 'verifyFileFindings', 'verifyDbFindings' ), $verifier->calls );
	}

	/**
	 * Twelve flagged packages need three verifying chunks of at most five fetches; each package is fetched once although
	 * wordpress.org never answers, and the lazy checksum loader may not fetch on its own meanwhile.
	 *
	 * @return void
	 */
	public function test_verifying_phase_continues_until_all_slugs_are_fetched(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );

		$prefix              = 'ctl' . substr( md5( uniqid( '', true ) ), 0, 8 ) . '-';
		$this->abspathDirs[] = ABSPATH . 'wp-content/plugins/' . $prefix . '0';
		$filesPerSlug        = array();
		for ( $i = 0; $i < 12; $i++ ) {
			$filesPerSlug[ $prefix . $i ] = 1;
		}
		mkdir( $this->abspathDirs[0], 0777, true );
		file_put_contents( $this->abspathDirs[0] . '/file-0.php', "<?php\n" );

		$scanState  = $this->scanState();
		$whitelist  = $this->countingWhitelistManager();
		$engine     = $this->fakeEngine();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $whitelist, $scanState );
		$this->verifyingState( $scanState, 'scan_twelve', $filesPerSlug );

		$controller->runChunk( ScanState::KIND_FILE, 'scan_twelve' );
		self::assertCount( 5, $whitelist->fetched );
		$state = $scanState->loadState( ScanState::KIND_FILE );
		self::assertIsArray( $state );
		self::assertSame( 'verifying', $state['phase'] );
		self::assertCount( 7, $state['checksum_slugs_pending'] );

		$controller->runChunk( ScanState::KIND_FILE, 'scan_twelve' );
		self::assertCount( 10, $whitelist->fetched );
		self::assertNull( $engine->persisted );

		$controller->runChunk( ScanState::KIND_FILE, 'scan_twelve' );
		self::assertCount( 12, $whitelist->fetched );
		self::assertCount( 12, array_unique( $whitelist->fetched ) );
		self::assertNull( $scanState->loadState( ScanState::KIND_FILE ) );
		self::assertIsArray( $engine->persisted );
		self::assertCount( 12, $engine->persisted['suspicious_files'] );
		self::assertArrayNotHasKey( 'checksums_pending', $engine->persisted['verification'] );

		self::assertSame( array( array( $this->abspathDirs[0] . '/file-0.php', false ) ), $whitelist->asked );
		self::assertTrue( $whitelist->fetchingEnabled );
	}

	/**
	 * Of 40 flagged packages the 30 with the most findings are fetched; the files of the other ten stay unverified, even
	 * with a critical signature, and the result counts the packages left for the next scan.
	 *
	 * @return void
	 */
	public function test_verifying_phase_caps_slugs_and_marks_the_rest_unverified(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );

		$filesPerSlug = array();
		for ( $i = 0; $i < 40; $i++ ) {
			$filesPerSlug[ sprintf( 'p%02d', $i ) ] = $i < 10 ? 1 : 2;
		}

		$scanState  = $this->scanState();
		$whitelist  = $this->countingWhitelistManager();
		$engine     = $this->fakeEngine();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $whitelist, $scanState );
		$this->verifyingState( $scanState, 'scan_forty', $filesPerSlug );

		for ( $chunk = 0; $chunk < 20 && $scanState->loadState( ScanState::KIND_FILE ) !== null; $chunk++ ) {
			$controller->runChunk( ScanState::KIND_FILE, 'scan_forty' );
		}

		self::assertIsArray( $engine->persisted );
		self::assertCount( 30, $whitelist->fetched );
		self::assertSame( array(), array_diff( $whitelist->fetched, array_map( static fn( int $i ): string => sprintf( 'plugin:p%02d', $i ), range( 10, 39 ) ) ) );
		self::assertSame( 10, $engine->persisted['verification']['checksums_pending'] );

		foreach ( $engine->persisted['suspicious_files'] as $file ) {
			$slug = (int) substr( explode( '/', $file['file'] )[2], 1 );
			if ( $slug < 10 ) {
				self::assertSame( 'unverified', $file['verify_status'], $file['file'] );
				self::assertSame( 'checksums_pending', $file['verify_reason'], $file['file'] );
			} else {
				self::assertSame( 'unknown', $file['verify_status'], $file['file'] );
				self::assertArrayNotHasKey( 'verify_reason', $file );
			}
		}
	}

	/**
	 * Core covers uploads, root and mu-plugins files, so it is fetched even when it ranks behind 35 plugins: an uploads
	 * webshell keeps its signature verdict and only plugins fall under the cap.
	 *
	 * @return void
	 */
	public function test_core_is_fetched_outside_the_slug_cap(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );

		$filesPerSlug = array();
		for ( $i = 0; $i < 35; $i++ ) {
			$filesPerSlug[ sprintf( 'p%02d', $i ) ] = 2;
		}

		$scanState  = $this->scanState();
		$whitelist  = $this->countingWhitelistManager();
		$engine     = $this->fakeEngine();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $whitelist, $scanState );

		$state                             = $this->verifyingState( $scanState, 'scan_core', $filesPerSlug );
		$state['suspicious_files'][]       = array(
			'file'    => 'wp-content/uploads/2026/11/cache.php',
			'hash'    => md5( 'webshell' ),
			'matches' => array(
				array(
					'type'     => 'php_eval',
					'severity' => 'critical',
				),
			),
		);
		$state['checksum_slugs_pending'][] = 'core';
		$scanState->saveState( ScanState::KIND_FILE, $state );

		for ( $chunk = 0; $chunk < 20 && $scanState->loadState( ScanState::KIND_FILE ) !== null; $chunk++ ) {
			$controller->runChunk( ScanState::KIND_FILE, 'scan_core' );
		}

		self::assertIsArray( $engine->persisted );
		self::assertContains( 'core:core', $whitelist->fetched );
		self::assertCount( 31, $whitelist->fetched );
		self::assertSame( 5, $engine->persisted['verification']['checksums_pending'] );

		$uploads = array_values( array_filter( $engine->persisted['suspicious_files'], static fn( array $file ): bool => strpos( $file['file'], 'wp-content/uploads/' ) === 0 ) );
		self::assertCount( 1, $uploads );
		self::assertArrayNotHasKey( 'verify_reason', $uploads[0] );
		self::assertSame( 'unknown', $uploads[0]['verify_status'] );
	}

	/**
	 * wordpress.org does not answer for core: a strong hit in wp-includes waits unverified, the same hit in uploads or
	 * in the root stays unknown and is mailed, because no checksum could have cleared it.
	 *
	 * @return void
	 */
	public function test_core_outage_leaves_only_core_paths_unverified(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );

		$scanState          = $this->scanState();
		$whitelist          = $this->countingWhitelistManager();
		$whitelist->outages = array( 'core' => true );
		$engine             = $this->fakeEngine();
		$controller         = new ScanController( $engine, $this->fakeDbScanner(), $whitelist, $scanState );

		$state                           = $scanState->createFileState( 'scan_outage', 'cron', array() );
		$state['phase']                  = 'verifying';
		$state['checksum_slugs_pending'] = array( 'core' );
		foreach ( array( 'wp-includes/assets/script-loader-packages.php', 'wp-admin/includes/file.php', 'wp-content/uploads/2026/11/cache.php', 'shell.php', 'wp-content/mu-plugins/loader.php' ) as $path ) {
			$state['suspicious_files'][] = array(
				'file'    => $path,
				'hash'    => md5( $path ),
				'matches' => array(
					array(
						'type'     => 'php_eval',
						'severity' => 'critical',
					),
				),
			);
		}
		$scanState->saveState( ScanState::KIND_FILE, $state );

		$controller->runChunk( ScanState::KIND_FILE, 'scan_outage' );

		self::assertIsArray( $engine->persisted );
		self::assertSame(
			array(
				'wp-includes/assets/script-loader-packages.php' => 'unverified',
				'wp-admin/includes/file.php'                    => 'unverified',
				'wp-content/uploads/2026/11/cache.php'          => 'unknown',
				'shell.php'                                     => 'unknown',
				'wp-content/mu-plugins/loader.php'              => 'unknown',
			),
			array_column( $engine->persisted['suspicious_files'], 'verify_status', 'file' )
		);
		self::assertSame( 'infected', $engine->persisted['status'] );

		/** Without the checksums an original core file cannot be told from a changed one: medium at most, with the reason. */
		self::assertSame(
			array(
				'wp-includes/assets/script-loader-packages.php' => 'medium',
				'wp-admin/includes/file.php'                    => 'medium',
				'wp-content/uploads/2026/11/cache.php'          => 'critical',
				'shell.php'                                     => 'critical',
				'wp-content/mu-plugins/loader.php'              => 'critical',
			),
			array_map( static fn( array $file ): string => $file['matches'][0]['severity'], array_column( $engine->persisted['suspicious_files'], null, 'file' ) )
		);
		self::assertSame( 2, $engine->persisted['verification']['checksums_unavailable'] );
		self::assertSame( 'cURL error 7: Failed to connect', $engine->persisted['verification']['checksums_unavailable_reason'] );
	}

	/**
	 * Only a file wordpress.org could vouch for waits for the checksums and is capped at medium: a known core or plugin path
	 * without a strong class. A backdoor or web shell signature, a feed hash and a foreign file in a wp.org package folder
	 * stay critical and are mailed. A verifier other than the NullVerifier (the cloud) caps nothing.
	 *
	 * @return void
	 */
	public function test_outage_caps_only_files_wordpress_org_could_vouch_for(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );

		$files = array(
			'wp-includes/known.php'                 => array( 'php_obfuscate_eval_comment', 'obfuscation' ),
			'wp-includes/known-shell.php'           => array( 'php_webshell_filesman', 'backdoor' ),
			'wp-includes/known-passthru.php'        => array( 'php_backdoor_passthru', 'shell' ),
			'wp-content/plugins/akismet/known.php'  => array( 'php_obfuscate_eval_comment', 'obfuscation' ),
			'wp-content/plugins/akismet/x.php'      => array( 'php_obfuscate_eval_comment', 'obfuscation' ),
			'wp-content/plugins/akismet/feed.php'   => array( 'feed_confirmed_malware', '' ),
			'wp-content/plugins/akismet/died.php'   => array( 'scan_aborted', '' ),
			'wp-content/themes/parent/known.php'    => array( 'php_obfuscate_eval_comment', 'obfuscation' ),
			'wp-content/themes/parent/shell.php'    => array( 'php_webshell_filesman', 'backdoor' ),
			'wp-content/themes/parent/dropped.php'  => array( 'php_obfuscate_eval_comment', 'obfuscation' ),
		);
		$run   = function ( ?VerifierInterface $verifier ) use ( $files ): array {
			$scanState          = $this->scanState();
			$whitelist          = $this->countingWhitelistManager();
			$whitelist->outages = array(
				'core'           => true,
				'plugin:akismet' => true,
				'theme:parent'   => true,
			);
			$whitelist->known   = array( 'wp-includes/known.php', 'wp-includes/known-shell.php', 'wp-includes/known-passthru.php', 'wp-content/plugins/akismet/known.php', 'wp-content/plugins/akismet/feed.php', 'wp-content/plugins/akismet/died.php', 'wp-content/themes/parent/known.php', 'wp-content/themes/parent/shell.php' );
			$engine             = $this->fakeEngine();
			$controller         = new ScanController( $engine, $this->fakeDbScanner(), $whitelist, $scanState, null, $verifier );

			$state                           = $scanState->createFileState( 'scan_vouch', 'cron', array() );
			$state['phase']                  = 'verifying';
			$state['checksum_slugs_pending'] = array( 'core', 'plugin:akismet', 'theme:parent' );
			foreach ( $files as $path => list( $type, $category ) ) {
				$state['suspicious_files'][] = array(
					'file'    => $path,
					'hash'    => md5( $path ),
					'matches' => array(
						array(
							'type'     => $type,
							'severity' => 'critical',
							'category' => $category,
						),
					),
				);
			}
			$scanState->saveState( ScanState::KIND_FILE, $state );
			$controller->runChunk( ScanState::KIND_FILE, 'scan_vouch' );

			return array_map(
				static fn( array $file ): string => $file['matches'][0]['severity'] . ' ' . ( $file['verify_status'] ?? '-' ) . ' ' . ( $file['verify_reason'] ?? '-' ),
				array_column( $engine->persisted['suspicious_files'], null, 'file' )
			);
		};

		self::assertSame(
			array(
				'wp-includes/known.php'                => 'medium unverified checksums_unavailable',
				'wp-includes/known-shell.php'          => 'critical unknown -',
				'wp-includes/known-passthru.php'       => 'critical unknown -',
				'wp-content/plugins/akismet/known.php' => 'medium unverified checksums_unavailable',
				'wp-content/plugins/akismet/x.php'     => 'critical unknown -',
				'wp-content/plugins/akismet/feed.php'  => 'critical unknown -',
				'wp-content/plugins/akismet/died.php'  => 'critical unknown -',
				'wp-content/themes/parent/known.php'   => 'medium unverified checksums_unavailable',
				'wp-content/themes/parent/shell.php'   => 'critical unknown -',
				'wp-content/themes/parent/dropped.php' => 'critical unknown -',
			),
			$run( null )
		);

		$cloud = $run( new FakeVerifier() );
		self::assertSame( 'critical', strtok( $cloud['wp-includes/known.php'], ' ' ), 'the cloud verifier caps nothing' );
		self::assertSame( 'critical', strtok( $cloud['wp-content/plugins/akismet/known.php'], ' ' ) );
	}

	/**
	 * A fresh wordpress.org release without its checksum set yet: its files wait for the set (checksums_pending,
	 * unverified, so no confirmed finding and no alarm) and the result counts the package as pending. A shell or backdoor
	 * signature and a feed hash in it, and the files of other plugins, stay as they are.
	 *
	 * @return void
	 */
	public function test_a_fresh_release_without_its_set_waits_for_checksums(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );

		$scanState           = $this->scanState();
		$whitelist           = $this->countingWhitelistManager();
		$whitelist->awaiting = array( 'plugin:fresh' => true );
		$engine              = $this->fakeEngine();
		$controller          = new ScanController( $engine, $this->fakeDbScanner(), $whitelist, $scanState );

		$state                           = $scanState->createFileState( 'scan_fresh', 'cron', array() );
		$state['phase']                  = 'verifying';
		$state['checksum_slugs_pending'] = array( 'plugin:fresh', 'plugin:other' );
		foreach ( array(
			'wp-content/plugins/fresh/cache.php' => array( 'php_backdoor_passthru', 'shell', 'high' ),
			'wp-content/plugins/fresh/regex.php' => array( 'php_obfuscate_array_access_concat', 'obfuscation', 'high' ),
			'wp-content/plugins/fresh/feed.php'  => array( 'feed_confirmed_malware', '', 'critical' ),
			'wp-content/plugins/other/x.php'     => array( 'php_obfuscate_chr_concat', 'obfuscation', 'high' ),
		) as $path => list( $type, $category, $severity ) ) {
			$state['suspicious_files'][] = array(
				'file'    => $path,
				'hash'    => md5( $path ),
				'matches' => array(
					array(
						'type'     => $type,
						'severity' => $severity,
						'category' => $category,
					),
				),
			);
		}
		$scanState->saveState( ScanState::KIND_FILE, $state );
		$controller->runChunk( ScanState::KIND_FILE, 'scan_fresh' );

		self::assertSame(
			array(
				'wp-content/plugins/fresh/cache.php' => 'unknown -',
				'wp-content/plugins/fresh/regex.php' => 'unverified checksums_pending',
				'wp-content/plugins/fresh/feed.php'  => 'unknown -',
				'wp-content/plugins/other/x.php'     => 'unknown -',
			),
			array_map(
				static fn( array $file ): string => ( $file['verify_status'] ?? '-' ) . ' ' . ( $file['verify_reason'] ?? '-' ),
				array_column( $engine->persisted['suspicious_files'], null, 'file' )
			)
		);
		self::assertSame( 1, $engine->persisted['verification']['checksums_pending'] );
	}

	/**
	 * WP-CLI and wp-cron.php run with ABSPATH as working directory: a checksum match must still drop the finding.
	 *
	 * @return void
	 */
	public function test_checksum_match_drops_the_finding_when_cwd_is_abspath(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );

		$slug                = 'cwd' . substr( md5( uniqid( '', true ) ), 0, 8 );
		$this->abspathDirs[] = ABSPATH . 'wp-content/plugins/' . $slug;
		mkdir( $this->abspathDirs[0], 0777, true );
		file_put_contents( $this->abspathDirs[0] . '/file-0.php', "<?php\n" );

		$scanState  = $this->scanState();
		$whitelist  = $this->countingWhitelistManager( array( ABSPATH . 'wp-content/plugins/' . $slug . '/file-0.php' => true ) );
		$engine     = $this->fakeEngine();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $whitelist, $scanState );
		$this->verifyingState( $scanState, 'scan_cwd', array( $slug => 1 ) );

		$cwd = (string) getcwd();
		chdir( ABSPATH );
		try {
			$controller->runChunk( ScanState::KIND_FILE, 'scan_cwd' );
		} finally {
			chdir( $cwd );
		}

		self::assertIsArray( $engine->persisted );
		self::assertSame( array(), $engine->persisted['suspicious_files'] );
	}

	/**
	 * Options the caller leaves out come from the host settings, options it passes win.
	 *
	 * @return void
	 */
	public function test_start_takes_scan_defaults_from_host_settings(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );
		Runtime::setHost(
			new FakeHost(
				array(
					'sensitivity'    => 'high',
					'scan_uploads'   => false,
					'excluded_paths' => array( '/cache/' ),
				)
			)
		);
		Functions\when( 'wp_generate_password' )->justReturn( 'abcd1234' );

		$enumerator = $this->createMock( FileEnumerator::class );
		$enumerator->method( 'get_default_scan_paths' )->willReturn( array() );
		$enumerator->method( 'enumerate' )->willReturn(
			array(
				'files'          => array(),
				'scan_paths'     => array(),
				'excluded_paths' => array(),
			)
		);

		$controller = new ScanController( $this->fakeEngine(), $this->fakeDbScanner(), $this->fakeWhitelistManager(), $this->scanState(), $enumerator );

		$options = $controller->start( ScanState::KIND_FILE, 'manual' )['options'];
		self::assertSame( 'high', $options['sensitivity'] );
		self::assertFalse( $options['scan_uploads'] );
		self::assertSame( array( '/cache/' ), $options['excluded_paths'] );

		$options = $controller->start( ScanState::KIND_FILE, 'manual', array( 'sensitivity' => 'low' ) )['options'];
		self::assertSame( 'low', $options['sensitivity'] );
	}

	/**
	 * On multisite only the main site runs the scheduled file scan; a sub site drops its schedule, a manual scan and the
	 * scheduled database scan still run there.
	 *
	 * @return void
	 */
	public function test_a_sub_site_drops_its_scheduled_file_scan(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );
		Functions\when( 'wp_generate_password' )->justReturn( 'abcd1234' );
		Functions\when( 'is_multisite' )->justReturn( true );
		Functions\when( 'get_current_blog_id' )->justReturn( 2 );
		Functions\when( 'is_main_site' )->justReturn( false );
		Runtime::setHost( new FakeHost( array( 'scan_uploads' => false ) ) );
		$dropped = array();
		Functions\when( 'wp_unschedule_hook' )->alias(
			static function ( string $hook ) use ( &$dropped ): int {
				$dropped[] = $hook;
				return 1;
			}
		);

		$enumerator = $this->createMock( FileEnumerator::class );
		$enumerator->method( 'get_default_scan_paths' )->willReturn( array() );
		$enumerator->method( 'enumerate' )->willReturn(
			array(
				'files'          => array(),
				'scan_paths'     => array(),
				'excluded_paths' => array(),
			)
		);
		$engine     = $this->fakeEngine();
		$scanState  = $this->scanState();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $this->fakeWhitelistManager(), $scanState, $enumerator );

		self::assertNull( $controller->start( ScanState::KIND_FILE, 'cron' ) );
		self::assertSame( array( Runtime::host()->hookName( 'scan' ) ), $dropped );
		self::assertNull( $scanState->loadState( ScanState::KIND_FILE ) );

		self::assertIsArray( $controller->start( ScanState::KIND_FILE, 'manual' ) );
		self::assertIsArray( $controller->start( ScanState::KIND_DB, 'cron' ) );
		self::assertCount( 1, $dropped );

		Functions\when( 'is_main_site' )->justReturn( true );
		self::assertIsArray( $controller->start( ScanState::KIND_FILE, 'cron' ) );
		self::assertCount( 1, $dropped );

		Functions\when( 'is_main_site' )->justReturn( false );
		Filters\expectApplied( 'reportedip_scanner_network_owns_file_scan' )->andReturn( false );
		self::assertIsArray( $controller->start( ScanState::KIND_FILE, 'cron' ), 'the host turned the guard off: the sub site scans on schedule' );
		self::assertCount( 1, $dropped );
	}

	/**
	 * Db stale finalize produces a timeout.
	 *
	 * @return void
	 */
	public function test_db_stale_finalize_produces_a_timeout(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );

		$scanState = $this->scanState();

		$state                        = $scanState->createDbState( 'db_scan_stale', 'cron', array() );
		$state['phase']               = 'options';
		$state['categories']['posts'] = array(
			array(
				'type'     => 'post_injection',
				'severity' => 'medium',
			),
		);
		$scanState->saveState( ScanState::KIND_DB, $state );

		$dbScanner  = $this->fakeDbScanner();
		$controller = new ScanController( $this->fakeEngine(), $dbScanner, $this->fakeWhitelistManager(), $scanState );

		$controller->finalizeStale( ScanState::KIND_DB );

		self::assertIsArray( $dbScanner->persisted );
		self::assertSame( 'timeout', $dbScanner->persisted['status'] );
		self::assertTrue( $dbScanner->persisted['timeout'] );
		self::assertSame( 1, $dbScanner->persisted['total_findings'] );
		self::assertNull( $scanState->loadState( ScanState::KIND_DB ) );
	}
	/**
	 * Multisite: the scan of one site is not resumed or run by another site. A sub site whose cron fires plans no chunk of
	 * the main site's scans and runs none of them, and its own database scan has a state of its own beside the main
	 * site's one.
	 *
	 * @return void
	 */
	public function test_a_sub_site_leaves_the_scans_of_other_sites_alone(): void {
		$planned = array();
		Functions\when( 'wp_schedule_single_event' )->alias(
			static function ( int $time, string $hook, array $args ) use ( &$planned ): bool {
				$planned[] = array( $hook, $args );
				return true;
			}
		);
		Functions\when( 'wp_generate_password' )->justReturn( 'abcd1234' );
		Functions\when( 'is_multisite' )->justReturn( true );
		$blog = 1;
		Functions\when( 'get_current_blog_id' )->alias(
			static function () use ( &$blog ): int {
				return $blog;
			}
		);
		Functions\when( 'is_main_site' )->alias(
			static function () use ( &$blog ): bool {
				return 1 === $blog;
			}
		);

		$scanState = $this->scanState();
		$files     = $this->createScanFiles( 1 );
		$file      = $scanState->createFileState( 'scan_main', 'cron', array() );
		$file['phase'] = 'scanning';
		$scanState->saveState( ScanState::KIND_FILE, $file );
		$scanState->saveQueue( $files );
		$scanState->saveState( ScanState::KIND_DB, $scanState->createDbState( 'db_scan_main', 'cron', array() ) );

		$blog       = 3;
		$engine     = $this->fakeEngine();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $this->fakeWhitelistManager(), $scanState );

		self::assertSame( array(), ScanController::resumeLostChunks( $scanState ), 'no chunk of the main site planned on the sub site' );
		$controller->runChunk( ScanState::KIND_FILE, 'scan_main' );
		$controller->runChunk( ScanState::KIND_DB, 'db_scan_main' );
		self::assertSame( array(), $engine->scanned, 'the sub site runs no chunk of the main site' );
		self::assertSame( array(), $planned );

		self::assertIsArray( $controller->start( ScanState::KIND_DB, 'cron' ), 'the sub site scans its own tables' );

		$blog = 1;
		$main = $scanState->loadState( ScanState::KIND_DB );
		self::assertIsArray( $main );
		self::assertSame( 'db_scan_main', $main['scan_id'], 'the database scan of the main site keeps its state' );
		self::assertSame( 0, $scanState->loadState( ScanState::KIND_FILE )['cursor'] );
	}

	/**
	 * A state written before 1.0.10 carries no site. On a network it may belong to any site, so no site resumes or runs
	 * it (it ends as stale); outside a network it stays the site's own.
	 *
	 * @return void
	 */
	public function test_a_state_without_site_is_run_only_outside_a_network(): void {
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );
		Functions\when( 'wp_generate_password' )->justReturn( 'abcd1234' );
		$network = true;
		Functions\when( 'is_multisite' )->alias(
			static function () use ( &$network ): bool {
				return $network;
			}
		);
		Functions\when( 'get_current_blog_id' )->justReturn( 1 );
		Functions\when( 'is_main_site' )->justReturn( true );

		$scanState = $this->scanState();
		$file      = $scanState->createFileState( 'scan_old', 'cron', array() );
		unset( $file['blog_id'] );
		$file['phase'] = 'scanning';
		$scanState->saveState( ScanState::KIND_FILE, $file );
		$scanState->saveQueue( $this->createScanFiles( 1 ) );

		$engine     = $this->fakeEngine();
		$controller = new ScanController( $engine, $this->fakeDbScanner(), $this->fakeWhitelistManager(), $scanState );
		self::assertSame( array(), ScanController::resumeLostChunks( $scanState ), 'nothing resumed on a network' );
		$controller->runChunk( ScanState::KIND_FILE, 'scan_old' );
		self::assertSame( array(), $engine->scanned, 'nothing run on a network' );

		$network = false;
		$controller->runChunk( ScanState::KIND_FILE, 'scan_old' );
		self::assertNotSame( array(), $engine->scanned, 'a single site runs its own old state' );
	}
}
