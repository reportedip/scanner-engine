<?php
/**
 * Tests for the scan command group.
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

namespace ReportedIP\Scanner\Engine\Tests\Unit\Cli;

use Brain\Monkey\Actions;
use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use ReportedIP\Scanner\Engine\Cli\ExitCode;
use ReportedIP\Scanner\Engine\Cli\Registrar;
use ReportedIP\Scanner\Engine\Cli\ScanCommand;
use ReportedIP\Scanner\Engine\Contracts\VerifierInterface;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\ScanState;
use ReportedIP\Scanner\Engine\Scanner\FileEnumerator;
use ReportedIP\Scanner\Engine\Tests\Support\CliTestCase;
use ReportedIP\Scanner\Engine\Tests\Support\FakeVerifier;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * Covers the readiness refusals, the exit codes, the checksum outage warning and the abort.
 */
final class ScanCommandTest extends CliTestCase {

	/**
	 * Engine fake of the real controller: scans without findings and records the persisted result.
	 *
	 * @var object|null
	 */
	private ?object $engine = null;

	/**
	 * Controller with fake engines and three real files to scan.
	 *
	 * @param VerifierInterface|null $verifier Verifier, NullVerifier when null.
	 * @return ScanController
	 */
	private function realController( ?VerifierInterface $verifier = null ): ScanController {
		$files = array();
		for ( $i = 0; $i < 3; $i++ ) {
			$files[] = $this->fixtureDir . '/file-' . $i . '.php';
			file_put_contents( $this->fixtureDir . '/file-' . $i . '.php', '<?php echo ' . $i . ";\n" );
		}

		$enumerator = $this->createMock( FileEnumerator::class );
		$enumerator->method( 'get_default_scan_paths' )->willReturn( array() );
		$enumerator->method( 'enumerate' )->willReturn(
			array(
				'files'          => $files,
				'scan_paths'     => array( $this->fixtureDir ),
				'excluded_paths' => array(),
			)
		);

		$this->engine = new class() {

			/**
			 * Scanned paths.
			 *
			 * @var list<string>
			 */
			public array $scanned = array();

			/**
			 * Last persisted result.
			 *
			 * @var array<string, mixed>|null
			 */
			public ?array $persisted = null;

			/**
			 * Scans without a match.
			 *
			 * @param string               $file    Path.
			 * @param array<string, mixed> $options Options.
			 * @return array<string, mixed>
			 */
			public function scan_single_file( string $file, array $options = array() ): array {
				$this->scanned[] = $file;
				return array(
					'file'          => basename( $file ),
					'matches'       => array(),
					'hash'          => md5( $file ),
					'hash_verified' => true,
				);
			}

			/**
			 * Records the result.
			 *
			 * @param array<string, mixed> $result Result.
			 * @return void
			 */
			public function persist_scan_result( array $result ): void {
				$this->persisted = $result;
			}
		};

		return new ScanController( $this->engine, null, null, null, $enumerator, $verifier );
	}

	/**
	 * Controller double whose start() finishes at once with the given file findings.
	 *
	 * @param array<int, array<string, mixed>> $suspicious Suspicious files.
	 * @param WhitelistManager|null            $whitelist  Whitelist manager of the controller.
	 * @param array<string, mixed>             $extra      Further keys of the result.
	 * @return ScanController
	 */
	private function finishedController( array $suspicious, ?WhitelistManager $whitelist = null, array $extra = array() ): ScanController {
		return new class( $suspicious, $whitelist, $extra ) extends ScanController {

			/**
			 * Findings the scan returns.
			 *
			 * @var array<int, array<string, mixed>>
			 */
			private array $suspicious;

			/**
			 * Further keys of the result.
			 *
			 * @var array<string, mixed>
			 */
			private array $extra;

			/**
			 * Builds the double.
			 *
			 * @param array<int, array<string, mixed>> $suspicious Suspicious files.
			 * @param WhitelistManager|null            $whitelist  Whitelist manager.
			 * @param array<string, mixed>             $extra      Further keys of the result.
			 */
			public function __construct( array $suspicious, ?WhitelistManager $whitelist, array $extra ) {
				parent::__construct( null, null, $whitelist );
				$this->suspicious = $suspicious;
				$this->extra      = $extra;
			}

			/**
			 * Returns a finished file result.
			 *
			 * @param string               $kind    Scan kind.
			 * @param string               $trigger Trigger.
			 * @param array<string, mixed> $options Options.
			 * @return array<string, mixed>
			 */
			public function start( string $kind, string $trigger, array $options = array() ): ?array {
				return array(
					'scan_id'          => 'scan_double',
					'status'           => array() === $this->suspicious ? 'clean' : 'warning',
					'scanned_files'    => 10,
					'suspicious_files' => $this->suspicious,
				) + $this->extra;
			}
		};
	}

	/**
	 * One suspicious file with a single match of the given severity.
	 *
	 * @param string $severity Severity.
	 * @return array<string, mixed>
	 */
	private function finding( string $severity ): array {
		return array(
			'file'          => 'wp-content/plugins/demo/evil.php',
			'hash'          => md5( 'evil' ),
			'verify_status' => 'unverified',
			'matches'       => array(
				array(
					'type'     => 'eval_base64',
					'severity' => $severity,
					'line'     => 3,
				),
			),
		);
	}

	/**
	 * Registers the CLI with the given controller.
	 *
	 * @param ScanController $controller Controller.
	 * @return void
	 */
	private function register( ScanController $controller ): void {
		Registrar::register( 'scanner-test', static fn(): ScanController => $controller );
	}

	/**
	 * Runs scan run with the given flags and returns the exit code.
	 *
	 * @param array<string, mixed> $flags Associative arguments.
	 * @return int
	 */
	private function scanRun( array $flags ): int {
		return $this->exitCode(
			static function () use ( $flags ): void {
				( new ScanCommand() )->run( array(), $flags );
			}
		);
	}

	/**
	 * A held chunk lock refuses the start with exit 2 and names the command that releases it.
	 *
	 * @return void
	 */
	public function test_refuses_when_lock_is_held(): void {
		$controller = $this->realController();
		$this->register( $controller );

		$handle = fopen( $controller->getScanState()->lockFilePath( ScanState::KIND_FILE ), 'c' );
		self::assertNotFalse( $handle );
		self::assertTrue( flock( $handle, LOCK_EX ) );

		try {
			$code = $this->scanRun( array( 'files' => true ) );
		} finally {
			flock( $handle, LOCK_UN );
			fclose( $handle );
		}

		self::assertSame( ExitCode::NOT_STARTED, $code );
		self::assertStringContainsString( 'scan abort', $this->output() );
		self::assertNull( $controller->getState( ScanState::KIND_FILE ) );
		self::assertSame( array(), $this->engine->scanned );
	}

	/**
	 * A verifier that is not ready refuses the start with exit 2 and its reason.
	 *
	 * @return void
	 */
	public function test_refuses_when_verifier_not_ready(): void {
		$this->register( $this->realController( new FakeVerifier( false, 'feed missing' ) ) );

		$code = $this->scanRun( array() );

		self::assertSame( ExitCode::NOT_STARTED, $code );
		self::assertStringContainsString( 'feed missing', $this->output() );
		self::assertStringContainsString( 'wp scanner-test doctor', $this->output() );
		self::assertSame( array(), $this->engine->scanned );
	}

	/**
	 * A finding at the fail-on severity exits with 1 and lists the file.
	 *
	 * @return void
	 */
	public function test_exit_one_on_finding_at_threshold(): void {
		$this->register( $this->finishedController( array( $this->finding( 'high' ) ) ) );

		$code = $this->scanRun( array( 'files' => true ) );

		self::assertSame( ExitCode::FINDINGS, $code );
		self::assertStringContainsString( 'wp-content/plugins/demo/evil.php', $this->output() );
		$row = FakeWpCli::$tables[0]['items'][0];
		self::assertSame( 'high', $row['severity'] );
		self::assertSame( 'eval_base64', $row['signatures'] );
		self::assertSame( 'no', $row['verified'] );
	}

	/**
	 * A finding below the fail-on severity exits with 0.
	 *
	 * @return void
	 */
	public function test_exit_zero_below_threshold(): void {
		$this->register( $this->finishedController( array( $this->finding( 'medium' ) ) ) );

		$code = $this->scanRun(
			array(
				'files'   => true,
				'fail-on' => 'high',
			)
		);

		self::assertSame( ExitCode::CLEAN, $code );
		self::assertStringContainsString( 'wp-content/plugins/demo/evil.php', $this->output() );
	}

	/**
	 * Unreachable wp.org checksums print a warning and leave the exit code alone.
	 *
	 * @return void
	 */
	public function test_checksum_outage_is_warning_not_error(): void {
		$whitelist = new class() extends WhitelistManager {

			/**
			 * Three files stayed unverified.
			 *
			 * @return int
			 */
			public function get_unverifiable_file_count(): int {
				return 3;
			}
		};
		$this->register( $this->finishedController( array(), $whitelist ) );

		$code = $this->scanRun( array( 'files' => true ) );

		self::assertSame( ExitCode::CLEAN, $code );
		self::assertContains( array( 'warning', 'checksums unavailable, 3 files marked unverifiable' ), FakeWpCli::$output );
	}

	/**
	 * Packages left without checksums show up in the summary and as a warning; a finding judged by its signature alone
	 * is not verified.
	 *
	 * @return void
	 */
	public function test_pending_checksums_are_reported_and_unknown_is_not_verified(): void {
		$finding                  = $this->finding( 'critical' );
		$finding['verify_status'] = 'unknown';
		$this->register( $this->finishedController( array( $finding ), null, array( 'verification' => array( 'checksums_pending' => 10 ) ) ) );

		$code = $this->scanRun( array( 'files' => true ) );

		self::assertSame( ExitCode::FINDINGS, $code );
		self::assertSame( 'no', FakeWpCli::$tables[0]['items'][0]['verified'] );
		self::assertContains( array( 'warning', 'checksums pending for 10 packages, their findings stay unverified until the next scan' ), FakeWpCli::$output );

		FakeWpCli::reset();
		$this->register( $this->finishedController( array( $finding ), null, array( 'verification' => array( 'checksums_pending' => 10 ) ) ) );
		$this->scanRun(
			array(
				'files'  => true,
				'format' => 'summary',
			)
		);
		self::assertContains( array( 'line', 'checksums_pending: 10' ), FakeWpCli::$output );
	}

	/**
	 * Abort releases lock and state, after which a new scan runs through all chunks.
	 *
	 * @return void
	 */
	public function test_abort_clears_lock_and_state(): void {
		$controller = $this->realController();
		$this->register( $controller );

		$scanState = $controller->getScanState();
		$scanState->saveState( ScanState::KIND_FILE, $scanState->createFileState( 'scan_running', 'cron', array() ) );
		$lockFile = $scanState->lockFilePath( ScanState::KIND_FILE );
		touch( $lockFile );

		self::assertSame( ExitCode::NOT_STARTED, $this->scanRun( array( 'files' => true ) ) );

		FakeWpCli::reset();
		$this->exitCode(
			static function (): void {
				( new ScanCommand() )->abort( array(), array() );
			}
		);

		self::assertFileDoesNotExist( $lockFile );
		self::assertNull( $controller->getState( ScanState::KIND_FILE ) );

		FakeWpCli::reset();
		Functions\when( 'wp_upload_dir' )->justReturn( array( 'basedir' => '' ) );
		Filters\expectAdded( 'reportedip_scanner_chunk_budget' )->once();
		Filters\expectApplied( 'reportedip_scanner_chunk_budget' )->atLeast()->times( 2 )->andReturn( 0 );
		$cleared = array();
		Functions\when( 'wp_clear_scheduled_hook' )->alias(
			static function ( $hook, $args = array() ) use ( &$cleared ) {
				$cleared[] = $hook;
				return 0;
			}
		);

		$code = $this->scanRun(
			array(
				'files'  => true,
				'budget' => '0',
			)
		);

		self::assertSame( ExitCode::CLEAN, $code );
		self::assertCount( 3, $this->engine->scanned );
		self::assertSame( 'clean', $this->engine->persisted['status'] );
		self::assertNull( $controller->getState( ScanState::KIND_FILE ) );
		self::assertGreaterThan( 1, count( $cleared ), 'the scan ran in more than one chunk' );
		self::assertSame( array( 'test_scan_chunk' ), array_unique( $cleared ) );
	}

	/**
	 * A scan whose state never finishes stops after 5000 chunks with exit 2.
	 *
	 * @return void
	 */
	public function test_stops_after_the_chunk_cap(): void {
		$controller = new class() extends ScanController {

			/**
			 * Chunks run so far.
			 *
			 * @var int
			 */
			public int $chunks = 0;

			/**
			 * Whether start() ran.
			 *
			 * @var bool
			 */
			private bool $started = false;

			/**
			 * Builds the double.
			 */
			public function __construct() {
				parent::__construct( null, null );
			}

			/**
			 * Starts a scan that does not finish in the first chunk.
			 *
			 * @param string               $kind    Scan kind.
			 * @param string               $trigger Trigger.
			 * @param array<string, mixed> $options Options.
			 * @return array<string, mixed>|null
			 */
			public function start( string $kind, string $trigger, array $options = array() ): ?array {
				$this->started = true;
				return null;
			}

			/**
			 * Makes progress that never ends.
			 *
			 * @param string $kind   Scan kind.
			 * @param string $scanId Scan id.
			 * @return void
			 */
			public function runChunk( string $kind, string $scanId ): void {
				++$this->chunks;
			}

			/**
			 * A scanning state with a growing chunk count once started.
			 *
			 * @param string $kind Scan kind.
			 * @return array<string, mixed>|null
			 */
			public function getState( string $kind ): ?array {
				if ( ! $this->started ) {
					return null;
				}

				return array(
					'kind'       => $kind,
					'scan_id'    => 'scan_endless',
					'phase'      => 'scanning',
					'cursor'     => $this->chunks,
					'chunks_run' => $this->chunks,
				);
			}
		};
		$this->register( $controller );

		$code = $this->scanRun( array( 'files' => true ) );

		self::assertSame( ExitCode::NOT_STARTED, $code );
		self::assertSame( 5000, $controller->chunks );
		self::assertStringContainsString( 'scan did not finish after 5000 chunks, run `wp scanner-test scan status`', $this->output() );
	}

	/**
	 * The engine plans nothing itself: it hands frequency and the disabled flag to the host and reports what the host
	 * scheduled.
	 *
	 * @return void
	 */
	public function test_schedule_hands_the_choice_to_the_host(): void {
		$this->register( $this->finishedController( array() ) );
		Functions\expect( 'wp_schedule_event' )->never();
		$next = false;
		Functions\when( 'wp_next_scheduled' )->alias(
			static function ( string $hook ) use ( &$next ) {
				return 'test_scan' === $hook ? $next : false;
			}
		);
		$calls     = array();
		$listening = true;
		Actions\expectDone( 'test_schedule' )->times( 3 )->whenHappen(
			static function ( string $frequency, bool $disabled ) use ( &$calls, &$next, &$listening ): void {
				if ( ! $listening ) {
					return;
				}
				$calls[] = array( $frequency, $disabled );
				$next    = $disabled ? false : 1767225600;
			}
		);

		self::assertSame( 0, $this->exitCode( static fn() => ( new ScanCommand() )->schedule( array(), array( 'frequency' => 'daily' ) ) ) );
		self::assertStringContainsString( 'Scans scheduled daily, next run ' . gmdate( 'Y-m-d H:i', 1767225600 ), $this->output() );

		self::assertSame( 0, $this->exitCode( static fn() => ( new ScanCommand() )->schedule( array(), array( 'disable' => true ) ) ) );
		self::assertStringContainsString( 'disabled', $this->output() );
		self::assertSame( array( array( 'daily', false ), array( 'weekly', true ) ), $calls );

		$listening = false;
		self::assertSame( ExitCode::NOT_STARTED, $this->exitCode( static fn() => ( new ScanCommand() )->schedule( array(), array() ) ) );
		self::assertStringContainsString( 'scheduled no scan', $this->output() );
	}

	/**
	 * A sub site that leaves the file scan to the main site plans only its database scan; schedule reports that one and
	 * keeps the frequency of the settings when none is given.
	 *
	 * @return void
	 */
	public function test_schedule_on_a_sub_site_reports_the_database_scan(): void {
		$this->register( $this->finishedController( array() ) );
		Functions\when( 'is_multisite' )->justReturn( true );
		Functions\when( 'is_main_site' )->justReturn( false );
		Functions\when( 'wp_next_scheduled' )->alias( static fn( string $hook ) => 'test_db_scan' === $hook ? 1767225600 : false );
		$calls = array();
		Actions\expectDone( 'test_schedule' )->once()->whenHappen(
			static function ( string $frequency ) use ( &$calls ): void {
				$calls[] = $frequency;
			}
		);

		self::assertSame( 0, $this->exitCode( static fn() => ( new ScanCommand() )->schedule( array(), array() ) ) );
		self::assertStringContainsString( 'next run ' . gmdate( 'Y-m-d H:i', 1767225600 ), $this->output() );
		self::assertSame( array( 'weekly' ), $calls, 'the frequency of the settings stays' );
	}
}
