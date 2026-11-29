<?php
/**
 * Tests for the scan readiness.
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

use Brain\Monkey\Functions;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\ScanState;
use ReportedIP\Scanner\Engine\ScanStatusEvaluator;
use ReportedIP\Scanner\Engine\Storage\ResultStore;
use ReportedIP\Scanner\Engine\Tests\Support\FakeHost;
use ReportedIP\Scanner\Engine\Tests\Support\FakeVerifier;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Tests for the scan readiness.
 *
 * Since the whitelists are no longer shipped in the package, a freshly set up installation cannot suppress false alarms
 * before the first sync with the central service. A scan in this state would report harmless files in bulk, so it has to
 * wait.
 */
final class ScanReadinessTest extends TestCase {

	protected function setUp(): void {
		parent::setUp();

		Functions\when( 'get_option' )->justReturn( array() );
		Functions\when( 'update_option' )->justReturn( true );
		Functions\when( 'wp_generate_password' )->justReturn( 'abcd1234' );
	}

	private function makeController( ?FakeVerifier $verifier ): ScanController {
		$scanState = $this->createMock( ScanState::class );
		$scanState->method( 'loadState' )->willReturn( null );

		return new ScanController(
			new \stdClass(),
			new \stdClass(),
			null,
			$scanState,
			null,
			$verifier
		);
	}

	/**
	 * Without detection data no scan starts.
	 *
	 * @return void
	 */
	public function test_without_detection_data_no_scan_starts(): void {
		$controller = $this->makeController( new FakeVerifier( false, 'feed missing' ) );

		self::assertNull( $controller->start( ScanState::KIND_FILE, 'manual' ) );

		$host = Runtime::host();
		self::assertInstanceOf( FakeHost::class, $host );
		self::assertStringContainsString( 'scan suspended', $host->logs[0]['message'] ?? '' );
		self::assertStringContainsString( 'feed missing', $host->logs[0]['message'] ?? '' );
	}

	/**
	 * Without detection data no database scan starts either.
	 *
	 * @return void
	 */
	public function test_without_detection_data_no_database_scan_starts_either(): void {
		$controller = $this->makeController( new FakeVerifier( false ) );

		self::assertNull( $controller->start( ScanState::KIND_DB, 'cron' ) );
	}

	/**
	 * Without verifier nothing is blocked.
	 *
	 * @return void
	 */
	public function test_without_verifier_nothing_is_blocked(): void {
		$controller = $this->makeController( null );

		$reflection = new \ReflectionMethod( $controller, 'hasDetectionData' );

		self::assertTrue( $reflection->invoke( $controller ) );
	}

	/**
	 * Scan is ready with detection data.
	 *
	 * @return void
	 */
	public function test_scan_is_ready_with_detection_data(): void {
		$controller = $this->makeController( new FakeVerifier( true ) );

		$reflection = new \ReflectionMethod( $controller, 'hasDetectionData' );

		self::assertTrue( $reflection->invoke( $controller ) );
	}

	/**
	 * Regression from a production incident, 21 to 22 August 2026.
	 *
	 * Without detection data the scanner suspends, but the stored result stayed and kept showing "infected" with five
	 * confirmed findings (theme, page builder, generated SEO plugin file). It had been produced by a run that had neither
	 * patterns nor lookup, so nothing that could invalidate a heuristic hit.
	 */
	public function test_suspended_scan_invalidates_the_old_result(): void {
		$engine = new class() {
			/** @var array<string, mixed> */
			public $stored = array();

			/** @return array<string, mixed> */
			public function get_last_scan_results(): array {
				return $this->stored;
			}

			/** @param array<string, mixed> $result Result. */
			public function persist_scan_result( array $result ): void {
				$this->stored = $result;
			}
		};

		$engine->stored = array(
			'status'           => 'infected',
			'scanned_files'    => 6747,
			'suspicious_files' => array(
				array(
					'file'    => 'wp-content/themes/uncode/core/inc/customizer.php',
					'matches' => array(
						array(
							'type'     => 'php_backdoor_preg_replace_e',
							'severity' => 'critical',
						),
					),
				),
			),
		);

		$directory  = sys_get_temp_dir() . '/cl-readiness-' . uniqid( '', true );
		$scanState  = new ScanState( new ResultStore( $directory ) );
		$controller = new ScanController( $engine, null, null, $scanState, null, new FakeVerifier( false ) );

		self::assertNull( $controller->start( ScanState::KIND_FILE, 'cron', array() ) );

		$after = $engine->stored;

		/**
		 * The finding stays visible but counts as unverified, and therefore never as confirmed, which switches off every report.
		 */
		self::assertSame(
			ScanStatusEvaluator::VERIFY_UNVERIFIED,
			$after['suspicious_files'][0]['verify_status']
		);
		self::assertFalse( $after['verification']['reachable'] );
		self::assertTrue( $after['verification']['teilergebnis'] );
		self::assertFalse( ScanStatusEvaluator::isConfirmedFile( $after['suspicious_files'][0] ) );
	}

	/**
	 * Scan data written by 6.5.84 carries the verification block under the old key erreichbar. The new code must read it
	 * without a warning and reach the same outcome as with the key reachable.
	 *
	 * @return void
	 */
	public function test_legacy_reachable_key_in_a_stored_result_keeps_the_early_return(): void {
		foreach ( array( 'reachable', 'erreichbar' ) as $key ) {
			$engine = new class() {
				/** @var array<string, mixed> */
				public $stored = array();

				/** @var int */
				public $writes = 0;

				/** @return array<string, mixed> */
				public function get_last_scan_results(): array {
					return $this->stored;
				}

				/** @param array<string, mixed> $result Result. */
				public function persist_scan_result( array $result ): void {
					$this->stored = $result;
					++$this->writes;
				}
			};

			$engine->stored = array(
				'status'           => 'warning',
				'suspicious_files' => array(
					array(
						'file'          => 'wp-content/plugins/x/a.php',
						'verify_status' => ScanStatusEvaluator::VERIFY_UNVERIFIED,
						'matches'       => array(),
					),
				),
				'verification'     => array(
					$key           => false,
					'geprueft'     => 0,
					'ungeprueft'   => 1,
					'anfragen'     => 0,
					'teilergebnis' => true,
				),
			);

			$scanState  = new ScanState( new ResultStore( sys_get_temp_dir() . '/cl-readiness-' . uniqid( '', true ) ) );
			$controller = new ScanController( $engine, null, null, $scanState, null, new FakeVerifier( false ) );

			self::assertNull( $controller->start( ScanState::KIND_FILE, 'cron', array() ) );
			self::assertSame( 0, $engine->writes, 'An already invalidated result must not be rewritten (key ' . $key . ').' );
		}
	}

	/**
	 * The verification summary of a state saved with the old key erreichbar still reports an unreachable service.
	 *
	 * @return void
	 */
	public function test_legacy_reachable_key_in_a_stored_state_reports_a_partial_result(): void {
		$controller = $this->makeController( new FakeVerifier( true ) );
		$summary    = new \ReflectionMethod( $controller, 'verificationSummary' );

		$modern = $summary->invoke( $controller, array( 'verification' => array( 'reachable' => false, 'ungeprueft' => 3 ) ) );
		$legacy = $summary->invoke( $controller, array( 'verification' => array( 'erreichbar' => false, 'ungeprueft' => 3 ) ) );

		self::assertFalse( $legacy['reachable'] );
		self::assertTrue( $legacy['teilergebnis'] );
		self::assertSame( $modern, $legacy );
	}
}
