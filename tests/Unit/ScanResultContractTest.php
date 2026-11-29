<?php
/**
 * Characterization tests for the frozen widget data contract.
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
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\ScanState;
use ReportedIP\Scanner\Engine\Storage\ResultStore;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Characterization tests for the frozen widget data contract.
 *
 * Finalizing in the ScanController must produce exactly the result shape of the former single pass (file and DB scan).
 */
final class ScanResultContractTest extends TestCase {

	/**
	 * Frozen top-level keys of the file scan result (order like ScannerEngine::scan_files()).
	 *
	 * The set is frozen so that the readers do not break: the report, the dashboard and the stored old reports access these
	 * keys directly. REMOVING or renaming a field is therefore out of the question; appending one at the end is harmless and
	 * has to be added here deliberately.
	 *
	 * 'verification' came with 6.5.34: since the rating depends on the lookup at the central service, the result has to show
	 * whether it answered. Without it a "clean" looks the same as "nobody checked".
	 */
	private const FILE_RESULT_KEYS = array(
		'timestamp',
		'scan_id',
		'status',
		'scanned_files',
		'execution_time',
		'suspicious_files',
		'scan_paths',
		'excluded_paths',
		'timed_out',
		'options',
		'verification',
	);

	/**
	 * Frozen top-level keys of the DB scan result (order like DatabaseScanner::generate_scan_result()).
	 */
	private const DB_RESULT_KEYS = array(
		'timestamp',
		'scan_id',
		'status',
		'total_findings',
		'execution_time',
		'categories',
		'options',
		'timeout',
	);

	/** @var string */
	private $tmpDir;

	protected function setUp(): void {
		parent::setUp();

		$this->tmpDir = sys_get_temp_dir() . '/cmsadmins-contract-' . uniqid( '', true );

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
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );
		Functions\when( 'current_time' )->justReturn( '2026-07-17 12:00:00' );
	}

	protected function tearDown(): void {
		$this->removeDir( $this->tmpDir );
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
	 * @return object Engine fake that records the persisted result.
	 */
	private function capturingEngine(): object {
		return new class() {
			/** @var array<string, mixed>|null */
			public $persisted = null;

			/**
			 * Records the persisted result.
			 */
			public function persist_scan_result( array $result ): void {
				$this->persisted = $result;
			}
		};
	}

	/**
	 * @return object DB scanner fake that records the persisted result.
	 */
	private function capturingDbScanner(): object {
		return new class() {
			/** @var array<string, mixed>|null */
			public $persisted = null;

			/**
			 * Records the persisted result.
			 */
			public function persist_scan_result( array $result ): void {
				$this->persisted = $result;
			}
		};
	}

	/**
	 * File result has exactly the frozen shape.
	 *
	 * @return void
	 */
	public function test_file_result_has_exactly_the_frozen_shape(): void {
		$scanState = $this->scanState();

		$suspiciousFile = array(
			'file'          => 'wp-content/plugins/evil/backdoor.php',
			'size'          => 123,
			'modified'      => '2026-07-16 09:00:00',
			'matches'       => array(
				array(
					'type'        => 'php_eval_request',
					'severity'    => 'high',
					'line'        => 3,
					'context'     => '>>> 3: eval($_POST["x"]);',
					'description' => 'Eval mit Request-Daten',
				),
			),
			'hash'          => 'abcdef0123456789abcdef0123456789',
			'hash_verified' => false,
			'hash_source'   => 'none',
		);

		$state                     = $scanState->createFileState(
			'scan_contract',
			'cron',
			array(
				'scan_uploads'   => true,
				'sensitivity'    => 'standard',
				'excluded_paths' => array(),
				'max_file_size'  => 5242880,
			)
		);
		$state['phase']            = 'finalizing';
		$state['scanned_files']    = 100;
		$state['total_files']      = 100;
		$state['suspicious_files'] = array( $suspiciousFile );
		$state['scan_paths']       = array( '/wp', '/wp/wp-admin' );
		$state['excluded_paths']   = array( '/vendor/', '/cache/' );
		$scanState->saveState( ScanState::KIND_FILE, $state );

		$engine     = $this->capturingEngine();
		$controller = new ScanController( $engine, $this->capturingDbScanner(), null, $scanState );

		$controller->runChunk( ScanState::KIND_FILE, 'scan_contract' );

		$result = $engine->persisted;
		self::assertIsArray( $result );

		/** Exact top-level key set in the original order (no extra keys). */
		self::assertSame( self::FILE_RESULT_KEYS, array_keys( $result ) );

		/** Status derivation identical: high match => infected. */
		self::assertSame( 'infected', $result['status'] );
		self::assertSame( 'scan_contract', $result['scan_id'] );
		self::assertSame( 100, $result['scanned_files'] );
		self::assertSame( array( $suspiciousFile ), $result['suspicious_files'] );
		self::assertSame( array( '/wp', '/wp/wp-admin' ), $result['scan_paths'] );
		self::assertSame( array( '/vendor/', '/cache/' ), $result['excluded_paths'] );
		self::assertFalse( $result['timed_out'] );
		self::assertIsFloat( $result['execution_time'] );
		self::assertSame( '2026-07-17 12:00:00', $result['timestamp'] );

		/**
		 * The verification block is always there, even when nothing was asked. Without it the report could not show what the
		 * verdict rests on.
		 */
		self::assertIsArray( $result['verification'] );
		self::assertSame(
			array( 'reachable', 'geprueft', 'ungeprueft', 'anfragen', 'teilergebnis' ),
			array_keys( $result['verification'] )
		);
		self::assertTrue( $result['verification']['reachable'] );
		self::assertFalse( $result['verification']['teilergebnis'] );

		/** Suspicious file shape unchanged (frozen contract). */
		self::assertSame(
			array( 'file', 'size', 'modified', 'matches', 'hash', 'hash_verified', 'hash_source' ),
			array_keys( $result['suspicious_files'][0] )
		);
	}

	/**
	 * Db result has exactly the frozen shape.
	 *
	 * @return void
	 */
	public function test_db_result_has_exactly_the_frozen_shape(): void {
		$scanState = $this->scanState();

		$state               = $scanState->createDbState(
			'db_scan_contract',
			'cron',
			array(
				'sensitivity'         => 'standard',
				'check_posts'         => true,
				'check_options'       => true,
				'check_users'         => true,
				'check_crons'         => true,
				'user_days_threshold' => 30,
			)
		);
		$state['phase']      = 'finalizing';
		$state['categories'] = array(
			'posts'   => array(
				array(
					'type'     => 'post_injection',
					'pattern'  => 'script_tag',
					'severity' => 'medium',
				),
			),
			'options' => array(),
			'users'   => array(
				array(
					'type'     => 'recent_admin',
					'severity' => 'low',
				),
			),
			'crons'   => array(),
		);
		$scanState->saveState( ScanState::KIND_DB, $state );

		$dbScanner  = $this->capturingDbScanner();
		$controller = new ScanController( $this->capturingEngine(), $dbScanner, null, $scanState );

		$controller->runChunk( ScanState::KIND_DB, 'db_scan_contract' );

		$result = $dbScanner->persisted;
		self::assertIsArray( $result );

		/** Exact top-level key set in the original order (without truncation no additive key is added). */
		self::assertSame( self::DB_RESULT_KEYS, array_keys( $result ) );

		/** Category structure unchanged. */
		self::assertSame( array( 'posts', 'options', 'users', 'crons' ), array_keys( $result['categories'] ) );

		/** Status derivation identical: only medium/low => warning. */
		self::assertSame( 'warning', $result['status'] );
		self::assertSame( 2, $result['total_findings'] );
		self::assertFalse( $result['timeout'] );
		self::assertSame( 'db_scan_contract', $result['scan_id'] );
		self::assertSame( '2026-07-17 12:00:00', $result['timestamp'] );
	}

	/**
	 * Db result infected on high severity.
	 *
	 * @return void
	 */
	public function test_db_result_infected_on_high_severity(): void {
		$scanState = $this->scanState();

		$state                        = $scanState->createDbState( 'db_scan_infected', 'cron', array() );
		$state['phase']               = 'finalizing';
		$state['categories']['crons'] = array(
			array(
				'type'     => 'suspicious_cron',
				'severity' => 'critical',
			),
		);
		$scanState->saveState( ScanState::KIND_DB, $state );

		$dbScanner  = $this->capturingDbScanner();
		$controller = new ScanController( $this->capturingEngine(), $dbScanner, null, $scanState );

		$controller->runChunk( ScanState::KIND_DB, 'db_scan_infected' );

		self::assertIsArray( $dbScanner->persisted );
		self::assertSame( 'infected', $dbScanner->persisted['status'] );
		self::assertSame( 1, $dbScanner->persisted['total_findings'] );
	}
}
