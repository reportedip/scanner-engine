<?php
/**
 * Tests for ScanState (chunk scanning).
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
use ReportedIP\Scanner\Engine\ScanState;
use ReportedIP\Scanner\Engine\Storage\ResultStore;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Tests for ScanState (chunk scanning).
 *
 * Covers the round trip persistence, the staleness limit (2 h) and the options mirror.
 */
final class ScanStateTest extends TestCase {

	/** @var string */
	private $tmpDir;

	protected function setUp(): void {
		parent::setUp();

		$this->tmpDir = sys_get_temp_dir() . '/cmsadmins-scanstate-' . uniqid( '', true );

		Functions\when( 'wp_mkdir_p' )->alias(
			static function ( $dir ) {
				return is_dir( $dir ) || mkdir( $dir, 0777, true );
			}
		);
	}

	/**
	 * Option stubs for tests that do not inspect the mirror. (Not in setUp: catch-all stubs would shadow specific
	 * expectations of the mirror test.)
	 */
	private function stubOptions(): void {
		Functions\when( 'get_option' )->justReturn( array() );
		Functions\when( 'update_option' )->justReturn( true );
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
		return new ScanState( new ResultStore( $this->tmpDir ) );
	}

	/**
	 * File state round trip.
	 *
	 * @return void
	 */
	public function test_file_state_round_trip(): void {
		$this->stubOptions();

		$scanState = $this->scanState();

		$state                  = $scanState->createFileState( 'scan_2026_test_abc', 'manual', array( 'sensitivity' => 'standard' ) );
		$state['phase']         = 'scanning';
		$state['cursor']        = 42;
		$state['scanned_files'] = 42;

		$scanState->saveState( ScanState::KIND_FILE, $state );
		$loaded = $scanState->loadState( ScanState::KIND_FILE );

		self::assertIsArray( $loaded );
		self::assertSame( 'scan_2026_test_abc', $loaded['scan_id'] );
		self::assertSame( 'scanning', $loaded['phase'] );
		self::assertSame( 42, $loaded['cursor'] );
		self::assertSame( 42, $loaded['scanned_files'] );
		self::assertSame( 'manual', $loaded['trigger'] );
		self::assertSame( array( 'sensitivity' => 'standard' ), $loaded['options'] );
	}

	/**
	 * Queue round trip.
	 *
	 * @return void
	 */
	public function test_queue_round_trip(): void {
		$this->stubOptions();

		$scanState = $this->scanState();

		$paths = array( '/wp/a.php', '/wp/b.php', '/wp/sub/c.php' );
		self::assertTrue( $scanState->saveQueue( $paths ) );
		self::assertSame( $paths, $scanState->loadQueue() );
	}

	/**
	 * Delete state removes state and queue.
	 *
	 * @return void
	 */
	public function test_delete_state_removes_state_and_queue(): void {
		$this->stubOptions();

		$scanState = $this->scanState();

		$state = $scanState->createFileState( 'scan_x', 'cron', array() );
		$scanState->saveState( ScanState::KIND_FILE, $state );
		$scanState->saveQueue( array( '/wp/a.php' ) );

		$scanState->deleteState( ScanState::KIND_FILE );

		self::assertNull( $scanState->loadState( ScanState::KIND_FILE ) );
		self::assertSame( array(), $scanState->loadQueue() );
	}

	/**
	 * Staleness limit is two hours.
	 *
	 * @return void
	 */
	public function test_staleness_limit_is_two_hours(): void {
		$this->stubOptions();

		$scanState = $this->scanState();

		$fresh = array(
			'scan_id'    => 'a',
			'phase'      => 'scanning',
			'updated_at' => time() - HOUR_IN_SECONDS,
		);
		$stale = array(
			'scan_id'    => 'b',
			'phase'      => 'scanning',
			'updated_at' => time() - ( 2 * HOUR_IN_SECONDS ) - 60,
		);

		self::assertFalse( $scanState->isStale( $fresh ) );
		self::assertTrue( $scanState->isStale( $stale ) );
	}

	/**
	 * Corrupt state file returns null.
	 *
	 * @return void
	 */
	public function test_corrupt_state_file_returns_null(): void {
		$this->stubOptions();

		$scanState = $this->scanState();

		/**
		 * Create the state regularly first, then corrupt the store. The state is guarded as .php (GuardedJson); the old .json
		 * version only serves as a fallback for existing installations.
		 */
		$state = $scanState->createDbState( 'db_scan_1', 'cron', array() );
		$scanState->saveState( ScanState::KIND_DB, $state );

		file_put_contents( $this->tmpDir . '/db-scan-state.php', '<?php exit; ?>' . "\n" . '{"kaputt":' );

		self::assertNull( $scanState->loadState( ScanState::KIND_DB ) );
	}

	/**
	 * Save updates the options mirror.
	 *
	 * @return void
	 */
	public function test_save_updates_the_options_mirror(): void {
		Functions\expect( 'get_option' )
			->once()
			->with( 'test_' . ScanState::META_OPTION, array() )
			->andReturn( array() );
		Functions\expect( 'update_option' )
			->once()
			->with(
				'test_' . ScanState::META_OPTION,
				\Mockery::on(
					static function ( $meta ): bool {
						return is_array( $meta )
						&& isset( $meta['file'] )
						&& $meta['file']['scan_id'] === 'scan_meta'
						&& $meta['file']['phase'] === 'enumerating'
						&& is_int( $meta['file']['updated_at'] );
					}
				),
				false
			)
			->andReturn( true );

		$scanState = $this->scanState();
		$state     = $scanState->createFileState( 'scan_meta', 'cron', array() );
		$scanState->saveState( ScanState::KIND_FILE, $state );
	}
}
