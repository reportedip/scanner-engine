<?php
/**
 * Tests for the ResultStore.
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
use ReportedIP\Scanner\Engine\Storage\ResultStore;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Tests for the ResultStore.
 *
 * JSON persistence must also work for non UTF-8 data (production stall on a live host: match contexts from binary and
 * locale files made json_encode() return false, saveState failed silently from chunk 1 on and the scan ran endlessly
 * against the same cursor).
 *
 * In addition the protective .htaccess must contain Apache 2.4 syntax: "Deny from all" alone is ignored by pure 2.4
 * hosts, where the state files were publicly retrievable.
 */
final class ResultStoreTest extends TestCase {

	/** @var string */
	private $tmpDir;

	protected function setUp(): void {
		parent::setUp();

		$this->tmpDir = sys_get_temp_dir() . '/cmsadmins-resultstore-' . uniqid( '', true );

		Functions\when( 'wp_mkdir_p' )->alias(
			static function ( $dir ) {
				return is_dir( $dir ) || mkdir( $dir, 0777, true );
			}
		);

		/**
		 * ensure_directory() triggers the one-time legacy data migration; its option flag must be serviceable in unit tests.
		 */
		Functions\when( 'get_option' )->justReturn( false );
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

	/**
	 * Write read round trip.
	 *
	 * @return void
	 */
	public function test_write_read_round_trip(): void {
		$store = new ResultStore( $this->tmpDir );

		self::assertTrue(
			$store->write(
				'state.json',
				array(
					'phase'  => 'scanning',
					'cursor' => 42,
				)
			)
		);
		self::assertSame(
			array(
				'phase'  => 'scanning',
				'cursor' => 42,
			),
			$store->read( 'state.json' )
		);
	}

	/**
	 * nginx hosts ignore .htaccess. The store therefore lands as an executable .php file with an exit guard, so an HTTP
	 * request ends empty instead of delivering the scan report.
	 */
	public function test_store_is_a_php_file_with_guard(): void {
		$store = new ResultStore( $this->tmpDir );
		$store->write( 'state.json', array( 'cursor' => 42 ) );

		self::assertFileExists( $this->tmpDir . '/state.php' );
		self::assertFileDoesNotExist( $this->tmpDir . '/state.json' );

		$raw = (string) file_get_contents( $this->tmpDir . '/state.php' );
		self::assertStringStartsWith( '<?php', $raw );
		self::assertStringContainsString( 'exit', $raw );
	}

	/**
	 * Existing installation: the old .json is still there and must still be read, otherwise the last state is lost on
	 * update.
	 */
	public function test_old_json_file_is_still_read(): void {
		mkdir( $this->tmpDir, 0777, true );
		file_put_contents( $this->tmpDir . '/state.json', '{"cursor":99,"phase":"verifying"}' );

		$store = new ResultStore( $this->tmpDir );
		$data  = $store->read( 'state.json' );

		self::assertIsArray( $data );
		self::assertSame( 99, $data['cursor'] );
	}

	/**
	 * The next write must remove the unguarded legacy file, otherwise it stays retrievable by URL for good.
	 */
	public function test_writing_removes_the_unguarded_legacy_file(): void {
		mkdir( $this->tmpDir, 0777, true );
		file_put_contents( $this->tmpDir . '/state.json', '{"cursor":99}' );

		$store = new ResultStore( $this->tmpDir );
		$store->write( 'state.json', array( 'cursor' => 100 ) );

		self::assertFileDoesNotExist( $this->tmpDir . '/state.json' );
		self::assertFileExists( $this->tmpDir . '/state.php' );
		self::assertSame( array( 'cursor' => 100 ), $store->read( 'state.json' ) );
	}

	/**
	 * Delete removes both formats.
	 *
	 * @return void
	 */
	public function test_delete_removes_both_formats(): void {
		mkdir( $this->tmpDir, 0777, true );
		file_put_contents( $this->tmpDir . '/state.json', '{"cursor":1}' );

		$store = new ResultStore( $this->tmpDir );
		$store->write( 'state.json', array( 'cursor' => 2 ) );
		$store->delete( 'state.json' );

		self::assertFileDoesNotExist( $this->tmpDir . '/state.php' );
		self::assertFileDoesNotExist( $this->tmpDir . '/state.json' );
		self::assertNull( $store->read( 'state.json' ) );
	}

	/**
	 * Core case of the production stall: a match context with invalid UTF-8 (binary bytes or a substr cut inside a multibyte
	 * character). write() must not fail silently then, otherwise every scan chunk discards its work and the scan never gets
	 * past the same cursor.
	 */
	public function test_write_persists_payload_with_invalid_utf8(): void {
		$store = new ResultStore( $this->tmpDir );

		$state = array(
			'phase'            => 'scanning',
			'cursor'           => 1446,
			'suspicious_files' => array(
				array(
					'file'    => 'wp-content/plugins/loco-translate/lib/compiled/gettext.php',
					'matches' => array(
						array(
							'type'    => 'binary_string',
							'context' => "binary \x80\xFF\xC3 payload",
						),
					),
				),
			),
		);

		self::assertTrue(
			$store->write( 'state.json', $state ),
			'write() must persist even for non UTF-8 content'
		);

		$loaded = $store->read( 'state.json' );
		self::assertIsArray( $loaded );
		self::assertSame( 1446, $loaded['cursor'] );
		self::assertSame(
			'wp-content/plugins/loco-translate/lib/compiled/gettext.php',
			$loaded['suspicious_files'][0]['file']
		);
		/** Invalid sequences are replaced (U+FFFD), the rest is preserved. */
		self::assertStringContainsString( 'binary', $loaded['suspicious_files'][0]['matches'][0]['context'] );
		self::assertStringContainsString( 'payload', $loaded['suspicious_files'][0]['matches'][0]['context'] );
	}

	/**
	 * Htaccess uses apache24 syntax.
	 *
	 * @return void
	 */
	public function test_htaccess_uses_apache24_syntax(): void {
		$store = new ResultStore( $this->tmpDir );
		$store->write( 'state.json', array( 'ok' => true ) );

		$htaccess = file_get_contents( $this->tmpDir . '/.htaccess' );
		self::assertIsString( $htaccess );
		self::assertStringContainsString( 'Require all denied', $htaccess );
		/** Backward compatibility for Apache 2.2 stays intact. */
		self::assertStringContainsString( 'Deny from all', $htaccess );
	}

	/**
	 * Existing installations already have the old 2.2 only .htaccess on disk: ensure_directory() must upgrade it to the 2.4
	 * syntax, otherwise the state files stay publicly readable there.
	 */
	public function test_legacy_htaccess_is_upgraded(): void {
		mkdir( $this->tmpDir, 0777, true );
		file_put_contents( $this->tmpDir . '/.htaccess', "Order deny,allow\nDeny from all\n" );

		$store = new ResultStore( $this->tmpDir );
		$store->write( 'state.json', array( 'ok' => true ) );

		$htaccess = file_get_contents( $this->tmpDir . '/.htaccess' );
		self::assertIsString( $htaccess );
		self::assertStringContainsString( 'Require all denied', $htaccess );
	}
}
