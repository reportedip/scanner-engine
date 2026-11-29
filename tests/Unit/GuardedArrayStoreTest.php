<?php
/**
 * Tests for GuardedArrayStore, the OPcache safe storage of the mutable whitelist stores.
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

use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\Storage\GuardedArrayStore;
use ReportedIP\Scanner\Engine\Storage\GuardedJson;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Tests for GuardedArrayStore, the OPcache safe storage of the mutable whitelist stores.
 *
 * Covers the user file whitelist, the user DB whitelist and the local content fingerprints.
 *
 * Background (customer bug 6.5.16): up to 6.5.15 the stores were PHP files read with include. On hosts with
 * opcache.validate_timestamps=0 the scanner therefore kept seeing the old state, and files whitelisted in the UI were
 * reported again by the next scan.
 */
final class GuardedArrayStoreTest extends TestCase {

	/** @var string */
	private $dir;

	/** @var string */
	private $file;

	protected function setUp(): void {
		parent::setUp();
		$this->dir = sys_get_temp_dir() . '/cl-store-' . uniqid( '', true );
		mkdir( $this->dir, 0777, true );
		$this->file = $this->dir . '/user-file-whitelist.php';
	}

	protected function tearDown(): void {
		foreach ( (array) glob( $this->dir . '/*' ) as $file ) {
			@unlink( (string) $file );
		}
		@rmdir( $this->dir );
		parent::tearDown();
	}

	/**
	 * A failed write without a registered host must not throw: the failure log is skipped.
	 *
	 * @return void
	 */
	public function test_failed_write_without_a_host_does_not_throw(): void {
		Runtime::reset();
		$store = new GuardedArrayStore( $this->dir . '/missing-folder/store.php' );

		self::assertFalse( $store->save( array( 'a' => 1 ) ) );
	}

	/**
	 * @param array<mixed> $data
	 */
	private function writeLegacyFile( array $data ): void {
		$content  = "<?php\n";
		$content .= "if (!defined('ABSPATH')) {\n\texit;\n}\n\n";
		$content .= 'return ' . var_export( $data, true ) . ";\n";
		file_put_contents( $this->file, $content );
	}

	/**
	 * Save load round trip.
	 *
	 * @return void
	 */
	public function test_save_load_round_trip(): void {
		$store = new GuardedArrayStore( $this->file );
		$data  = array(
			'abc123' => array(
				'path'   => 'wp-content/x.php',
				'source' => 'user',
			),
		);

		self::assertTrue( $store->save( $data ) );
		self::assertSame( $data, $store->load() );
	}

	/**
	 * Stored file carries the guard.
	 *
	 * @return void
	 */
	public function test_stored_file_carries_the_guard(): void {
		$store = new GuardedArrayStore( $this->file );
		$store->save( array( 'a' => 1 ) );

		$raw = (string) file_get_contents( $this->file );
		self::assertStringStartsWith( '<?php', $raw );
		self::assertStringContainsString( 'exit', $raw );
		self::assertIsArray( GuardedJson::decode( $raw ) );
	}

	/**
	 * The core of the migration: a legacy var_export file (state of 6.5.15) must be read completely AND rewritten into the
	 * guarded format at once.
	 */
	public function test_legacy_file_is_read_and_migrated(): void {
		$stock = array(
			'hash-a' => array(
				'path'   => 'wp-content/a.php',
				'reason' => 'Test',
				'source' => 'user',
			),
			'hash-b' => array(
				'path'   => 'wp-content/b.php',
				'reason' => 'Test',
				'source' => 'user',
			),
		);
		$this->writeLegacyFile( $stock );

		$store = new GuardedArrayStore( $this->file );
		self::assertSame( $stock, $store->load() );

		/** The file was rewritten into the new format while loading. */
		$raw = (string) file_get_contents( $this->file );
		self::assertIsArray( GuardedJson::decode( $raw ), 'The legacy file must be guarded after load()' );
		self::assertSame( $stock, $store->load() );
	}

	/**
	 * The local content fingerprint store is a list (no map): this legacy form must survive the format change too.
	 */
	public function test_legacy_list_stays_a_list(): void {
		$this->writeLegacyFile( array( 'aabbccddeeff00112233445566778899', 'ffeeddccbbaa99887766554433221100' ) );

		$store  = new GuardedArrayStore( $this->file );
		$loaded = $store->load();

		self::assertSame( array( 'aabbccddeeff00112233445566778899', 'ffeeddccbbaa99887766554433221100' ), $loaded );
		self::assertSame( $loaded, $store->load(), 'A second load (new format) must be identical' );
	}

	/**
	 * Missing file returns an empty array.
	 *
	 * @return void
	 */
	public function test_missing_file_returns_an_empty_array(): void {
		$store = new GuardedArrayStore( $this->file );

		self::assertSame( array(), $store->load() );
	}

	/**
	 * Broken file returns an empty array.
	 *
	 * @return void
	 */
	public function test_broken_file_returns_an_empty_array(): void {
		file_put_contents( $this->file, 'kein php, kein json {{{' );

		$store = new GuardedArrayStore( $this->file );

		self::assertSame( array(), $store->load() );
	}

	/**
	 * The lost update regression: two consecutive mutations must keep BOTH entries, which is exactly what got lost with the
	 * old per-file read-modify-write through the OPcache state.
	 */
	public function test_sequential_mutations_keep_all_entries(): void {
		$store = new GuardedArrayStore( $this->file );

		self::assertTrue(
			$store->mutate(
				static function ( array $data ): array {
					$data['erster'] = array( 'path' => 'a.php' );
					return $data;
				}
			)
		);
		self::assertTrue(
			$store->mutate(
				static function ( array $data ): array {
					$data['zweiter'] = array( 'path' => 'b.php' );
					return $data;
				}
			)
		);

		$loaded = $store->load();
		self::assertArrayHasKey( 'erster', $loaded );
		self::assertArrayHasKey( 'zweiter', $loaded );
	}

	/**
	 * Mutate hands the current stock to the mutator.
	 *
	 * @return void
	 */
	public function test_mutate_hands_the_current_stock_to_the_mutator(): void {
		$store = new GuardedArrayStore( $this->file );
		$store->save( array( 'stock' => true ) );

		$seen = null;
		$store->mutate(
			static function ( array $data ) use ( &$seen ): array {
				$seen = $data;
				return $data;
			}
		);

		self::assertSame( array( 'stock' => true ), $seen );
	}

	/**
	 * Mutate migrates legacy stock before inserting.
	 *
	 * @return void
	 */
	public function test_mutate_migrates_legacy_stock_before_inserting(): void {
		$this->writeLegacyFile( array( 'alt' => array( 'path' => 'alt.php' ) ) );

		$store = new GuardedArrayStore( $this->file );
		$store->mutate(
			static function ( array $data ): array {
				$data['neu'] = array( 'path' => 'neu.php' );
				return $data;
			}
		);

		$loaded = $store->load();
		self::assertArrayHasKey( 'alt', $loaded, 'Legacy data must not be lost during mutate()' );
		self::assertArrayHasKey( 'neu', $loaded );
	}

	/**
	 * Ensure directory callback is called before writes.
	 *
	 * @return void
	 */
	public function test_ensure_directory_callback_is_called_before_writes(): void {
		$invocations = 0;
		$store       = new GuardedArrayStore(
			$this->file,
			static function () use ( &$invocations ): void {
				$invocations++;
			}
		);

		$store->save( array( 'a' => 1 ) );
		$store->mutate( static fn( array $d ): array => $d );

		self::assertGreaterThanOrEqual( 2, $invocations );
	}

	/**
	 * Save into an unwritable target fails.
	 *
	 * @return void
	 */
	public function test_save_into_an_unwritable_target_fails(): void {
		$store = new GuardedArrayStore( $this->dir . '/fehlt/tief/datei.php' );

		self::assertFalse( $store->save( array( 'a' => 1 ) ) );
	}

	/**
	 * A guarded store with a broken JSON part (aborted write) must NEVER be read with include: its exit would end the
	 * running request. The test runs in a separate PHP process: a misbehavior would end that process silently and show in
	 * the exit code.
	 */
	public function test_broken_guarded_store_is_not_executed(): void {
		$file = $this->dir . '/kaputt-gewaechtert.php';
		/**
		 * JSON cut off, the payload additionally contains the word return, which would otherwise trigger the legacy detection.
		 */
		file_put_contents( $file, GuardedJson::GUARD . '{"a": {"pattern": "return eval("' );

		$script     = sprintf(
			'<?php require %s; $s = new \\ReportedIP\\Scanner\\Engine\\Storage\\GuardedArrayStore(%s);'
				. ' $d = $s->load(); echo "ERREICHT:" . count($d);',
			var_export( dirname( __DIR__, 2 ) . '/vendor/autoload.php', true ),
			var_export( $file, true )
		);
		$scriptFile = $this->dir . '/probe.php';
		file_put_contents( $scriptFile, $script );

		$output = array();
		$status = 0;
		/**
		 * -n: start without php.ini. Otherwise startup warnings about missing extensions (apcu, imagick ...)
		 * mix into the output and the test fails on every host that lacks one of them.
		 */
		exec(
			escapeshellarg( PHP_BINARY ) . ' -n ' . escapeshellarg( $scriptFile ) . ' 2>&1',
			$output,
			$status
		);

		self::assertSame(
			'ERREICHT:0',
			trim( implode( '', $output ) ),
			'The guard must not be executed, otherwise the process ends before the output'
		);
		self::assertSame( 0, $status );
	}

	/**
	 * v3 hardening: a corrupt encoded payload whose base64 block happens to contain the character sequence "return" must not
	 * be read with include either. The guard (with its closing tag) always stands before any return, so the order heuristic
	 * still applies.
	 */
	public function test_broken_v3_payload_with_return_is_not_executed(): void {
		$file = $this->dir . '/kaputt-v3.php';
		/** base64 with a 'return' sequence but no valid gzinflate => decode() returns null, without execution. */
		file_put_contents( $file, GuardedJson::GUARD . "#cl-store:v3:z\ncmV0dXJuIGV2YWwo\n" );

		$script     = sprintf(
			'<?php require %s; $s = new \\ReportedIP\\Scanner\\Engine\\Storage\\GuardedArrayStore(%s);'
				. ' $d = $s->load(); echo "ERREICHT:" . count($d);',
			var_export( dirname( __DIR__, 2 ) . '/vendor/autoload.php', true ),
			var_export( $file, true )
		);
		$scriptFile = $this->dir . '/probe-v3.php';
		file_put_contents( $scriptFile, $script );

		$output = array();
		$status = 0;
		/**
		 * -n: start without php.ini. Otherwise startup warnings about missing extensions (apcu, imagick ...)
		 * mix into the output and the test fails on every host that lacks one of them.
		 */
		exec(
			escapeshellarg( PHP_BINARY ) . ' -n ' . escapeshellarg( $scriptFile ) . ' 2>&1',
			$output,
			$status
		);

		self::assertSame( 'ERREICHT:0', trim( implode( '', $output ) ) );
		self::assertSame( 0, $status );
	}

	/**
	 * Counter check for the hardening: a legacy store whose payload contains the closing PHP tag as a character sequence
	 * (common with signature patterns) must still be recognized as legacy and migrated.
	 */
	public function test_legacy_with_php_tag_in_the_payload_is_migrated(): void {
		$this->writeLegacyFile(
			array(
				array(
					'id'      => 'php_close_tag',
					'pattern' => '\\?' . '>\\s*<\\?php',
				),
			)
		);

		$store  = new GuardedArrayStore( $this->file );
		$loaded = $store->load();

		self::assertCount( 1, $loaded );
		self::assertSame( 'php_close_tag', $loaded[0]['id'] );
		self::assertStringStartsWith( GuardedJson::GUARD, (string) file_get_contents( $this->file ) );
	}
}
