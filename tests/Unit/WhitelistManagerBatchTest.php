<?php
/**
 * Tests for the batch whitelist API of the WhitelistManager (6.5.16).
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
use ReportedIP\Scanner\Engine\Storage\GuardedArrayStore;
use ReportedIP\Scanner\Engine\Storage\GuardedJson;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;
use ReportedIP\Scanner\Engine\Tests\Support\FakeVerdictProvider;
use ReportedIP\Scanner\Engine\Tests\TestCase;
use ReflectionClass;

/**
 * Tests for the batch whitelist API of the WhitelistManager (6.5.16).
 *
 * Covers the customer bug: bulk whitelisting through the dashboard lost entries (saving per file through the OPcache
 * cached include state), and feed confirmed malware could apparently be approved locally with success.
 */
final class WhitelistManagerBatchTest extends TestCase {

	/** @var string */
	private $dir;

	/** @var string */
	private $wlFile;

	protected function setUp(): void {
		parent::setUp();

		$this->dir = sys_get_temp_dir() . '/cl-wl-batch-' . uniqid( '', true );
		mkdir( $this->dir, 0777, true );
		$this->wlFile = $this->dir . '/user-file-whitelist.php';

		Functions\when( 'wp_normalize_path' )->alias(
			static fn( string $path ): string => str_replace( '\\', '/', $path )
		);
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'current_time' )->justReturn( '2026-07-30 12:00:00' );
	}

	protected function tearDown(): void {
		foreach ( (array) glob( $this->dir . '/*' ) as $file ) {
			@unlink( (string) $file );
		}
		@rmdir( $this->dir );
		parent::tearDown();
	}

	/**
	 * Manager without constructor, with an injected store and disabled lazy loading: feed malware hashes are set directly.
	 *
	 * @param array<int, string> $malwareHashes
	 */
	/**
	 * Verdict store with predefined malware verdicts.
	 *
	 * Since 6.6.0 the verdict "confirmed malware" no longer comes from a distributed data set but from the answers this
	 * installation asked for itself.
	 *
	 * @param array<int, string> $malwareHashes Hashes known as malware.
	 * @return FakeVerdictProvider
	 */
	private function verdictCache( array $malwareHashes ): FakeVerdictProvider {
		return new FakeVerdictProvider( array_fill_keys( $malwareHashes, 'rejected' ) );
	}

	private function manager( array $malwareHashes = array() ): WhitelistManager {
		$ref = new ReflectionClass( WhitelistManager::class );
		/** @var WhitelistManager $manager */
		$manager = $ref->newInstanceWithoutConstructor();

		$store = new GuardedArrayStore( $this->wlFile );
		foreach (
			array(
				'user_store'          => $store,
				'user_whitelist_file' => $this->wlFile,
				'whitelist_loaded'    => true,
				'verdict_cache'       => $this->verdictCache( $malwareHashes ),
			) as $prop => $value
		) {
			$p = $ref->getProperty( $prop );
			$p->setValue( $manager, $value );
		}

		return $manager;
	}

	private function fixtureFile( string $name, string $content ): string {
		$path = $this->dir . '/' . $name;
		file_put_contents( $path, $content );

		return $path;
	}

	/**
	 * @return array<string, mixed>
	 */
	private function storedWhitelist(): array {
		$raw = (string) file_get_contents( $this->wlFile );

		return (array) GuardedJson::decode( $raw );
	}

	/**
	 * Batch persists all files.
	 *
	 * @return void
	 */
	public function test_batch_persists_all_files(): void {
		$a = $this->fixtureFile( 'a.php', '<?php // a' );
		$b = $this->fixtureFile( 'b.php', '<?php // b' );
		$c = $this->fixtureFile( 'c.php', '<?php // c' );

		$result = $this->manager()->add_batch_to_whitelist( array( $a, $b, $c ), 'Testlauf' );

		self::assertCount( 3, $result['added'] );
		self::assertSame( array(), $result['failed'] );

		$stored = $this->storedWhitelist();
		self::assertCount( 3, $stored );
		self::assertArrayHasKey( md5_file( $a ), $stored );
		self::assertArrayHasKey( md5_file( $b ), $stored );
		self::assertArrayHasKey( md5_file( $c ), $stored );
	}

	/**
	 * The lost update regression of the customer bug: stock from a legacy var_export file (state of 6.5.15) plus batch add;
	 * in the end stock AND all new entries must be in the file.
	 */
	public function test_batch_keeps_legacy_data(): void {
		$legacy = "<?php\nif (!defined('ABSPATH')) {\n\texit;\n}\n\nreturn " . var_export(
			array(
				'stock-hash' => array(
					'path'   => 'wp-content/alt.php',
					'reason' => 'Alt',
					'source' => 'user',
				),
			),
			true
		) . ";\n";
		file_put_contents( $this->wlFile, $legacy );

		$y = $this->fixtureFile( 'y.php', '<?php // y' );
		$z = $this->fixtureFile( 'z.php', '<?php // z' );

		$result = $this->manager()->add_batch_to_whitelist( array( $y, $z ), 'Bulk' );

		self::assertCount( 2, $result['added'] );

		$stored = $this->storedWhitelist();
		self::assertArrayHasKey( 'stock-hash', $stored, 'Legacy data must not be lost' );
		self::assertArrayHasKey( md5_file( $y ), $stored );
		self::assertArrayHasKey( md5_file( $z ), $stored );
	}

	/**
	 * Feed malware is rejected and not persisted.
	 *
	 * @return void
	 */
	public function test_feed_malware_is_rejected_and_not_persisted(): void {
		$file = $this->fixtureFile( 'evil.php', '<?php eval($_POST["x"]);' );
		$hash = (string) md5_file( $file );

		$result = $this->manager( array( $hash ) )->add_batch_to_whitelist( array( $file ), 'Versuch' );

		self::assertSame( array(), $result['added'] );
		self::assertSame( array( 'known_malware' ), array_values( $result['failed'] ) );
		self::assertFalse( file_exists( $this->wlFile ), 'Nothing may be stored' );
	}

	/**
	 * Missing file ends up in failed.
	 *
	 * @return void
	 */
	public function test_missing_file_ends_up_in_failed(): void {
		$result = $this->manager()->add_batch_to_whitelist( array( $this->dir . '/gibts-nicht.php' ) );

		self::assertSame( array(), $result['added'] );
		self::assertSame( 'not_found', $result['failed'][ $this->dir . '/gibts-nicht.php' ] );
	}

	/**
	 * Mixed operation good and bad files.
	 *
	 * @return void
	 */
	public function test_mixed_operation_good_and_bad_files(): void {
		$good          = $this->fixtureFile( 'gut.php', '<?php // ok' );
		$malicious     = $this->fixtureFile( 'boese.php', '<?php // boese' );
		$maliciousHash = (string) md5_file( $malicious );

		$result = $this->manager( array( $maliciousHash ) )->add_batch_to_whitelist(
			array(
				$good,
				$malicious,
				$this->dir . '/fehlt.php',
			),
			'Misch'
		);

		self::assertSame( array( $good => md5_file( $good ) ), $result['added'] );
		self::assertSame( 'known_malware', $result['failed'][ $malicious ] );
		self::assertSame( 'not_found', $result['failed'][ $this->dir . '/fehlt.php' ] );

		$stored = $this->storedWhitelist();
		self::assertArrayHasKey( (string) md5_file( $good ), $stored );
		self::assertArrayNotHasKey( $maliciousHash, $stored );
	}

	/**
	 * Characterization of the BC shim: add_to_whitelist() stays bool and uses the batch path internally (one caller:
	 * query_api_for_hash, legacy alias).
	 */
	public function test_add_to_whitelist_delegates_as_batch_of_one(): void {
		$file    = $this->fixtureFile( 'einzeln.php', '<?php // einzeln' );
		$manager = $this->manager();

		self::assertTrue( $manager->add_to_whitelist( $file, 'Einzeln' ) );
		self::assertFalse( $manager->add_to_whitelist( $this->dir . '/fehlt.php' ) );

		$stored = $this->storedWhitelist();
		self::assertSame( 'Einzeln', $stored[ (string) md5_file( $file ) ]['reason'] );
		self::assertSame( 'user', $stored[ (string) md5_file( $file ) ]['source'] );
	}

	/**
	 * Precomputed hash is adopted.
	 *
	 * @return void
	 */
	public function test_precomputed_hash_is_adopted(): void {
		$file = $this->fixtureFile( 'hash.php', '<?php // hash' );

		$result = $this->manager()->add_batch_to_whitelist(
			array(
				array(
					'path'   => $file,
					'hash'   => 'ABCDEF0123456789ABCDEF0123456789',
					'reason' => 'Vorgabe',
				),
			)
		);

		self::assertSame( array( 'abcdef0123456789abcdef0123456789' ), array_values( $result['added'] ) );
		self::assertArrayHasKey( 'abcdef0123456789abcdef0123456789', $this->storedWhitelist() );
	}

	/**
	 * Is hash whitelisted sees fresh batch entries.
	 *
	 * @return void
	 */
	public function test_is_hash_whitelisted_sees_fresh_batch_entries(): void {
		$file    = $this->fixtureFile( 'frisch.php', '<?php // frisch' );
		$manager = $this->manager();

		$manager->add_batch_to_whitelist( array( $file ) );

		self::assertTrue( $manager->is_hash_whitelisted( (string) md5_file( $file ) ) );
		self::assertFalse( $manager->is_hash_whitelisted( '0000000000000000000000000000000f' ) );
	}

	/**
	 * Get user whitelisted paths groups by path.
	 *
	 * @return void
	 */
	public function test_get_user_whitelisted_paths_groups_by_path(): void {
		$file    = $this->fixtureFile( 'pfad.php', '<?php // pfad' );
		$manager = $this->manager();
		$manager->add_batch_to_whitelist( array( $file ) );

		$paths = $manager->get_user_whitelisted_paths();

		self::assertCount( 1, $paths );
		$hashes = reset( $paths );
		self::assertSame( array( md5_file( $file ) ), $hashes );
	}

	/**
	 * Remove from whitelist removes the entry.
	 *
	 * @return void
	 */
	public function test_remove_from_whitelist_removes_the_entry(): void {
		$file    = $this->fixtureFile( 'weg.php', '<?php // weg' );
		$manager = $this->manager();
		$manager->add_batch_to_whitelist( array( $file ) );
		$hash = (string) md5_file( $file );

		self::assertTrue( $manager->remove_from_whitelist( $hash ) );
		self::assertFalse( $manager->remove_from_whitelist( $hash ), 'A second removal must return false' );
		self::assertArrayNotHasKey( $hash, $this->storedWhitelist() );
	}
}
