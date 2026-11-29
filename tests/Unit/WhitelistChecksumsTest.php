<?php
/**
 * Tests for the wp.org checksum cache and comparison of the WhitelistManager.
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
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Core checksums are cached per WordPress version, plugin checksums compare against every published md5 value and a
 * broken cache file counts as missing.
 */
final class WhitelistChecksumsTest extends TestCase {

	/**
	 * Transients written during the test.
	 *
	 * @var array<string, mixed>
	 */
	private array $transients = array();

	/**
	 * Stubs the WordPress functions the checksum loaders touch.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		$GLOBALS['wp_version'] = '6.8.3';
		$this->transients      = array();
		if ( ! is_dir( WP_CONTENT_DIR . '/scanner-test-storage/checksums/plugins' ) ) {
			mkdir( WP_CONTENT_DIR . '/scanner-test-storage/checksums/plugins', 0777, true );
		}

		Functions\when( 'wp_normalize_path' )->alias( static fn( string $path ): string => str_replace( '\\', '/', $path ) );
		Functions\when( 'get_locale' )->justReturn( 'en_US' );
		Functions\when( 'get_theme_root' )->justReturn( WP_CONTENT_DIR . '/themes' );
		Functions\when( 'wp_get_themes' )->justReturn( array() );
		Functions\when( 'wp_mkdir_p' )->alias( static fn( string $dir ): bool => is_dir( $dir ) || mkdir( $dir, 0777, true ) );
		Functions\when( 'get_transient' )->alias( fn( string $key ) => $this->transients[ $key ] ?? false );
		Functions\when( 'delete_transient' )->alias(
			function ( string $key ): bool {
				unset( $this->transients[ $key ] );
				return true;
			}
		);
		Functions\when( 'set_transient' )->alias(
			function ( string $key, $value ): bool {
				$this->transients[ $key ] = $value;
				return true;
			}
		);
	}

	/**
	 * Removes the globals and the checksum cache.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		unset( $GLOBALS['wp_version'] );
		foreach ( (array) glob( WP_CONTENT_DIR . '/scanner-test-storage/checksums/plugins/*' ) as $file ) {
			@unlink( (string) $file );
		}
		parent::tearDown();
	}

	/**
	 * Core checksums cached for another WordPress version count as missing and queue core for the verifying phase.
	 *
	 * @return void
	 */
	public function test_core_checksums_of_another_version_are_not_used(): void {
		$file = ABSPATH . 'wp-includes/version.php';
		$hash = md5( 'core file' );

		$this->transients['test_core_checksums_6.8.2_en_US'] = array( 'wp-includes/version.php' => $hash );
		$this->transients['test_core_checksums']             = array( 'wp-includes/version.php' => $hash );
		$manager = new WhitelistManager();
		$manager->set_checksum_fetching( false );
		self::assertFalse( $manager->get_hash_verification( $file, $hash )['verified'], 'neither another release nor the key of 6.5.84 is read' );
		self::assertSame( array( 'core' ), $manager->get_pending_checksum_slugs() );
		self::assertArrayNotHasKey( 'test_core_checksums', $this->transients, 'the key of 6.5.84 is gone' );

		$this->transients['test_core_checksums_6.8.3_en_US'] = array( 'wp-includes/version.php' => $hash );
		$manager = new WhitelistManager();
		$manager->set_checksum_fetching( false );
		self::assertTrue( $manager->get_hash_verification( $file, $hash )['verified'] );
		self::assertSame( array(), $manager->get_pending_checksum_slugs() );
	}

	/**
	 * A rebuilt release publishes several md5 values for one file; the scan accepts each of them like checksums verify.
	 *
	 * @return void
	 */
	public function test_any_published_md5_verifies_the_file(): void {
		$file = WP_PLUGIN_DIR . '/hello-dolly/hello.php';
		if ( ! is_dir( dirname( $file ) ) ) {
			mkdir( dirname( $file ), 0777, true );
		}
		file_put_contents( $file, "<?php\n/* Hello Dolly */\n" );
		$hash = (string) md5_file( $file );
		Functions\when( 'get_plugins' )->justReturn( array( 'hello-dolly/hello.php' => array( 'Version' => '1.6' ) ) );
		file_put_contents( WP_CONTENT_DIR . '/scanner-test-storage/checksums/plugins/hello-dolly-1.6.json', (string) json_encode( array( 'hello.php' => array( 'md5' => array( md5( 'older build' ), $hash ) ) ) ) );

		$manager = new WhitelistManager();
		$manager->set_checksum_fetching( false );

		self::assertSame(
			array(
				'verified' => true,
				'source'   => 'wp_plugin',
			),
			$manager->get_hash_verification( $file, $hash )
		);
		self::assertTrue( $manager->is_whitelisted( $file ) );
		unlink( $file );
	}

	/**
	 * A cache file cut off while writing counts as missing: the slug is queued for a fresh download and the broken file
	 * goes, instead of leaving the plugin unverified for a week.
	 *
	 * @return void
	 */
	public function test_truncated_checksum_cache_is_not_used(): void {
		$cache = WP_CONTENT_DIR . '/scanner-test-storage/checksums/plugins/akismet-5.0.json';
		Functions\when( 'get_plugins' )->justReturn( array( 'akismet/akismet.php' => array( 'Version' => '5.0' ) ) );
		file_put_contents( $cache, '{"akismet.php":{"md5":"0cc1' );

		$manager = new WhitelistManager();
		$manager->set_checksum_fetching( false );
		$manager->get_hash_verification( WP_PLUGIN_DIR . '/akismet/akismet.php', md5( 'x' ) );

		self::assertContains( 'plugin:akismet', $manager->get_pending_checksum_slugs() );
		self::assertFileDoesNotExist( $cache );
	}

	/**
	 * wordpress.org publishes no theme checksums (downloads.wordpress.org/theme-checksums/ answers 404 for every theme), so
	 * no path asks for them: not the scan, not the verifying phase, not `checksums verify --theme`, and no theme slug is
	 * queued. A theme file gets no theme checksum verdict; a file of a bundled theme still matches the core checksums.
	 *
	 * @return void
	 */
	public function test_theme_checksums_are_never_requested(): void {
		$theme = new class() {

			/**
			 * Stylesheet slug.
			 *
			 * @return string
			 */
			public function get_stylesheet(): string {
				return 'twentytwentyfive';
			}

			/**
			 * Header value.
			 *
			 * @param string $key Header.
			 * @return string
			 */
			public function get( string $key ): string {
				return 'Version' === $key ? '1.2' : '';
			}
		};
		$urls  = array();
		Functions\when( 'wp_get_themes' )->justReturn( array( 'twentytwentyfive' => $theme ) );
		Functions\when( 'wp_remote_get' )->alias(
			static function ( string $url ) use ( &$urls ): array {
				$urls[] = $url;
				return array( 'response' => array( 'code' => 404 ) );
			}
		);
		Functions\when( 'is_wp_error' )->justReturn( false );
		Functions\when( 'wp_remote_retrieve_response_code' )->alias( static fn( array $response ): int => $response['response']['code'] );
		$file = WP_CONTENT_DIR . '/themes/twentytwentyfive/functions.php';
		$hash = md5( 'bundled theme file' );
		$this->transients['test_core_checksums_6.8.3_en_US'] = array( 'wp-content/themes/twentytwentyfive/functions.php' => $hash );

		$scan = new WhitelistManager();
		$scan->set_checksum_fetching( false );
		$scan->get_hash_verification( WP_CONTENT_DIR . '/themes/twentytwentyfive/extra.php', md5( 'x' ) );
		self::assertSame( array(), $scan->get_pending_checksum_slugs(), 'no theme slug waits for the verifying phase' );

		$manager = new WhitelistManager();
		self::assertSame(
			array(
				'verified' => true,
				'source'   => 'wp_core',
			),
			$manager->get_hash_verification( $file, $hash )
		);
		self::assertSame(
			array(
				'verified' => false,
				'source'   => 'none',
			),
			$manager->get_hash_verification( WP_CONTENT_DIR . '/themes/twentytwentyfive/extra.php', md5( 'x' ) )
		);
		self::assertFalse( $manager->has_checksums_for_path( $file ) );
		self::assertFalse( $manager->fetch_checksums_for_slug( 'theme', 'twentytwentyfive' ) );
		self::assertSame( 'no_checksums', $manager->verify_package( 'theme', 'twentytwentyfive' )['status'] );
		self::assertSame( array(), array_values( preg_grep( '#theme-checksums#', $urls ) ), 'no request for theme checksums' );
	}
}
