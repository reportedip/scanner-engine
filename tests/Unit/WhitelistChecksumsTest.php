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
		foreach ( (array) glob( WP_CONTENT_DIR . '/scanner-test-storage/checksums/{plugins,core}/*', GLOB_BRACE ) as $file ) {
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
	 * The core checksums follow the locale of the installed package, not the site language: an English package on a German
	 * site asks for en_US, a de_DE package switched to de_DE_formal for de_DE.
	 *
	 * @return void
	 */
	public function test_core_checksums_follow_the_package_locale(): void {
		$urls = array();
		Functions\when( 'wp_remote_get' )->alias(
			static function ( string $url ) use ( &$urls ): array {
				$urls[] = $url;
				return array( 'response' => array( 'code' => 200 ) );
			}
		);
		Functions\when( 'is_wp_error' )->justReturn( false );
		Functions\when( 'wp_remote_retrieve_response_code' )->justReturn( 200 );
		Functions\when( 'wp_remote_retrieve_body' )->justReturn( (string) json_encode( array( 'checksums' => array( 'wp-load.php' => md5( 'x' ) ) ) ) );
		Functions\when( 'get_locale' )->justReturn( 'de_DE_formal' );

		unset( $GLOBALS['wp_local_package'] );
		( new WhitelistManager() )->fetch_checksums_for_slug( 'core', '' );
		$GLOBALS['wp_local_package'] = 'de_DE';
		( new WhitelistManager() )->fetch_checksums_for_slug( 'core', '' );
		unset( $GLOBALS['wp_local_package'] );

		self::assertSame(
			array(
				'https://api.wordpress.org/core/checksums/1.0/?version=6.8.3&locale=en_US',
				'https://api.wordpress.org/core/checksums/1.0/?version=6.8.3&locale=de_DE',
			),
			$urls
		);
		self::assertArrayHasKey( 'test_core_checksums_6.8.3_de_DE', $this->transients );
	}

	/**
	 * A folder name and a version header with characters a URL or a file name cannot carry are encoded: the request names
	 * them as one path segment each and the 404 marker stays inside the cache folder.
	 *
	 * @return void
	 */
	public function test_plugin_slug_and_version_are_encoded(): void {
		$urls = array();
		Functions\when( 'get_plugins' )->justReturn( array( 'odd slug+x/odd.php' => array( 'Version' => '1.0 beta/../../x' ) ) );
		Functions\when( 'wp_remote_get' )->alias(
			static function ( string $url ) use ( &$urls ): array {
				$urls[] = $url;
				return array( 'response' => array( 'code' => 404 ) );
			}
		);
		Functions\when( 'is_wp_error' )->justReturn( false );
		Functions\when( 'wp_remote_retrieve_response_code' )->justReturn( 404 );

		self::assertSame( 'no_checksums', ( new WhitelistManager() )->verify_package( 'plugin', 'odd slug+x' )['status'] );
		self::assertSame( array( 'https://downloads.wordpress.org/plugin-checksums/odd%20slug%2Bx/1.0%20beta%2F..%2F..%2Fx.json' ), $urls );
		self::assertFileExists( WP_CONTENT_DIR . '/scanner-test-storage/checksums/plugins/odd%20slug%2Bx-1.0%20beta%2F..%2F..%2Fx.fail' );
	}

	/**
	 * A 404 means no checksums. A 403 means the same only for a name wordpress.org cannot route; for a plain name it is a
	 * block on the way, like 408, 429 or a server error an outage, and the reason of the outage is kept.
	 *
	 * @return void
	 */
	public function test_a_refused_checksum_request_is_no_outage(): void {
		$code = 0;
		Functions\when( 'get_plugins' )->justReturn(
			array(
				'demo-refused/demo.php' => array( 'Version' => '1.0' ),
				'demo odd/demo.php'     => array( 'Version' => '1.0' ),
			)
		);
		Functions\when( 'wp_remote_get' )->justReturn( array() );
		Functions\when( 'is_wp_error' )->justReturn( false );
		Functions\when( 'wp_remote_retrieve_response_code' )->alias(
			static function () use ( &$code ): int {
				return $code;
			}
		);

		$statuses = array();
		$reasons  = array();
		foreach ( array( 'demo-refused' => array( 403, 404, 408, 429, 503 ), 'demo odd' => array( 403 ) ) as $slug => $codes ) {
			foreach ( $codes as $code ) {
				foreach ( (array) glob( WP_CONTENT_DIR . '/scanner-test-storage/checksums/plugins/*' ) as $file ) {
					@unlink( (string) $file );
				}
				$manager                    = new WhitelistManager();
				$statuses[ "$slug $code" ] = $manager->verify_package( 'plugin', $slug )['status'];
				$reasons[ "$slug $code" ]  = $manager->get_checksum_outage_reason();
			}
		}

		self::assertSame(
			array(
				'demo-refused 403' => 'unreachable',
				'demo-refused 404' => 'no_checksums',
				'demo-refused 408' => 'unreachable',
				'demo-refused 429' => 'unreachable',
				'demo-refused 503' => 'unreachable',
				'demo odd 403'     => 'no_checksums',
			),
			$statuses
		);
		self::assertSame( 'HTTP 503', $reasons['demo-refused 503'] );
		self::assertSame( '', $reasons['demo-refused 404'] );
	}

	/**
	 * A downloaded set is cached as <slug>-<version>.json; a name longer than 200 bytes after encoding becomes its md5.
	 *
	 * @return void
	 */
	public function test_checksum_cache_file_names(): void {
		$long = str_repeat( 'very-long-plugin-folder-', 9 );
		Functions\when( 'get_plugins' )->justReturn(
			array(
				'demo-cache/demo.php' => array( 'Version' => '2.0' ),
				$long . '/demo.php'   => array( 'Version' => '1.0' ),
			)
		);
		Functions\when( 'wp_remote_get' )->justReturn( array() );
		Functions\when( 'is_wp_error' )->justReturn( false );
		Functions\when( 'wp_remote_retrieve_response_code' )->justReturn( 200 );
		Functions\when( 'wp_remote_retrieve_body' )->justReturn( (string) json_encode( array( 'files' => array( 'demo.php' => array( 'md5' => md5( 'x' ) ) ) ) ) );
		Functions\when( 'wp_json_encode' )->alias( 'json_encode' );

		$manager = new WhitelistManager();
		$manager->verify_package( 'plugin', 'demo-cache' );
		$manager->verify_package( 'plugin', $long );

		$dir = WP_CONTENT_DIR . '/scanner-test-storage/checksums/plugins/';
		self::assertFileExists( $dir . 'demo-cache-2.0.json' );
		self::assertFileExists( $dir . md5( $long . '-1.0' ) . '.json' );
	}

	/**
	 * The package locale falls back to en_US for an empty or non-string $wp_local_package, and a 200 without a set for the
	 * package locale asks for en_US; a 200 without a set there too is no outage, a 403 for core is.
	 *
	 * @return void
	 */
	public function test_core_locale_fallbacks(): void {
		$urls   = array();
		$bodies = array();
		$code   = 200;
		Functions\when( 'wp_remote_get' )->alias(
			static function ( string $url ) use ( &$urls ): array {
				$urls[] = $url;
				return array( 'url' => $url );
			}
		);
		Functions\when( 'is_wp_error' )->justReturn( false );
		Functions\when( 'wp_remote_retrieve_response_code' )->alias(
			static function () use ( &$code ): int {
				return $code;
			}
		);
		Functions\when( 'wp_remote_retrieve_body' )->alias(
			static function ( array $response ) use ( &$bodies ): string {
				foreach ( $bodies as $fragment => $body ) {
					if ( false !== strpos( $response['url'], $fragment ) ) {
						return $body;
					}
				}
				return '{"checksums":false}';
			}
		);

		foreach ( array( '', 123 ) as $package ) {
			$GLOBALS['wp_local_package'] = $package;
			$urls                        = array();
			( new WhitelistManager() )->fetch_checksums_for_slug( 'core', '' );
			self::assertSame( array( 'https://api.wordpress.org/core/checksums/1.0/?version=6.8.3&locale=en_US' ), $urls, 'fallback for ' . var_export( $package, true ) );
		}

		$GLOBALS['wp_local_package'] = 'de_DE';
		$bodies                      = array( 'locale=en_US' => (string) json_encode( array( 'checksums' => array( 'wp-load.php' => md5( 'x' ) ) ) ) );
		$urls                        = array();
		$this->transients            = array();
		self::assertTrue( ( new WhitelistManager() )->fetch_checksums_for_slug( 'core', '' ), 'the en_US set is used' );
		self::assertSame(
			array(
				'https://api.wordpress.org/core/checksums/1.0/?version=6.8.3&locale=de_DE',
				'https://api.wordpress.org/core/checksums/1.0/?version=6.8.3&locale=en_US',
			),
			$urls
		);

		$bodies           = array();
		$this->transients = array();
		self::assertSame( 'no_checksums', ( new WhitelistManager() )->verify_package( 'core' )['status'], 'no set anywhere is no outage' );

		$code             = 403;
		$this->transients = array();
		self::assertSame( 'unreachable', ( new WhitelistManager() )->verify_package( 'core' )['status'], 'a 403 for a plain version is a block' );
		unset( $GLOBALS['wp_local_package'] );
	}

	/**
	 * wordpress.org can vouch for a plugin path of a set it delivered for another version and for a core path of the set,
	 * or any wp-admin or wp-includes path while no core set is at hand. A foreign file in the plugin folder, a premium
	 * plugin, mu-plugins and uploads it cannot vouch for.
	 *
	 * @return void
	 */
	public function test_known_package_paths(): void {
		Functions\when( 'get_plugins' )->justReturn( array( 'akismet/akismet.php' => array( 'Version' => '5.1' ) ) );
		file_put_contents( WP_CONTENT_DIR . '/scanner-test-storage/checksums/plugins/akismet-5.0.json', (string) json_encode( array( 'known.php' => array( 'md5' => md5( 'k' ) ) ) ) );

		$manager = new WhitelistManager();
		self::assertTrue( $manager->is_known_package_path( WP_PLUGIN_DIR . '/akismet/known.php' ) );
		self::assertFalse( $manager->is_known_package_path( WP_PLUGIN_DIR . '/akismet/x.php' ), 'a foreign file in a wp.org folder' );
		self::assertFalse( $manager->is_known_package_path( WP_PLUGIN_DIR . '/premium/premium.php' ) );
		self::assertFalse( $manager->is_known_package_path( WP_CONTENT_DIR . '/mu-plugins/loader.php' ) );
		self::assertFalse( $manager->is_known_package_path( WP_CONTENT_DIR . '/uploads/2026/x.php' ) );
		self::assertFalse( $manager->is_known_package_path( ABSPATH . 'wp-includes/any.php' ), 'no core set at hand, none kept' );
		self::assertFalse( $manager->is_known_package_path( ABSPATH . 'shell.php' ) );

		$dir = WP_CONTENT_DIR . '/scanner-test-storage/checksums/core';
		if ( ! is_dir( $dir ) ) {
			mkdir( $dir, 0777, true );
		}
		file_put_contents( $dir . '/6.8.2-de_DE.json', (string) json_encode( array( 'wp-includes/kept.php' => md5( 'k' ) ) ) );
		$manager = new WhitelistManager();
		self::assertTrue( $manager->is_known_package_path( ABSPATH . 'wp-includes/kept.php' ), 'a kept set of another release and locale' );
		self::assertFalse( $manager->is_known_package_path( ABSPATH . 'wp-includes/any.php' ), 'a path no kept set lists' );
		unlink( $dir . '/6.8.2-de_DE.json' );

		$this->transients['test_core_checksums_6.8.3_en_US'] = array( 'wp-includes/listed.php' => md5( 'l' ) );
		$manager = new WhitelistManager();
		$manager->set_checksum_fetching( false );
		$manager->get_hash_verification( ABSPATH . 'wp-includes/listed.php', md5( 'l' ) );
		self::assertTrue( $manager->is_known_package_path( ABSPATH . 'wp-includes/listed.php' ) );
		self::assertFalse( $manager->is_known_package_path( ABSPATH . 'wp-includes/any.php' ), 'a foreign file next to core' );
		self::assertFileExists( $dir . '/6.8.3-en_US.json', 'a loaded core set is kept as a file' );
		unlink( $dir . '/6.8.3-en_US.json' );
	}

	/**
	 * A cached set counts only for exactly its plugin: the sets of contact-form-7 never answer for contact or contact-form.
	 *
	 * @return void
	 */
	public function test_kept_plugin_sets_match_the_exact_slug(): void {
		Functions\when( 'get_plugins' )->justReturn( array() );
		$plugins = WP_CONTENT_DIR . '/scanner-test-storage/checksums/plugins/';
		file_put_contents( $plugins . 'contact-form-7-5.9.json', (string) json_encode( array( 'includes/x.php' => array( 'md5' => md5( 'x' ) ) ) ) );
		file_put_contents( $plugins . 'contact-1.2-beta1.json', (string) json_encode( array( 'own.php' => array( 'md5' => md5( 'o' ) ) ) ) );

		$manager = new WhitelistManager();
		self::assertTrue( $manager->is_known_package_path( WP_PLUGIN_DIR . '/contact-form-7/includes/x.php' ) );
		self::assertFalse( $manager->is_known_package_path( WP_PLUGIN_DIR . '/contact/includes/x.php' ), 'contact is not contact-form-7' );
		self::assertFalse( $manager->is_known_package_path( WP_PLUGIN_DIR . '/contact-form/includes/x.php' ), 'contact-form is not contact-form-7' );
		self::assertTrue( $manager->is_known_package_path( WP_PLUGIN_DIR . '/contact/own.php' ), 'a pre-release version of contact' );

		unlink( $plugins . 'contact-form-7-5.9.json' );
		unlink( $plugins . 'contact-1.2-beta1.json' );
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
		self::assertSame( 'no_provider', $manager->verify_package( 'theme', 'twentytwentyfive' )['reason'] );
		self::assertSame(
			array(
				'provider' => false,
				'themes'   => 0,
				'compared' => 0,
			),
			$manager->theme_checksum_state()
		);
		self::assertSame( array(), array_values( preg_grep( '#theme-checksums#', $urls ) ), 'no request for theme checksums' );
	}

	/**
	 * A new kept core set leaves only itself and the set used before it; a kept set is decoded once per instance.
	 *
	 * @return void
	 */
	public function test_kept_core_sets_are_pruned_and_read_once(): void {
		$dir = WP_CONTENT_DIR . '/scanner-test-storage/checksums/core/';
		if ( ! is_dir( $dir ) ) {
			mkdir( $dir, 0777, true );
		}
		foreach ( array( '6.7.1-en_US' => 300, '6.8.1-en_US' => 200, '6.8.2-de_DE' => 100 ) as $name => $age ) {
			file_put_contents( $dir . $name . '.json', (string) json_encode( array( 'wp-includes/' . $name . '.php' => md5( $name ) ) ) );
			touch( $dir . $name . '.json', time() - $age );
		}

		$manager = new WhitelistManager();
		self::assertTrue( $manager->is_known_package_path( ABSPATH . 'wp-includes/6.7.1-en_US.php' ) );
		file_put_contents( $dir . '6.7.1-en_US.json', '{}' );
		touch( $dir . '6.7.1-en_US.json', time() - 300 );
		self::assertTrue( $manager->is_known_package_path( ABSPATH . 'wp-includes/6.7.1-en_US.php' ), 'decoded once, not read again' );

		$this->transients['test_core_checksums_6.8.3_en_US'] = array( 'wp-includes/current.php' => md5( 'c' ) );
		$scan = new WhitelistManager();
		$scan->set_checksum_fetching( false );
		$scan->get_hash_verification( ABSPATH . 'wp-includes/current.php', md5( 'c' ) );

		$left = array_map( 'basename', (array) glob( $dir . '*.json' ) );
		sort( $left );
		self::assertSame( array( '6.8.2-de_DE.json', '6.8.3-en_US.json' ), $left, 'the current set and the one used before it' );
		foreach ( $left as $name ) {
			unlink( $dir . $name );
		}
	}
}
