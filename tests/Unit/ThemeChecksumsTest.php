<?php
/**
 * Tests for the theme checksums a provider hands in.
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
use ReportedIP\Scanner\Engine\Contracts\ThemeChecksumsInterface;
use ReportedIP\Scanner\Engine\Tests\TestCase;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * With a provider theme files are compared like plugin files: verified, modified, added; a child theme and a theme the
 * provider has no set for are no_checksums without a second request for a day, an outage leaves them unverified.
 */
final class ThemeChecksumsTest extends TestCase {

	private const THEMES = WP_CONTENT_DIR . '/themes/';
	private const CACHE  = WP_CONTENT_DIR . '/scanner-test-storage/checksums/themes/';

	/**
	 * Provider answers by slug and the requests it got.
	 *
	 * @var array<string, array<string, mixed>>
	 */
	private array $answers = array();

	/**
	 * Requests of the provider, slug and version.
	 *
	 * @var array<int, string>
	 */
	private array $asked = array();

	/**
	 * Stubs WordPress and lays out a parent theme, a child theme and a premium theme.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();
		$this->answers = array();
		$this->asked   = array();
		$GLOBALS['wp_version'] = '6.8.3';

		Functions\when( 'wp_normalize_path' )->alias( static fn( string $path ): string => str_replace( '\\', '/', $path ) );
		Functions\when( 'get_locale' )->justReturn( 'en_US' );
		Functions\when( 'get_theme_root' )->justReturn( rtrim( self::THEMES, '/' ) );
		Functions\when( 'get_plugins' )->justReturn( array() );
		Functions\when( 'get_transient' )->justReturn( array( 'wp-includes/x.php' => md5( 'x' ) ) );
		Functions\when( 'wp_mkdir_p' )->alias( static fn( string $dir ): bool => is_dir( $dir ) || mkdir( $dir, 0777, true ) );
		Functions\when( 'wp_json_encode' )->alias( 'json_encode' );
		Functions\when( 'wp_get_themes' )->justReturn(
			array(
				'parent'  => self::theme( '1.2', false, self::THEMES . 'parent' ),
				'child'   => self::theme( '1.0', true, self::THEMES . 'child' ),
				'premium' => self::theme( '3.0', false, self::THEMES . 'premium' ),
			)
		);

		self::put( 'parent/style.css', 'style' );
		self::put( 'parent/functions.php', '<?php // original' );
		self::put( 'child/functions.php', '<?php // child' );
		self::put( 'premium/functions.php', '<?php // premium' );
	}

	/**
	 * Removes themes and cache.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		foreach ( array( self::THEMES . 'parent', self::THEMES . 'child', self::THEMES . 'premium', self::CACHE, WP_CONTENT_DIR . '/extra-themes' ) as $dir ) {
			self::remove( $dir );
		}
		unset( $GLOBALS['wp_version'] );
		parent::tearDown();
	}

	/**
	 * A manager with the test provider.
	 *
	 * @return WhitelistManager
	 */
	private function manager(): WhitelistManager {
		$test     = $this;
		$provider = new class( $test ) implements ThemeChecksumsInterface {

			/**
			 * Test case that answers.
			 *
			 * @var ThemeChecksumsTest
			 */
			private ThemeChecksumsTest $test;

			/**
			 * @param ThemeChecksumsTest $test Test case.
			 */
			public function __construct( ThemeChecksumsTest $test ) {
				$this->test = $test;
			}

			/**
			 * Answer of the test case.
			 *
			 * @param string $slug    Theme.
			 * @param string $version Version.
			 * @return array{status: string, files?: array<string, mixed>, reason?: string}
			 */
			public function themeChecksums( string $slug, string $version ): array {
				return $this->test->answer( $slug, $version );
			}
		};
		$manager = new WhitelistManager();
		$manager->set_theme_checksums_provider( $provider );

		return $manager;
	}

	/**
	 * Provider callback.
	 *
	 * @param string $slug    Theme.
	 * @param string $version Version.
	 * @return array{status: string, files?: array<string, mixed>, reason?: string}
	 */
	public function answer( string $slug, string $version ): array {
		$this->asked[] = $slug . '@' . $version;
		if ( 'boom' === ( $this->answers[ $slug ]['status'] ?? '' ) ) {
			throw new \RuntimeException( 'provider failed' );
		}

		return $this->answers[ $slug ] ?? array( 'status' => ThemeChecksumsInterface::STATUS_NONE );
	}

	/**
	 * The set of the parent theme release.
	 *
	 * @return void
	 */
	private function parentSet(): void {
		$this->answers['parent'] = array(
			'status' => ThemeChecksumsInterface::STATUS_OK,
			'files'  => array(
				'style.css'     => array( 'md5' => md5( 'style' ) ),
				'functions.php' => array(
					'md5'    => md5( '<?php // original' ),
					'sha256' => hash( 'sha256', '<?php // original' ),
				),
				'gone.php'      => array( 'md5' => md5( 'removed on purpose' ) ),
			),
		);
	}

	/**
	 * An unchanged release is verified and cached once; a changed file is modified, a foreign code file added.
	 *
	 * @return void
	 */
	public function test_parent_theme_verified_modified_added(): void {
		$this->parentSet();

		$result = $this->manager()->verify_package( 'theme', 'parent' );
		self::assertSame( 'verified', $result['status'] );
		self::assertSame( '1.2', $result['version'] );
		self::assertFileExists( self::CACHE . 'parent-1.2.json' );
		self::assertSame( array( 'parent@1.2' ), $this->asked );

		self::put( 'parent/functions.php', '<?php // changed' );
		self::put( 'parent/inc/shell.php', '<?php system( $_GET["c"] );' );
		self::put( 'parent/readme.txt', 'not code' );
		$result = $this->manager()->verify_package( 'theme', 'parent' );
		self::assertSame( 'modified', $result['status'] );
		self::assertSame( array( 'functions.php' ), $result['modified'] );
		self::assertSame( array( 'inc/shell.php' ), $result['added'] );
		self::assertSame( array( 'parent@1.2' ), $this->asked, 'the cached set answers the second run' );
	}

	/**
	 * In the scan a cache miss waits for the verifying phase; then the file is compared with source wp_theme, the path
	 * counts as one the source vouches for and the slug as one with a set.
	 *
	 * @return void
	 */
	public function test_scan_queues_then_compares_theme_files(): void {
		$this->parentSet();
		$file    = self::THEMES . 'parent/functions.php';
		$manager = $this->manager();
		$manager->set_checksum_fetching( false );

		self::assertSame( 'none', $manager->get_hash_verification( $file, (string) md5_file( $file ) )['source'] );
		self::assertSame( array( 'theme:parent', 'theme:premium' ), $manager->get_pending_checksum_slugs(), 'the child theme is never queued' );
		self::assertSame( array(), $this->asked, 'no request in the scanning phase' );

		self::assertTrue( $manager->fetch_checksums_for_slug( 'theme', 'parent' ) );
		self::assertSame(
			array(
				'verified' => true,
				'source'   => 'wp_theme',
			),
			$manager->get_hash_verification( $file, (string) md5_file( $file ) )
		);
		self::assertFalse( $manager->get_hash_verification( $file, md5( 'changed' ) )['verified'] );
		self::assertTrue( $manager->has_checksums_for_path( $file ) );
		self::assertTrue( $manager->is_known_package_path( $file ) );
		self::assertFalse( $manager->is_known_package_path( self::THEMES . 'parent/dropped.php' ), 'a foreign file in the theme' );
		self::assertTrue( $this->manager()->is_known_package_path( $file ), 'a cached set of the theme' );
		self::assertSame(
			array(
				'provider' => true,
				'themes'   => 3,
				'compared' => 1,
			),
			$manager->theme_checksum_state()
		);

		$manager->clear_theme_checksums_cache();
		self::assertFileDoesNotExist( self::CACHE . 'parent-1.2.json' );
	}

	/**
	 * A child theme is never asked for; a theme without a set is asked once and then not again for a day.
	 *
	 * @return void
	 */
	public function test_child_and_unknown_themes_have_no_checksums_without_repeat(): void {
		$child = $this->manager()->verify_package( 'theme', 'child' );
		self::assertSame( array( 'no_checksums', 'child_theme' ), array( $child['status'], $child['reason'] ) );
		self::assertSame( array(), $this->asked );

		$premium = $this->manager()->verify_package( 'theme', 'premium' );
		self::assertSame( array( 'no_checksums', 'not_listed' ), array( $premium['status'], $premium['reason'] ) );
		self::assertFileExists( self::CACHE . 'premium-3.0.fail' );
		$this->manager()->verify_package( 'theme', 'premium' );
		self::assertSame( array( 'premium@3.0' ), $this->asked, 'no second request within a day' );
	}

	/**
	 * An outage or a failing provider leaves the theme unreachable, caches nothing and asks again next time; the files
	 * count as unverified, not as clean.
	 *
	 * @return void
	 */
	public function test_outage_is_unreachable_and_not_cached(): void {
		$this->answers['parent'] = array(
			'status' => ThemeChecksumsInterface::STATUS_UNAVAILABLE,
			'reason' => 'HTTP 503 (download_busy)',
		);
		$manager = $this->manager();
		self::assertSame( 'unreachable', $manager->verify_package( 'theme', 'parent' )['status'] );
		self::assertTrue( $manager->has_checksum_outage( 'theme:parent' ) );
		self::assertSame( 'HTTP 503 (download_busy)', $manager->get_checksum_outage_reason() );
		$manager->set_checksum_fetching( false );
		$manager->get_hash_verification( self::THEMES . 'parent/functions.php', md5( 'x' ) );
		self::assertSame( 1, $manager->get_unverifiable_file_count() );

		$this->answers['parent'] = array( 'status' => 'boom' );
		self::assertSame( 'unreachable', $this->manager()->verify_package( 'theme', 'parent' )['status'] );
		self::assertCount( 2, $this->asked );
		self::assertSame( array(), (array) glob( self::CACHE . '*' ), 'nothing cached' );
	}

	/**
	 * A theme stub as wp_get_themes() returns it.
	 *
	 * @param string $version Version header.
	 * @param bool   $child   Whether it has a parent.
	 * @param string $dir     Stylesheet directory.
	 * @return object
	 */
	private static function theme( string $version, bool $child, string $dir ): object {
		return new class( $version, $child, $dir ) {

			/**
			 * @param string $version Version header.
			 * @param bool   $child   Whether it has a parent.
			 * @param string $dir     Stylesheet directory.
			 */
			public function __construct( private string $version, private bool $child, private string $dir ) {
			}

			/**
			 * Folder of the theme.
			 *
			 * @return string
			 */
			public function get_stylesheet_directory(): string {
				return $this->dir;
			}

			/**
			 * Header value.
			 *
			 * @param string $key Header.
			 * @return string
			 */
			public function get( string $key ): string {
				return 'Version' === $key ? $this->version : '';
			}

			/**
			 * Parent theme or false.
			 *
			 * @return object|false
			 */
			public function parent() {
				return $this->child ? new \stdClass() : false;
			}
		};
	}

	/**
	 * Writes a file below the theme root.
	 *
	 * @param string $path    Path below the theme root.
	 * @param string $content Content.
	 * @return void
	 */
	private static function put( string $path, string $content ): void {
		if ( ! is_dir( dirname( self::THEMES . $path ) ) ) {
			mkdir( dirname( self::THEMES . $path ), 0777, true );
		}
		file_put_contents( self::THEMES . $path, $content );
	}

	/**
	 * Removes a directory tree.
	 *
	 * @param string $dir Directory.
	 * @return void
	 */
	private static function remove( string $dir ): void {
		if ( ! is_dir( $dir ) ) {
			return;
		}
		foreach ( new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS ), \RecursiveIteratorIterator::CHILD_FIRST ) as $item ) {
			$item->isDir() ? rmdir( $item->getPathname() ) : unlink( $item->getPathname() );
		}
		rmdir( $dir );
	}

	/**
	 * A theme in a folder registered with register_theme_directory() is compared in its own folder, not below the default
	 * theme root; a theme whose folder is missing is never verified and never asked for. Unsafe file keys of the provider
	 * are dropped.
	 *
	 * @return void
	 */
	public function test_registered_theme_directory_and_missing_folder(): void {
		$extra = WP_CONTENT_DIR . '/extra-themes/outside';
		mkdir( $extra . '/inc', 0777, true );
		file_put_contents( $extra . '/functions.php', '<?php // outside' );
		file_put_contents( self::THEMES . 'parent/functions.php', '<?php // shadow in the default root' );
		Functions\when( 'wp_get_themes' )->justReturn(
			array(
				'outside' => self::theme( '2.0', false, $extra ),
				'gone'    => self::theme( '1.0', false, WP_CONTENT_DIR . '/extra-themes/gone' ),
			)
		);
		$this->answers['outside'] = array(
			'status' => ThemeChecksumsInterface::STATUS_OK,
			'files'  => array(
				'functions.php'    => array( 'md5' => md5( '<?php // outside' ) ),
				'../wp-config.php' => array( 'md5' => md5( 'x' ) ),
				'/abs.php'         => array( 'md5' => md5( 'x' ) ),
				'inc\\evil.php'    => array( 'md5' => md5( 'x' ) ),
			),
		);

		$manager = $this->manager();
		$result  = $manager->verify_package( 'theme', 'outside' );
		self::assertSame( array( 'verified', array(), array() ), array( $result['status'], $result['modified'], $result['added'] ) );
		self::assertSame( array( 'functions.php' ), array_keys( (array) json_decode( (string) file_get_contents( self::CACHE . 'outside-2.0.json' ), true ) ), 'unsafe keys are dropped' );
		self::assertSame( 'wp_theme', $manager->get_hash_verification( $extra . '/functions.php', md5( '<?php // outside' ) )['source'] );
		self::assertSame( 'none', $manager->get_hash_verification( self::THEMES . 'outside/functions.php', md5( '<?php // outside' ) )['source'], 'the default root is not its folder' );

		$gone = $this->manager()->verify_package( 'theme', 'gone' );
		self::assertSame( array( 'no_checksums', 'no_folder' ), array( $gone['status'], $gone['reason'] ) );
		self::assertSame( array( 'outside@2.0' ), $this->asked, 'no request for a theme without its folder' );
	}
}
