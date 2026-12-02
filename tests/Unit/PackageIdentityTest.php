<?php
/**
 * Tests for the localized wp-config-sample.php and the plugin folders that hold another package than wordpress.org.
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
use ReportedIP\Scanner\Engine\Scanner\ScannerEngine;
use ReportedIP\Scanner\Engine\Signatures\SignatureDatabase;
use ReportedIP\Scanner\Engine\Tests\TestCase;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * A German wp-config-sample.php under an English core set is no change only when the de_DE set lists it. A plugin
 * folder with another package than the wordpress.org plugin of its name is no_checksums (slug_mismatch); a forged header
 * on an intact package keeps the comparison, and the files of a mismatched package are still scanned.
 */
final class PackageIdentityTest extends TestCase {

	/**
	 * Plugins handed to get_plugins().
	 *
	 * @var array<string, array<string, string>>
	 */
	private array $plugins = array();

	/**
	 * Files written below ABSPATH.
	 *
	 * @var array<int, string>
	 */
	private array $files = array();

	/**
	 * Transients by key.
	 *
	 * @var array<string, mixed>
	 */
	private array $transients = array();

	/**
	 * Stubs WordPress around the checksum loaders and the scanner engine.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		$GLOBALS['wp_version'] = '6.8.3';
		$this->plugins         = array();
		$this->files           = array();
		foreach ( array( 'plugins', 'core' ) as $dir ) {
			if ( ! is_dir( WP_CONTENT_DIR . '/scanner-test-storage/checksums/' . $dir ) ) {
				mkdir( WP_CONTENT_DIR . '/scanner-test-storage/checksums/' . $dir, 0777, true );
			}
		}

		$this->transients = array( 'test_core_checksums_6.8.3_en_US' => array( 'wp-config-sample.php' => md5( 'english sample' ) ) );
		Functions\when( 'wp_normalize_path' )->alias( static fn( string $path ): string => str_replace( '\\', '/', $path ) );
		Functions\when( 'get_locale' )->justReturn( 'de_DE' );
		Functions\when( 'get_site_transient' )->justReturn( false );
		Functions\when( 'get_plugins' )->alias( fn(): array => $this->plugins );
		Functions\when( 'get_theme_root' )->justReturn( WP_CONTENT_DIR . '/themes' );
		Functions\when( 'wp_get_themes' )->justReturn( array() );
		Functions\when( 'wp_mkdir_p' )->alias( static fn( string $dir ): bool => is_dir( $dir ) || mkdir( $dir, 0777, true ) );
		Functions\when( 'get_transient' )->alias( fn( string $key ) => $this->transients[ $key ] ?? false );
		Functions\when( 'set_transient' )->justReturn( true );
		Functions\when( 'delete_transient' )->justReturn( true );
		Functions\when( 'get_option' )->justReturn( array() );
		Functions\when( 'wp_upload_dir' )->justReturn( array( 'basedir' => WP_CONTENT_DIR . '/uploads' ) );
		Functions\when( 'wp_remote_get' )->justReturn( new \WP_Error( 'offline', 'no network in tests' ) );
	}

	/**
	 * Removes the written files and the checksum cache.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		unset( $GLOBALS['wp_version'], $GLOBALS['wp_local_package'] );
		foreach ( $this->files as $file ) {
			@unlink( $file );
		}
		foreach ( array( 'includes', '' ) as $sub ) {
			foreach ( (array) glob( WP_PLUGIN_DIR . '/*/' . $sub, GLOB_ONLYDIR ) as $dir ) {
				@rmdir( (string) $dir );
			}
		}
		foreach ( (array) glob( WP_CONTENT_DIR . '/scanner-test-storage/checksums/{plugins,core}/*', GLOB_BRACE ) as $file ) {
			@unlink( (string) $file );
		}
		parent::tearDown();
	}

	/**
	 * Writes a file below ABSPATH or the plugin folder and remembers it for the cleanup.
	 *
	 * @param string $path    Absolute path.
	 * @param string $content Content.
	 * @return void
	 */
	private function write( string $path, string $content ): void {
		if ( ! is_dir( dirname( $path ) ) ) {
			mkdir( dirname( $path ), 0777, true );
		}
		file_put_contents( $path, $content );
		$this->files[] = $path;
	}

	/**
	 * Caches the wordpress.org set of a plugin release.
	 *
	 * @param string                $slug    Plugin folder.
	 * @param string                $version Version.
	 * @param array<string, string> $files   Content by path; the set holds their md5.
	 * @return void
	 */
	private function wporgSet( string $slug, string $version, array $files ): void {
		$set = array();
		foreach ( $files as $path => $content ) {
			$set[ $path ] = array( 'md5' => md5( $content ) );
		}
		file_put_contents( WP_CONTENT_DIR . '/scanner-test-storage/checksums/plugins/' . $slug . '-' . $version . '.json', (string) json_encode( $set ) );
	}

	/**
	 * The sample of an English package on a German site counts as unchanged only when it is the sample of the de_DE
	 * release. A web shell no signature knows stays modified, so does the sample when the de_DE set is not at hand, on an
	 * English site and for a package that is localized itself.
	 *
	 * @return void
	 */
	public function test_a_localized_config_sample_needs_the_set_of_the_site_language(): void {
		$german = "<?php\n/**\n * Die Basis-Konfiguration des WordPress.\n */\ndefine( 'DB_NAME', 'datenbankname_hier_einfuegen' );\n";
		$sample = ABSPATH . 'wp-config-sample.php';
		$this->write( $sample, $german );

		self::assertContains( 'wp-config-sample.php', ( new WhitelistManager() )->verify_package( 'core' )['modified'], 'without the de_DE set it stays modified' );

		$this->transients['test_core_checksums_6.8.3_de_DE'] = array( 'wp-config-sample.php' => md5( $german ) );
		self::assertNotContains( 'wp-config-sample.php', ( new WhitelistManager() )->verify_package( 'core' )['modified'] );

		$this->write( $sample, "<?php\n\$a = 'as' . 'sert';\n\$a( \$_REQUEST['q'] );\n" );
		self::assertContains( 'wp-config-sample.php', ( new WhitelistManager() )->verify_package( 'core' )['modified'], 'a shell without a signature hit stays modified' );

		$this->write( $sample, $german );
		Functions\when( 'get_locale' )->justReturn( 'en_US' );
		self::assertContains( 'wp-config-sample.php', ( new WhitelistManager() )->verify_package( 'core' )['modified'], 'an English site has no reason for another sample' );

		Functions\when( 'get_locale' )->justReturn( 'de_DE' );
		$GLOBALS['wp_local_package']                         = 'de_AT';
		$this->transients['test_core_checksums_6.8.3_de_AT'] = array( 'wp-config-sample.php' => md5( 'austrian sample' ) );
		self::assertContains( 'wp-config-sample.php', ( new WhitelistManager() )->verify_package( 'core' )['modified'], 'a localized package is compared with its own set only' );
	}

	/**
	 * A folder that holds another package than the wordpress.org plugin of its name (most PHP files of the set missing, no
	 * wordpress.org address, not in the update data) is no_checksums with slug_mismatch, also for the doctor; its PHP files
	 * that differ from the set are still named, and its files are still scanned.
	 *
	 * @return void
	 */
	public function test_another_package_under_a_wporg_name_is_not_compared(): void {
		$this->wporgSet(
			'facet-example',
			'1.0.1',
			array(
				'README.md'         => 'wporg readme',
				'facet-example.php' => '<?php // wporg main file',
				'strings.php'       => '<?php // wporg strings',
				'admin.php'         => '<?php // wporg admin',
			)
		);
		$this->plugins = array(
			'facet-example/facet-example.php' => array(
				'Version'   => '1.0.1',
				'PluginURI' => 'https://vendor.example/',
				'AuthorURI' => 'https://vendor.example/',
			),
		);
		$this->write( WP_PLUGIN_DIR . '/facet-example/facet-example.php', '<?php // the vendor build from its own repository' );
		$this->write( WP_PLUGIN_DIR . '/facet-example/README.md', 'vendor readme' );
		$this->write( WP_PLUGIN_DIR . '/facet-example/includes/class-wpml.php', '<?php // vendor code' );
		$this->write( WP_PLUGIN_DIR . '/facet-example/includes/shell.php', "<?php eval(base64_decode(\$_POST['x']));" );

		$manager = new WhitelistManager();
		$result  = $manager->verify_package( 'plugin', 'facet-example' );
		self::assertSame( array( 'no_checksums', 'slug_mismatch', array( 'facet-example.php' ) ), array( $result['status'], $result['reason'], $result['modified'] ), 'the differing PHP file is named, the readme is not' );
		self::assertSame( array( 'facet-example' ), $manager->slug_mismatches() );

		$matches = ( new ScannerEngine( new SignatureDatabase(), $manager ) )->scan_single_file( WP_PLUGIN_DIR . '/facet-example/includes/shell.php' )['matches'];
		self::assertNotSame( array(), $matches, 'the files of the package are scanned as before' );
	}

	/**
	 * The attacker case: a forged header on an intact wordpress.org package keeps the comparison and the changed file
	 * stays modified. A package whose header names wordpress.org, or that the update data lists as w.org/plugins/<slug>,
	 * stays compared even with most of its files gone.
	 *
	 * @return void
	 */
	public function test_a_forged_header_does_not_escape_the_comparison(): void {
		$files = array(
			'demo-forms.php'    => '<?php // wporg main file',
			'includes/form.php' => '<?php // wporg form',
			'readme.txt'        => 'wporg readme',
		);
		$this->wporgSet( 'demo-forms', '2.0', $files );
		foreach ( $files as $path => $content ) {
			$this->write( WP_PLUGIN_DIR . '/demo-forms/' . $path, $content );
		}
		$this->write( WP_PLUGIN_DIR . '/demo-forms/includes/form.php', "<?php // wporg form\neval(base64_decode(\$_POST['x']));" );
		$this->plugins = array(
			'demo-forms/demo-forms.php' => array(
				'Version'   => '2.0',
				'PluginURI' => 'https://attacker.example/',
				'UpdateURI' => 'https://attacker.example/updates',
			),
		);

		$manager = new WhitelistManager();
		$result  = $manager->verify_package( 'plugin', 'demo-forms' );
		self::assertSame( array( 'modified', '', array( 'includes/form.php' ) ), array( $result['status'], $result['reason'], $result['modified'] ) );
		self::assertSame( array(), $manager->slug_mismatches() );

		@unlink( WP_PLUGIN_DIR . '/demo-forms/readme.txt' );
		@unlink( WP_PLUGIN_DIR . '/demo-forms/demo-forms.php' );
		$this->plugins['demo-forms/demo-forms.php']['PluginURI'] = 'https://wordpress.org/plugins/demo-forms/';
		$this->plugins['demo-forms/demo-forms.php']['UpdateURI'] = '';
		self::assertSame( 'modified', ( new WhitelistManager() )->verify_package( 'plugin', 'demo-forms' )['status'], 'a header naming wordpress.org keeps the comparison' );

		$this->plugins['demo-forms/demo-forms.php']['PluginURI'] = 'https://attacker.example/';
		Functions\when( 'get_site_transient' )->justReturn(
			(object) array(
				'response'  => array(),
				'no_update' => array( 'demo-forms/demo-forms.php' => (object) array( 'id' => 'w.org/plugins/demo-forms' ) ),
			)
		);
		self::assertSame( 'modified', ( new WhitelistManager() )->verify_package( 'plugin', 'demo-forms' )['status'], 'the update data of WordPress keeps the comparison' );
	}

	/**
	 * The attacker case of the review: a wordpress.org plugin with many assets and language files, all of them deleted,
	 * a foreign Update URI, no entry in the update data and a back door without a signature hit in a PHP file of the set.
	 * Deleting files PHP does not run moves nothing: the package stays compared and the changed file modified.
	 *
	 * @return void
	 */
	public function test_deleting_assets_does_not_escape_the_comparison(): void {
		$files = array(
			'shop.php'           => '<?php // wporg main file',
			'includes/cart.php'  => '<?php // wporg cart',
			'assets/shop.css'    => 'css',
			'assets/shop.js'     => 'js',
			'assets/logo.png'    => 'png',
			'languages/de_DE.mo' => 'mo',
			'languages/fr_FR.mo' => 'mo',
			'readme.txt'         => 'readme',
		);
		$this->wporgSet( 'demo-shop', '3.1', $files );
		$this->write( WP_PLUGIN_DIR . '/demo-shop/shop.php', $files['shop.php'] );
		$this->write( WP_PLUGIN_DIR . '/demo-shop/includes/cart.php', "<?php // wporg cart\n\$k = \$_COOKIE['k'] ?? '';\n\$k( \$_COOKIE['v'] ?? '' );\n" );
		$this->plugins = array(
			'demo-shop/shop.php' => array(
				'Version'   => '3.1',
				'PluginURI' => 'https://attacker.example/',
				'UpdateURI' => 'https://attacker.example/updates',
			),
		);

		$manager = new WhitelistManager();
		$result  = $manager->verify_package( 'plugin', 'demo-shop' );
		self::assertSame( array( 'modified', '', array( 'includes/cart.php' ) ), array( $result['status'], $result['reason'], $result['modified'] ) );
		self::assertSame( array(), $manager->slug_mismatches() );
	}
}
