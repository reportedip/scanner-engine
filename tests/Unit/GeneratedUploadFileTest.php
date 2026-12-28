<?php
/**
 * Generated cache and data files of known plugins in the uploads folder are no location hint.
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

use ReportedIP\Scanner\Engine\Scanner\ScannerEngine;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Generated cache and data files of known plugins in the uploads folder are no location hint.
 *
 * 03.11.2026: 2,607 of 2,633 open cases of the central service. A shell with a matching name or head must still stand
 * out.
 */
final class GeneratedUploadFileTest extends TestCase {

	private const UP = '/var/www/web/wp-content/uploads';

	private function twigPath( string $dir = 'cache/wpml/twig' ): string {
		return self::UP . "/$dir/ab/" . str_repeat( 'ab', 32 ) . '.php';
	}

	private function twig( string $body = 'echo "<div>";' ): string {
		return "<?php\n\nnamespace WPML\\Core;\n\nuse \\WPML\\Core\\Twig\\Environment;\n\n/* x.twig */\nclass __TwigTemplate_" . str_repeat( 'c', 64 ) . " extends \\WPML\\Core\\Twig\\Template\n{\n    protected function doDisplay(array \$context, array \$blocks = [])\n    {\n        $body\n    }\n}\n";
	}

	/**
	 * Twig variants.
	 *
	 * @return void
	 */
	public function test_twig_variants(): void {
		self::assertTrue( ScannerEngine::is_generated_upload_file( $this->twigPath(), $this->twig() ) );
		$old = "<?php\n\n/* tooltip.twig */\nclass __TwigTemplate_" . str_repeat( 'd', 64 ) . " extends Twig_Template\n{\n}\n";
		self::assertTrue( ScannerEngine::is_generated_upload_file( $this->twigPath(), $old ) );
		$mp = "<?php\n\nuse MailPoetVendor\\Twig\\Environment;\n\nclass __TwigTemplate_" . str_repeat( 'e', 64 ) . " extends Template\n{\n}\n";
		self::assertTrue( ScannerEngine::is_generated_upload_file( $this->twigPath( 'mailpoet/cache' ), $mp ) );
	}

	/**
	 * Data store.
	 *
	 * @return void
	 */
	public function test_data_store(): void {
		self::assertTrue( ScannerEngine::is_generated_upload_file( self::UP . '/sucuri/sucuri-auditqueue.php', "<?php\n// datastore=auditqueue;\n// created_on=1674590384;\n// updated_on=1678481167;\nexit(0);\n?>\n1674590384_57:\"Warning\"" ) );
		self::assertTrue( ScannerEngine::is_generated_upload_file( self::UP . '/sucuri/sucuri-lastlogins.php', "<?php exit(0); ?>\n{\"user_id\":1}" ) );
		self::assertTrue( ScannerEngine::is_generated_upload_file( self::UP . '/matomo/config/config.ini.php', "; <?php exit; ?> DO NOT REMOVE THIS LINE\n[database]\nhost = \"localhost\"\n" ) );
	}

	/**
	 * Demo page of Avada with its fixed frame; anything else in the frame, or another callback, is no demo page.
	 *
	 * @return void
	 */
	public function test_avada_demo_pages(): void {
		$path = self::UP . '/fusion-builder-avada-pages/launch.php';
		$page = static fn( string $extra = '', string $callback = 'fusion_builder_add_launch_demo' ): string => "<?php\n\n\t\t// Exit if accessed directly\n\t\tif ( ! defined( 'ABSPATH' ) ) {\n\t\t\texit;\n\t\t}\n\n\t\tfunction fusion_builder_add_launch_demo( \$demos ) {\n\n\t\t\$demos['launch'] = array (\n  'pages' => \n  array (\n    array (\n      'content' => '[container width=\"calc(100% - 1px)\" text=\"It\\\\\\'s system( here\"]',\n      'n' => 1.5,\n" . $extra . "    ),\n  ),\n);\n\n\t\t\treturn \$demos;\n\t\t}\n\t\tadd_filter( 'fusion_builder_get_demo_pages', '" . $callback . "' );";

		self::assertTrue( ScannerEngine::is_generated_upload_file( $path, $page() ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( self::UP . '/2026/launch.php', $page() ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( $path, $page( '', 'phpinfo' ) ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( $path, $page( "      'x' => phpinfo(),\n" ) ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( $path, $page( "      'x' => 'phpinfo'(),\n" ) ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( $path, $page( "      'x' => ('php'.'info')(),\n" ) ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( $path, $page( "      'x' => \"{\$demos}\",\n" ) ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( $path, $page() . "\n\$a();" ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( $path, str_replace( '// Exit if accessed directly', "// Demo\rphpinfo();", $page() ) ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( $path, str_replace( '// Exit if accessed directly', "// it's\nphpinfo();//'", $page() ) ) );
	}

	/**
	 * Compatibility patch of Borlabs Cookie: the head that ends the file on a direct call, and nothing dangerous below.
	 *
	 * @return void
	 */
	public function test_borlabs_cookie_patches(): void {
		$path = self::UP . '/borlabs-cookie/1/0a1b2c3d-1111-4222-8333-444455556666.php';
		$head = "<?php\nif (defined('BORLABS_COOKIE_COMPATIBILITY_PATCH_' . strtoupper(basename(__FILE__))) !== true) {\n    error_log('Not allowed');\n    return null;\n}\n";

		self::assertTrue( ScannerEngine::is_generated_upload_file( $path, $head . "add_filter('x', function (\$a) { return isset(\$_GET['edit']) ? '' : \$a; });" ) );
		self::assertTrue( ScannerEngine::is_generated_upload_file( $path, str_replace( "'Not allowed'", "'Direct call of ' . __FILE__ . ' is not allowed.'", $head ) . "?>\n<?php\nclass Patch { public function init() { \$this->wp->addAction( 'wp_footer', function () {} ); } }\n?>" ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( $path, $head . "sys" . "tem(\$_GET['c']);" ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( $path, "<?php\nadd_filter('x', 'y');" ) );
		self::assertTrue( ScannerEngine::is_generated_upload_file( $path, $head . '$ok = $ok && unlink($fileManager->getStorageFolder()->getPath() . DIRECTORY_SEPARATOR . $file);' ) );
		self::assertTrue( ScannerEngine::is_generated_upload_file( $path, $head . "\$r = preg_replace_callback('/<script([^>]*)>/Us', function (array \$m): string { return \$m[0]; }, \$c);\nob_start();\n\$q['autoplay'] = (int) (\$atts['autoplay']);\n\$i = array_values(array_unique(\$i));\n\$h = preg_replace_callback(\n '/(<div.+?(?=<\/div>)<\/div>){1}/i',\n [\$this, 'wrap'],\n \$h,\n);" ) );
		foreach ( array( '(string) ($_COOKIE[\'a\'])($_COOKIE[\'b\']);', '($_COOKIE[\'a\'])($_COOKIE[\'b\']);', 'if(isset($_GET[\'a\'])) wp_set_auth_cookie(1);', 'array_map($f, [$this, \'items\']);', 'preg_replace_callback(\'/.+/\', $f, $c);', 'ob_start($f);', 'unlink($file);', "@\$_COOKIE['a'](\$_COOKIE['b']);", "include '/tmp/.x';", "copy(\$_GET['u'], __DIR__ . '/a.php');", '$a = `id`;' ) as $code ) {
			self::assertFalse( ScannerEngine::is_generated_upload_file( $path, $head . $code ), $code );
		}
		self::assertFalse( ScannerEngine::is_generated_upload_file( $path, str_replace( "'Not allowed'", "@\$_GET['a'](\$_GET['b'])", $head ) ) );
	}

	/**
	 * Shell in twig clothing is noticed.
	 *
	 * @return void
	 */
	public function test_shell_in_twig_clothing_is_noticed(): void {
		self::assertFalse( ScannerEngine::is_generated_upload_file( $this->twigPath(), $this->twig( 'eval($_POST["x"]);' ) ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( $this->twigPath(), $this->twig( 'echo $_GET["x"];' ) ) );
		self::assertFalse( ScannerEngine::is_generated_upload_file( $this->twigPath(), $this->twig( 'include $datei;' ) ) );
	}

	/**
	 * Finding location is the first risky line.
	 *
	 * @return void
	 */
	public function test_finding_location_is_the_first_risky_line(): void {
		/** MARIJUANA pattern: a harmless looking hex table on top, execution further down. */
		$shell = "<?php\n\$a = [\n'7068705f756e616d65',\n];\n?>\n<html>\n<?php\n\$GNJ[2](uhex(\$_GET['d']));\n";
		self::assertSame( 8, ScannerEngine::first_risky_line( $shell ) );
		self::assertSame( 3, ScannerEngine::first_risky_line( "<?php\n\$x = 1;\n\$f(\$x);\n" ) );
		self::assertSame( 1, ScannerEngine::first_risky_line( "<?php\necho 'hallo';\n" ) );
	}

	/**
	 * Foreign path or header.
	 *
	 * @return void
	 */
	public function test_foreign_path_or_header(): void {
		/** Twig content outside the known cache folders. */
		self::assertFalse( ScannerEngine::is_generated_upload_file( self::UP . '/2023/2023/index.php', $this->twig() ) );
		/** Right path, but no Twig class head. */
		self::assertFalse( ScannerEngine::is_generated_upload_file( $this->twigPath(), "<?php\necho 'hallo';\n" ) );
		/** Sucuri head with a second PHP block behind it. */
		self::assertFalse( ScannerEngine::is_generated_upload_file( self::UP . '/sucuri/sucuri-x.php', "<?php exit(0); ?>\n<?php echo 1;" ) );
	}
}
