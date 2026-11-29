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
