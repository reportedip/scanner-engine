<?php
/**
 * Tests for the shipped passthru signature.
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

/**
 * php_backdoor_passthru finds the PHP function and stays quiet on fpassthru() and on methods named passthru.
 */
final class PassthruSignatureTest extends TestCase {

	/**
	 * Stubs the WordPress functions the signature database and the engine touch.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		Functions\when( 'wp_normalize_path' )->alias( static fn( string $path ): string => str_replace( '\\', '/', $path ) );
		Functions\when( 'wp_upload_dir' )->justReturn( array( 'basedir' => WP_CONTENT_DIR . '/uploads' ) );
		Functions\when( 'get_option' )->justReturn( array() );
	}

	/**
	 * Line of the passthru hit, null without one.
	 *
	 * @param string $content File content.
	 * @return int|null
	 */
	private function passthruLine( string $content ): ?int {
		$matches = ( new ScannerEngine( new SignatureDatabase() ) )->check_signatures( $content, ABSPATH . 'wp-includes/x.php', array() );
		foreach ( $matches as $match ) {
			if ( 'php_backdoor_passthru' === $match['type'] ) {
				return (int) $match['line'];
			}
		}

		return null;
	}

	/**
	 * Calls of the PHP function.
	 *
	 * @return array<string, array{0: string}>
	 */
	public static function calls(): array {
		return array(
			'request parameter'   => array( "passthru(\$_GET['c']);" ),
			'silenced'            => array( "@passthru(\$cmd);" ),
			'after a semicolon'   => array( "\$a = 1;passthru(\$cmd);" ),
			'after echo'          => array( "echo passthru(\$cmd);" ),
			'namespaced global'   => array( "\\passthru(\$cmd);" ),
			'upper case'          => array( "PASSTHRU (\$cmd);" ),
		);
	}

	/**
	 * Each call is found on its own line.
	 *
	 * @dataProvider calls
	 *
	 * @param string $code Code line.
	 * @return void
	 */
	public function test_call_is_found_on_its_line( string $code ): void {
		self::assertSame( 3, $this->passthruLine( "<?php\n\$x = 0;\n" . $code . "\n" ) );
	}

	/**
	 * Code that only looks alike.
	 *
	 * @return array<string, array{0: string}>
	 */
	public static function lookalikes(): array {
		return array(
			'fpassthru'        => array( "@fpassthru(\$fp);\nfpassthru(\$fh);" ),
			'object method'    => array( "\$this->passthru(\$data);\n\$canvas->passthru(\$x);" ),
			'static method'    => array( "Foo::passthru(\$data);" ),
			'variable name'    => array( "\$passthru (\$x);" ),
			'longer name'      => array( "my_passthru(\$x);" ),
			'fixed command'    => array( "passthru('composer install', \$status);" ),
		);
	}

	/**
	 * Lookalikes are no finding.
	 *
	 * @dataProvider lookalikes
	 *
	 * @param string $code Code lines.
	 * @return void
	 */
	public function test_lookalike_is_no_finding( string $code ): void {
		self::assertNull( $this->passthruLine( "<?php\n" . $code . "\n" ) );
	}
}
