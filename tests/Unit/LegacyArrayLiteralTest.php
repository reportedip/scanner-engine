<?php
/**
 * Tests of the reader of old var_export stores.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Tests\Unit
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Tests\Unit;

use ReportedIP\Scanner\Engine\Storage\GuardedArrayStore;
use ReportedIP\Scanner\Engine\Storage\LegacyArrayLiteral;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Every value var_export writes comes back unchanged, and a store with code in it is refused without running the code.
 */
final class LegacyArrayLiteralTest extends TestCase {

	/**
	 * Round trip of the values a store can hold, through var_export as the old format wrote it.
	 *
	 * @return void
	 */
	public function test_var_export_round_trip(): void {
		$data = array(
			'quotes'   => "it's a \"test\" with \\ backslash \\' and \\\\ two",
			'lines'    => "a\nb\r\nc\td",
			'nul'      => "before\0after",
			'unicode'  => 'Prüfsumme ok, 日本',
			'php'      => '<?php eval( $_POST["x"] ); ?' . '>',
			'max'      => PHP_INT_MAX,
			'negative' => -42,
			'float'    => 1.5,
			'big'      => 1.0E+25,
			'small'    => -0.25,
			'flags'    => array( true, false, null ),
			'empty'    => array(),
			7          => array( 'nested' => array( 'deep' => array( 1, 2, 3 ) ) ),
			'list'     => array( 'aabbccddeeff00112233445566778899', 'ffeeddccbbaa99887766554433221100' ),
		);
		$source = "<?php\nif (!defined('ABSPATH')) {\n\texit;\n}\n\n// legacy store\nreturn " . var_export( $data, true ) . ";\n";

		self::assertSame( $data, LegacyArrayLiteral::parse( $source ) );
		self::assertSame( array( 'a' => 1 ), LegacyArrayLiteral::parse( "<?php return ['a' => +1];" ) );
	}

	/**
	 * Code in a store is never run: a call, a variable, a constant, an object, a second statement and a missing return
	 * all give null, and the store loads as empty without touching the file.
	 *
	 * @return void
	 */
	public function test_code_is_refused_and_never_run(): void {
		$marker = sys_get_temp_dir() . '/rip-legacy-literal-' . uniqid( '', true );
		$cases  = array(
			"<?php return array( 'a' => file_put_contents( '" . $marker . "', 'x' ) );",
			"<?php return array( 'a' => \$x );",
			"<?php return array( 'a' => PHP_VERSION );",
			"<?php return (object) array( 'a' => 1 );",
			"<?php return array( 'a' => 1 ); file_put_contents( '" . $marker . "', 'x' );",
			"<?php file_put_contents( '" . $marker . "', 'x' );",
			"<?php return array( 'a' => 1 ",
			"<?php return 'not an array';",
		);
		foreach ( $cases as $source ) {
			self::assertNull( LegacyArrayLiteral::parse( $source ), $source );
		}

		$file = sys_get_temp_dir() . '/rip-legacy-literal-store-' . uniqid( '', true ) . '.php';
		file_put_contents( $file, $cases[0] );
		self::assertSame( array(), ( new GuardedArrayStore( $file ) )->load() );
		self::assertSame( $cases[0], file_get_contents( $file ), 'a refused store stays as it is' );
		self::assertFileDoesNotExist( $marker );
		unlink( $file );
	}
}
