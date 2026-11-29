<?php
/**
 * Tests for the signatures command group.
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

namespace ReportedIP\Scanner\Engine\Tests\Unit\Cli;

use Brain\Monkey\Functions;
use ReportedIP\Scanner\Engine\Cli\ExitCode;
use ReportedIP\Scanner\Engine\Cli\SignaturesCommand;
use ReportedIP\Scanner\Engine\Cli\SignaturesCustomCommand;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;
use ReportedIP\Scanner\Engine\Tests\Support\FindingsCliTestCase;

/**
 * Covers the file test with its exit codes, list, stats and the custom signatures.
 */
final class SignaturesCommandTest extends FindingsCliTestCase {

	/**
	 * Options as the stubbed get_option() and update_option() keep them.
	 *
	 * @var array<string, mixed>
	 */
	private array $options = array();

	/**
	 * Lets the option functions keep their values, so a second command sees what the first one stored.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		$this->options = array();
		Functions\when( 'get_option' )->alias( fn( string $name, $default = false ) => $this->options[ $name ] ?? $default );
		Functions\when( 'update_option' )->alias(
			function ( string $name, $value ): bool {
				$this->options[ $name ] = $value;
				return true;
			}
		);
	}

	/**
	 * Runs a signatures subcommand and returns the exit code.
	 *
	 * @param string               $method     list_, stats or test.
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return int
	 */
	private function execute( string $method, array $args = array(), array $assoc_args = array() ): int {
		return $this->exitCode(
			static function () use ( $method, $args, $assoc_args ): void {
				( new SignaturesCommand() )->$method( $args, $assoc_args );
			}
		);
	}

	/**
	 * Runs a custom signature subcommand and returns the exit code.
	 *
	 * @param string               $method     add or remove.
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return int
	 */
	private function custom( string $method, array $args, array $assoc_args = array() ): int {
		return $this->exitCode(
			static function () use ( $method, $args, $assoc_args ): void {
				( new SignaturesCustomCommand() )->$method( $args, $assoc_args );
			}
		);
	}

	/**
	 * The textbook eval of base64 request data is matched critical on its line and the command exits 1.
	 *
	 * @return void
	 */
	public function test_signatures_test_lists_matches_for_file(): void {
		$this->createFile( 'wp-content/uploads/sig-shell.php', "<?php\neval(base64_decode(\$_POST['x']));\n" );

		self::assertSame( ExitCode::FINDINGS, $this->execute( 'test', array( 'wp-content/uploads/sig-shell.php' ) ) );

		$table = FakeWpCli::$tables[0];
		self::assertSame( array( 'id', 'severity', 'line', 'description' ), $table['fields'] );
		self::assertSame( 'critical', array_column( $table['items'], 'severity', 'id' )['php_eval_base64_decode_direct'] );
		self::assertSame( array( 2 ), array_unique( array_column( $table['items'], 'line' ) ) );
	}

	/**
	 * A clean file exits 0, and an absolute path inside ABSPATH works like the relative one.
	 *
	 * @return void
	 */
	public function test_signatures_test_clean_file_exits_zero(): void {
		$this->createFile( 'wp-content/uploads/sig-clean.php', "<?php\necho 'hello';\n" );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'test', array( ABSPATH . 'wp-content/uploads/sig-clean.php' ) ) );
		self::assertStringContainsString( 'No signature matches', $this->output() );
	}

	/**
	 * A missing file, a directory, no argument and a file outside ABSPATH all exit 2.
	 *
	 * @return void
	 */
	public function test_signatures_test_refuses_unreadable_and_outside_files(): void {
		$this->createFile( 'wp-content/uploads/sig-inside.php', '<?php echo 1;' );
		$this->createFile( '../outside-signatures.php', "<?php eval(base64_decode(\$_POST['x']));" );

		$cases = array(
			'missing file'    => array( 'wp-content/uploads/nope.php', 'not a readable file' ),
			'directory'       => array( 'wp-content/uploads', 'not a readable file' ),
			'no argument'     => array( '', 'not a readable file' ),
			'outside ABSPATH' => array( '../outside-signatures.php', 'outside the WordPress directory' ),
		);
		foreach ( $cases as $label => list( $path, $needle ) ) {
			FakeWpCli::reset();
			self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'test', array( $path ) ), $label );
			self::assertStringContainsString( $needle, $this->output(), $label );
		}
	}

	/**
	 * The list and the statistics count the bundled signatures and tell the sources apart.
	 *
	 * @return void
	 */
	public function test_signatures_list_and_stats_count_sources(): void {
		self::assertSame( ExitCode::CLEAN, $this->custom( 'add', array( 'own_marker' ), array( 'pattern' => 'own_marker\(', 'severity' => 'low' ) ) );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'list_' ) );
		$rows = FakeWpCli::$tables[0]['items'];
		self::assertSame( array( 'id', 'severity', 'category', 'source' ), FakeWpCli::$tables[0]['fields'] );
		self::assertSame( 'custom', array_column( $rows, 'source', 'id' )['own_marker'] );
		self::assertGreaterThan( 10, count( array_filter( $rows, static fn( array $row ): bool => 'bundled' === $row['source'] ) ) );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'stats' ) );
		$counts = array_column( FakeWpCli::$tables[1]['items'], 'count', 'name' );
		self::assertSame( count( $rows ), $counts['total'] );
		self::assertSame( 1, $counts['custom'] );
		self::assertSame( 0, $counts['feed'] );
		self::assertSame( $counts['total'], $counts['bundled'] + $counts['feed'] + $counts['custom'] );
		self::assertSame( $counts['total'], $counts['low'] + $counts['medium'] + $counts['high'] + $counts['critical'] );
	}

	/**
	 * A custom signature lands in the option of the host, is matched by `test` (also at severity low) and goes away again.
	 *
	 * @return void
	 */
	public function test_signatures_custom_add_persists_in_option(): void {
		self::assertSame(
			ExitCode::CLEAN,
			$this->custom( 'add', array( 'own_shell' ), array( 'pattern' => 'own_shell\(', 'severity' => 'high', 'description' => 'Our own webshell' ) )
		);

		$stored = $this->options['test_custom_signatures'];
		self::assertCount( 1, $stored );
		self::assertSame( 'own_shell', $stored[0]['id'] );
		self::assertSame( 'own_shell\(', $stored[0]['pattern'] );
		self::assertSame( 'high', $stored[0]['severity'] );
		self::assertSame( 'Our own webshell', $stored[0]['description'] );
		self::assertTrue( $stored[0]['custom'] );

		$this->createFile( 'wp-content/uploads/sig-own.php', "<?php\nown_shell('id');\n" );
		FakeWpCli::reset();
		self::assertSame( ExitCode::FINDINGS, $this->execute( 'test', array( 'wp-content/uploads/sig-own.php' ) ) );
		self::assertContains( 'own_shell', array_column( FakeWpCli::$tables[0]['items'], 'id' ) );

		FakeWpCli::reset();
		self::assertSame( ExitCode::CLEAN, $this->custom( 'remove', array( 'own_shell' ) ) );
		self::assertSame( array(), array_values( $this->options['test_custom_signatures'] ) );

		FakeWpCli::reset();
		self::assertSame( ExitCode::NOT_STARTED, $this->custom( 'remove', array( 'own_shell' ) ) );
		self::assertStringContainsString( 'No custom signature', $this->output() );
	}

	/**
	 * A broken pattern, a lookaround, a bad severity, a bad or taken ID exit 2 and store nothing.
	 *
	 * @return void
	 */
	public function test_signatures_custom_add_refusals_exit_two(): void {
		$cases = array(
			'does not compile' => array( array( 'a_one' ), array( 'pattern' => '(unclosed', 'severity' => 'high' ), 'not valid' ),
			'no pattern'       => array( array( 'a_two' ), array( 'severity' => 'high' ), 'pattern' ),
			'lookaround'       => array( array( 'a_three' ), array( 'pattern' => 'eval(?=\()', 'severity' => 'high' ), 'lookaround' ),
			'bad severity'     => array( array( 'a_four' ), array( 'pattern' => 'abc', 'severity' => 'urgent' ), 'severity' ),
			'bad id'           => array( array( 'no spaces' ), array( 'pattern' => 'abc', 'severity' => 'low' ), 'ID' ),
			'no id'            => array( array(), array( 'pattern' => 'abc', 'severity' => 'low' ), 'ID' ),
			'unescaped slash'  => array( array( 'a_five' ), array( 'pattern' => 'a/b', 'severity' => 'low' ), 'not valid' ),
		);
		foreach ( $cases as $label => list( $args, $assoc, $needle ) ) {
			FakeWpCli::reset();
			self::assertSame( ExitCode::NOT_STARTED, $this->custom( 'add', $args, $assoc ), $label );
			self::assertStringContainsString( $needle, $this->output(), $label );
		}
		self::assertArrayNotHasKey( 'test_custom_signatures', $this->options );

		$this->custom( 'add', array( 'taken_id' ), array( 'pattern' => 'abc', 'severity' => 'low' ) );
		FakeWpCli::reset();
		self::assertSame( ExitCode::NOT_STARTED, $this->custom( 'add', array( 'taken_id' ), array( 'pattern' => 'abc', 'severity' => 'low' ) ) );
		self::assertStringContainsString( 'exists', $this->output() );
		self::assertCount( 1, $this->options['test_custom_signatures'] );
	}
}
