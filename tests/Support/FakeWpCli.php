<?php
/**
 * WP-CLI test double: records registered commands, collects the output and turns exits into an exception.
 *
 * The dev dependencies autoload the real WP_CLI class (wp-cli/i18n-command checks for it in a composer files entry), so
 * the double cannot take its name; the tests hand it to Cli\Output::useFacade() instead. The WP_CLI\Utils functions are
 * not autoloaded and get stand-ins here.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Tests\Support
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Tests\Support\Cli {

	/**
	 * Thrown by FakeWpCli::halt() and by FakeWpCli::error() with exit; the exception code is the exit code.
	 */
	final class ExitException extends \RuntimeException {
	}
}

namespace ReportedIP\Scanner\Engine\Tests\Support {

	use ReportedIP\Scanner\Engine\Tests\Support\Cli\ExitException;

	/**
	 * Static WP_CLI facade that keeps everything in memory.
	 */
	final class FakeWpCli {

		/**
		 * Registered commands, name => callable or class name.
		 *
		 * @var array<string, mixed>
		 */
		public static array $commands = array();

		/**
		 * Output in order, each entry [ type, message ].
		 *
		 * @var list<array{0: string, 1: string}>
		 */
		public static array $output = array();

		/**
		 * Calls of format_items(), each with format, items and fields.
		 *
		 * @var list<array{format: string, items: array<int, mixed>, fields: array<int, string>}>
		 */
		public static array $tables = array();

		/**
		 * Records a command.
		 *
		 * @param string       $name     Command name.
		 * @param mixed        $callable Class name or callable.
		 * @param array<mixed> $args     Registration arguments.
		 * @return bool
		 */
		public static function add_command( $name, $callable, $args = array() ) {
			self::$commands[ (string) $name ] = $callable;
			return true;
		}

		/**
		 * Records a line.
		 *
		 * @param string $message Message.
		 * @return void
		 */
		public static function line( $message = '' ) {
			self::$output[] = array( 'line', (string) $message );
		}

		/**
		 * Records a log line.
		 *
		 * @param string $message Message.
		 * @return void
		 */
		public static function log( $message ) {
			self::$output[] = array( 'log', (string) $message );
		}

		/**
		 * Records a warning.
		 *
		 * @param string $message Message.
		 * @return void
		 */
		public static function warning( $message ) {
			self::$output[] = array( 'warning', (string) $message );
		}

		/**
		 * Records a success line.
		 *
		 * @param string $message Message.
		 * @return void
		 */
		public static function success( $message ) {
			self::$output[] = array( 'success', (string) $message );
		}

		/**
		 * Records an error and exits with 1 unless told otherwise.
		 *
		 * @param string $message Message.
		 * @param bool   $exit    Exit after the message.
		 * @return void
		 * @throws ExitException When $exit is true.
		 */
		public static function error( $message, $exit = true ) {
			self::$output[] = array( 'error', (string) $message );
			if ( $exit ) {
				throw new ExitException( 'error', 1 );
			}
		}

		/**
		 * Exits with the given code.
		 *
		 * @param int $return_code Exit code.
		 * @return void
		 * @throws ExitException Always.
		 */
		public static function halt( $return_code ) {
			throw new ExitException( 'halt', (int) $return_code );
		}

		/**
		 * All messages joined by newlines.
		 *
		 * @return string
		 */
		public static function text(): string {
			return implode( "\n", array_column( self::$output, 1 ) );
		}

		/**
		 * Forgets commands and output.
		 *
		 * @return void
		 */
		public static function reset(): void {
			self::$commands = array();
			self::$output   = array();
			self::$tables   = array();
		}
	}
}

namespace WP_CLI\Utils {

	use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;

	if ( ! function_exists( __NAMESPACE__ . '\format_items' ) ) {
		/**
		 * Records the table and writes one output line per item with its field values.
		 *
		 * @param string             $format Output format.
		 * @param array<int, mixed>  $items  Rows.
		 * @param array<int, string> $fields Columns.
		 * @return void
		 */
		function format_items( $format, $items, $fields ) {
			FakeWpCli::$tables[] = array(
				'format' => (string) $format,
				'items'  => array_values( (array) $items ),
				'fields' => array_values( (array) $fields ),
			);
			foreach ( (array) $items as $item ) {
				$values = array();
				foreach ( (array) $fields as $field ) {
					$value    = ( (array) $item )[ $field ] ?? '';
					$values[] = is_array( $value ) ? (string) json_encode( $value ) : (string) $value;
				}
				FakeWpCli::$output[] = array( 'table', implode( ' | ', $values ) );
			}
		}
	}

	if ( ! function_exists( __NAMESPACE__ . '\make_progress_bar' ) ) {
		/**
		 * Returns a bar that does nothing.
		 *
		 * @param string $message  Label.
		 * @param int    $count    Total.
		 * @param int    $interval Redraw interval.
		 * @return object
		 */
		function make_progress_bar( $message, $count, $interval = 100 ) {
			return new class() {

				/**
				 * Ignores the tick.
				 *
				 * @param int $increment Steps.
				 * @return void
				 */
				public function tick( $increment = 1 ) {
				}

				/**
				 * Ignores the finish.
				 *
				 * @return void
				 */
				public function finish() {
				}
			};
		}
	}
}
