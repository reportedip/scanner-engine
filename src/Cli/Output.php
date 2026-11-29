<?php
/**
 * Output helpers of the scanner commands.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Cli
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Cli;

/**
 * The only place that talks to WP-CLI, so every command prints, formats and exits the same way.
 */
final class Output {

	/**
	 * WP-CLI facade class. Tests hand in a recording double: the dev dependencies autoload the real WP_CLI class, so a
	 * double cannot take its name.
	 *
	 * @var class-string<\WP_CLI>
	 */
	private static string $cli = \WP_CLI::class;

	/**
	 * Replaces the WP-CLI facade.
	 *
	 * @param class-string<\WP_CLI> $facade Class with the static WP_CLI API.
	 * @return void
	 */
	public static function useFacade( string $facade ): void {
		self::$cli = $facade;
	}

	/**
	 * Whether WP-CLI is loaded; on a web request it is not.
	 *
	 * @return bool
	 */
	public static function available(): bool {
		return class_exists( self::$cli );
	}

	/**
	 * Registers a command class.
	 *
	 * @param string $name         Full command name.
	 * @param string $commandClass Command class.
	 * @return void
	 */
	public static function addCommand( string $name, string $commandClass ): void {
		$cli = self::$cli;
		$cli::add_command( $name, $commandClass );
	}

	/**
	 * Prints a line to STDOUT.
	 *
	 * @param string $message Message.
	 * @return void
	 */
	public static function line( string $message ): void {
		$cli = self::$cli;
		$cli::line( $message );
	}

	/**
	 * Prints a success line.
	 *
	 * @param string $message Message.
	 * @return void
	 */
	public static function success( string $message ): void {
		$cli = self::$cli;
		$cli::success( $message );
	}

	/**
	 * Prints a warning to STDERR.
	 *
	 * @param string $message Message.
	 * @return void
	 */
	public static function warning( string $message ): void {
		$cli = self::$cli;
		$cli::warning( $message );
	}

	/**
	 * Prints an error to STDERR without exiting; the caller picks the exit code through halt().
	 *
	 * @param string $message Message.
	 * @return void
	 */
	public static function error( string $message ): void {
		$cli = self::$cli;
		$cli::error( $message, false );
	}

	/**
	 * Prints the reason to STDERR and ends the command with exit code 2, "did not do what was asked".
	 *
	 * @param string $message Reason, with the command that solves it.
	 * @return void
	 */
	public static function refuse( string $message ): void {
		self::error( $message );
		self::halt( ExitCode::NOT_STARTED );
	}

	/**
	 * Ends the command with an exit code.
	 *
	 * @param int $code ExitCode constant.
	 * @return void
	 */
	public static function halt( int $code ): void {
		$cli = self::$cli;
		$cli::halt( $code );
	}

	/**
	 * Prints rows in a WP-CLI format, or the summary pairs one line per key for the format summary.
	 *
	 * @param string                           $format  table, json, yaml, csv or summary.
	 * @param array<int, array<string, mixed>> $rows    Rows.
	 * @param array<int, string>               $fields  Columns.
	 * @param array<string, mixed>             $summary Key value pairs for the format summary.
	 * @return void
	 */
	public static function items( string $format, array $rows, array $fields, array $summary ): void {
		if ( $format === 'summary' ) {
			foreach ( $summary as $key => $value ) {
				self::line( $key . ': ' . $value );
			}
			return;
		}

		\WP_CLI\Utils\format_items( $format, $rows, $fields );
	}

	/**
	 * Progress bar of WP-CLI, null when it is not available. WP-CLI hands out a silent bar when STDOUT is piped.
	 *
	 * @param string $label Label.
	 * @param int    $total Steps, 0 when unknown.
	 * @return object|null Bar with tick() and finish().
	 */
	public static function progress( string $label, int $total ): ?object {
		return function_exists( '\WP_CLI\Utils\make_progress_bar' ) ? \WP_CLI\Utils\make_progress_bar( $label, $total ) : null;
	}
}
