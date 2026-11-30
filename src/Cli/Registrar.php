<?php
/**
 * Registers the scanner commands with WP-CLI.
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
 * The host calls register() once under its own prefix, the Free plugin as reportedip-scanner, the maintenance plugin as
 * cmsadmins. Outside WP-CLI the call only remembers the prefix, so a host may call it on every request.
 */
final class Registrar {

	/**
	 * Filter that receives the sub command => class map before registration.
	 */
	public const COMMANDS_FILTER = 'reportedip_scanner_cli_commands';

	/**
	 * Command groups of the engine, sub command => class.
	 *
	 * @var array<string, class-string>
	 */
	private const COMMANDS = array(
		'scan'              => ScanCommand::class,
		'doctor'            => DoctorCommand::class,
		'findings'          => FindingsCommand::class,
		'whitelist'         => WhitelistCommand::class,
		'db-whitelist'      => DbWhitelistCommand::class,
		'report'            => ReportCommand::class,
		'checksums'         => ChecksumsCommand::class,
		'signatures'        => SignaturesCommand::class,
		'signatures custom' => SignaturesCustomCommand::class,
		'storage'           => StorageCommand::class,
		'settings'          => SettingsCommand::class,
	);

	/**
	 * Groups added through add().
	 *
	 * @var array<string, string>
	 */
	private static array $added = array();

	/**
	 * Registers every command group as "<prefix> <sub>".
	 *
	 * The filter reportedip_scanner_cli_commands receives the sub command => class map first, so Pro can add or remove
	 * groups; an entry whose value is no existing class is skipped with a warning.
	 *
	 * @param string   $prefix            Command prefix of the host.
	 * @param callable $controllerFactory Returns the ScanController.
	 * @return void
	 */
	public static function register( string $prefix, callable $controllerFactory ): void {
		/** The prefix is known in every request, so a mail sent from cron can name the command. */
		Context::configure( $prefix, $controllerFactory );

		if ( ! Output::available() ) {
			return;
		}

		$commands = (array) apply_filters( 'reportedip_scanner_cli_commands', self::commands() );

		foreach ( $commands as $sub => $class ) {
			if ( ! is_string( $class ) || ! class_exists( $class ) ) {
				Output::warning( sprintf( 'Filter %s: entry "%s" names no existing class and was skipped.', self::COMMANDS_FILTER, $sub ) );
				continue;
			}
			Output::addCommand( $prefix . ' ' . $sub, $class );
		}
	}

	/**
	 * Adds a command group of the engine before register() runs.
	 *
	 * @param string $sub          Sub command, for example findings.
	 * @param string $commandClass Command class.
	 * @return void
	 */
	public static function add( string $sub, string $commandClass ): void {
		self::$added[ $sub ] = $commandClass;
	}

	/**
	 * Command groups that register() hands to the filter.
	 *
	 * @return array<string, string>
	 */
	public static function commands(): array {
		return array_merge( self::COMMANDS, self::$added );
	}
}
