<?php
/**
 * Shared state of the scanner commands.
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

use LogicException;
use ReportedIP\Scanner\Engine\Database\DbWhitelistManager;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * Holds the host prefix and the controller factory from Registrar::register(); the factory runs at most once per process.
 *
 * WP-CLI creates the command objects itself, so the commands fetch the controller from here.
 */
final class Context {

	/**
	 * Command prefix of the host, for example reportedip-scanner.
	 *
	 * @var string
	 */
	private static string $prefix = '';

	/**
	 * Builds the scan controller.
	 *
	 * @var callable|null
	 */
	private static $controllerFactory = null;

	/**
	 * Controller built by the factory.
	 *
	 * @var ScanController|null
	 */
	private static ?ScanController $controller = null;

	/**
	 * Stores prefix and factory and forgets an earlier controller.
	 *
	 * @param string   $prefix            Command prefix.
	 * @param callable $controllerFactory Returns the ScanController.
	 * @return void
	 */
	public static function configure( string $prefix, callable $controllerFactory ): void {
		self::reset();
		self::$prefix            = $prefix;
		self::$controllerFactory = $controllerFactory;
	}

	/**
	 * Command prefix of the host.
	 *
	 * @return string
	 */
	public static function prefix(): string {
		return self::$prefix;
	}

	/**
	 * The scan controller of the host.
	 *
	 * @return ScanController
	 * @throws LogicException When the commands were not registered.
	 */
	public static function controller(): ScanController {
		if ( self::$controller === null ) {
			if ( self::$controllerFactory === null ) {
				throw new LogicException( 'Scanner CLI not registered. Call ReportedIP\Scanner\Engine\Cli\Registrar::register() first.' );
			}
			self::$controller = ( self::$controllerFactory )();
		}

		return self::$controller;
	}

	/**
	 * The file whitelist manager of the host, a fresh one when the controller carries none.
	 *
	 * @return WhitelistManager
	 */
	public static function whitelist(): WhitelistManager {
		$manager = self::controller()->getWhitelistManager();

		return $manager instanceof WhitelistManager ? $manager : new WhitelistManager();
	}

	/**
	 * The database whitelist manager of the host, a fresh one when the controller carries none.
	 *
	 * @return DbWhitelistManager
	 */
	public static function dbWhitelist(): DbWhitelistManager {
		return self::controller()->getDbWhitelistManager() ?? new DbWhitelistManager();
	}

	/**
	 * Forgets prefix, factory and controller.
	 *
	 * @return void
	 */
	public static function reset(): void {
		self::$prefix            = '';
		self::$controllerFactory = null;
		self::$controller        = null;
	}
}
