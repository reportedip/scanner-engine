<?php
/**
 * Optional host contract for changing scanner settings from the command line.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Contracts
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Contracts;

/**
 * A host that implements this lets `settings set` store a value. HostInterface stays read only, so hosts written before
 * the command existed keep working; without this interface the command refuses to change anything.
 */
interface SettingsWriterInterface {

	/**
	 * Stores one scanner setting where setting() reads it from.
	 *
	 * The engine has validated the value against Settings::spec() already: a bool for kind bool, a string from the choices
	 * for kind choice, an address or an empty string for kind email and a list of strings for kind list.
	 *
	 * @param string $key   Engine setting key, one of Settings::DEFAULTS.
	 * @param mixed  $value Validated value.
	 * @return bool Whether the value was stored.
	 */
	public function saveSetting( string $key, mixed $value ): bool;
}
