<?php
/**
 * Reads the local times the engine stores.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine;

/**
 * Scan results, ledger and whitelists store current_time( 'mysql' ), a wall clock time in the site time zone.
 * mysql2date( 'U' ) adds the offset of that zone on top, so every age computed from it is off by the offset; read the
 * stored times through this class instead.
 */
final class LocalTime {

	/**
	 * Unix time of a stored local time string.
	 *
	 * @param string $local Time as Y-m-d H:i:s in the site time zone.
	 * @return int Unix time, 0 for an empty or unreadable value.
	 */
	public static function toTimestamp( string $local ): int {
		$date = $local === '' ? false : date_create( $local, wp_timezone() );

		return $date === false ? 0 : $date->getTimestamp();
	}
}
