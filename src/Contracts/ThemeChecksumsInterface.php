<?php
/**
 * Contract for a source of theme checksums.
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
 * Supplies the checksums of one release of a wordpress.org theme. wordpress.org publishes none, so a host hands in a
 * provider that has them; without one, themes are checked for findings only. The engine caches every answer, asks once
 * per theme and version and never a second time within a day after `none`.
 */
interface ThemeChecksumsInterface {

	/**
	 * Answer that holds the files of the release.
	 */
	public const STATUS_OK = 'ok';

	/**
	 * Answer that the release has no set (not on wordpress.org, too large, a name the source cannot look up).
	 */
	public const STATUS_NONE = 'none';

	/**
	 * No answer for now (outage, throttle, refused key): the files stay unverified, nothing is cached.
	 */
	public const STATUS_UNAVAILABLE = 'unavailable';

	/**
	 * The checksums of one theme release.
	 *
	 * @param string $slug    Folder name of the theme.
	 * @param string $version Version from its style.css.
	 * @return array{status: string, files?: array<string, mixed>, reason?: string} Status is one of the STATUS_ constants;
	 *         files (with ok) maps the path relative to the theme folder to an md5 string or an array with md5; reason
	 *         says why there is no set.
	 */
	public function themeChecksums( string $slug, string $version ): array;
}
