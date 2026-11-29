<?php
/**
 * Runtime storage directory of the scanner engine.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Storage
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Storage;

use ReportedIP\Scanner\Engine\Runtime;

/**
 * Resolves the runtime storage directory.
 *
 * The host owns the location (HostInterface::storageDir()); a host that once used another directory name migrates it
 * before handing the path to the engine.
 *
 * Returns the base directory of the scanner runtime data.
 */
final class StoragePaths {

	/**
	 * Absolute base directory of the runtime storage, without trailing slash.
	 *
	 * Not cached: the host may change between requests in tests and CLI runs.
	 *
	 * @return string
	 */
	public static function baseDir(): string {
		return rtrim( Runtime::host()->storageDir(), '/\\' );
	}
}
