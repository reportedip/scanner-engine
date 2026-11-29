<?php
/**
 * Contract for the centrally maintained whitelist entries.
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
 * Supplies the whitelist entries a feed delivered; the whitelist managers merge them over the bundled data.
 */
interface WhitelistFeedInterface {

	/**
	 * File whitelist patterns.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function whitelistPatterns(): array;

	/**
	 * File whitelist hash entries, each with a hash field.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function whitelistHashes(): array;

	/**
	 * Database whitelist entries, each with a bucket field.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function dbWhitelist(): array;
}
