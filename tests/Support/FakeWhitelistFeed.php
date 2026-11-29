<?php
/**
 * Whitelist feed with one entry per kind, for unit tests.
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

namespace ReportedIP\Scanner\Engine\Tests\Support;

use ReportedIP\Scanner\Engine\Contracts\WhitelistFeedInterface;

/**
 * Hands out one whitelist pattern, one approved hash and one database entry, the shape the central feed delivers.
 */
final class FakeWhitelistFeed implements WhitelistFeedInterface {

	/**
	 * Approved hash of the feed.
	 */
	public const HASH = 'feedfeedfeedfeedfeedfeedfeedfeed';

	/**
	 * Path pattern of the feed.
	 */
	public const PATTERN = 'wp-content/plugins/feed-approved/';

	/**
	 * Option name of the database entry of the feed.
	 */
	public const DB_OPTION = 'feed_approved_option';

	/**
	 * Whitelist patterns.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function whitelistPatterns(): array {
		return array(
			array(
				'pattern'  => self::PATTERN,
				'type'     => 'contains',
				'features' => array( 'all' ),
				'reason'   => 'Approved centrally',
			),
		);
	}

	/**
	 * Approved hashes.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function whitelistHashes(): array {
		return array(
			array(
				'hash'   => self::HASH,
				'path'   => 'wp-content/plugins/feed-approved/vendor.php',
				'reason' => 'Approved centrally',
			),
		);
	}

	/**
	 * Database whitelist.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function dbWhitelist(): array {
		return array(
			array(
				'id'        => 'options:' . self::DB_OPTION,
				'bucket'    => 'options',
				'entry_key' => self::DB_OPTION,
				'reason'    => 'Approved centrally',
			),
		);
	}
}
