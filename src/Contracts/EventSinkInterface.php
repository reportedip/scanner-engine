<?php
/**
 * Outbound channel for engine events.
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
 * Receives events such as malware_detected or feed_health and forwards them wherever the host wants.
 */
interface EventSinkInterface {

	/**
	 * Reports one event.
	 *
	 * @param string               $event   Event name.
	 * @param array<string, mixed> $payload Event data.
	 * @return void
	 */
	public function report( string $event, array $payload ): void;
}
