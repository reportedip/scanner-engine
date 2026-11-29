<?php
/**
 * Event sink that drops every event.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Events
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Events;

use ReportedIP\Scanner\Engine\Contracts\EventSinkInterface;

/**
 * Default sink for hosts without an outbound channel.
 */
final class NullEventSink implements EventSinkInterface {

	/**
	 * Ignores the event.
	 *
	 * @param string               $event   Event name.
	 * @param array<string, mixed> $payload Event data.
	 * @return void
	 */
	public function report( string $event, array $payload ): void {
	}
}
