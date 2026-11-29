<?php
/**
 * Process wide registry for the host and the event sink.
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

use LogicException;
use ReportedIP\Scanner\Engine\Contracts\EventSinkInterface;
use ReportedIP\Scanner\Engine\Contracts\HostInterface;
use ReportedIP\Scanner\Engine\Events\NullEventSink;

/**
 * The host registers itself once per request before it uses any engine class.
 *
 * The engine keeps no static state derived from the host, so replacing the host takes effect on the next call.
 */
final class Runtime {

	/**
	 * Registered host.
	 *
	 * @var HostInterface|null
	 */
	private static ?HostInterface $host = null;

	/**
	 * Registered event sink.
	 *
	 * @var EventSinkInterface|null
	 */
	private static ?EventSinkInterface $event_sink = null;

	/**
	 * Registers the host.
	 *
	 * @param HostInterface $host Host.
	 * @return void
	 */
	public static function setHost( HostInterface $host ): void {
		self::$host = $host;
	}

	/**
	 * Tells whether a host is registered.
	 *
	 * @return bool
	 */
	public static function hasHost(): bool {
		return null !== self::$host;
	}

	/**
	 * Returns the registered host.
	 *
	 * @return HostInterface
	 * @throws LogicException When no host was registered.
	 */
	public static function host(): HostInterface {
		if ( null === self::$host ) {
			throw new LogicException( 'No scanner host registered. Call ReportedIP\Scanner\Engine\Runtime::setHost() first.' );
		}

		return self::$host;
	}

	/**
	 * Registers the event sink.
	 *
	 * @param EventSinkInterface $sink Sink.
	 * @return void
	 */
	public static function setEventSink( EventSinkInterface $sink ): void {
		self::$event_sink = $sink;
	}

	/**
	 * Returns the registered event sink, a NullEventSink when none was registered.
	 *
	 * @return EventSinkInterface
	 */
	public static function eventSink(): EventSinkInterface {
		if ( null === self::$event_sink ) {
			self::$event_sink = new NullEventSink();
		}

		return self::$event_sink;
	}

	/**
	 * Forgets host and event sink.
	 *
	 * @return void
	 */
	public static function reset(): void {
		self::$host       = null;
		self::$event_sink = null;
	}
}
