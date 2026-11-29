<?php
/**
 * Tests for the host registry of the engine.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Tests\Unit
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Tests\Unit;

use LogicException;
use ReportedIP\Scanner\Engine\Events\NullEventSink;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\Tests\Support\FakeHost;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Covers the missing host and the default event sink.
 */
final class RuntimeTest extends TestCase {

	/**
	 * Without a host the engine refuses to run instead of guessing names.
	 *
	 * @return void
	 */
	public function test_host_missing_throws(): void {
		Runtime::reset();

		$this->expectException( LogicException::class );

		Runtime::host();
	}

	/**
	 * The registry reports whether a host is registered.
	 *
	 * @return void
	 */
	public function test_has_host_reflects_registration(): void {
		Runtime::reset();
		self::assertFalse( Runtime::hasHost() );

		Runtime::setHost( new FakeHost() );
		self::assertTrue( Runtime::hasHost() );
	}

	/**
	 * Without a registered sink, events go nowhere.
	 *
	 * @return void
	 */
	public function test_event_sink_defaults_to_null_sink(): void {
		Runtime::reset();

		self::assertInstanceOf( NullEventSink::class, Runtime::eventSink() );
	}
}
