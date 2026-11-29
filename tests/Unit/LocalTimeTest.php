<?php
/**
 * Tests for reading the local times the engine stores.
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

use Brain\Monkey\Functions;
use DateTimeZone;
use ReportedIP\Scanner\Engine\LocalTime;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Scan results carry current_time( 'mysql' ), a wall clock time of the site time zone; the Unix time must not carry the
 * offset a second time, as mysql2date( 'U' ) does.
 */
final class LocalTimeTest extends TestCase {

	/**
	 * Berlin wall clock times turn into the true Unix time, in winter and in summer.
	 *
	 * @return void
	 */
	public function test_reads_the_wall_clock_of_the_site_time_zone(): void {
		Functions\when( 'wp_timezone' )->justReturn( new DateTimeZone( 'Europe/Berlin' ) );

		self::assertSame( gmmktime( 9, 0, 0, 11, 29, 2026 ), LocalTime::toTimestamp( '2026-11-29 10:00:00' ) );
		self::assertSame( gmmktime( 8, 0, 0, 7, 1, 2026 ), LocalTime::toTimestamp( '2026-07-01 10:00:00' ) );
	}

	/**
	 * A UTC site reads the time as it is; an empty or broken value is 0.
	 *
	 * @return void
	 */
	public function test_utc_and_empty_values(): void {
		Functions\when( 'wp_timezone' )->justReturn( new DateTimeZone( 'UTC' ) );

		self::assertSame( gmmktime( 10, 0, 0, 11, 29, 2026 ), LocalTime::toTimestamp( '2026-11-29 10:00:00' ) );
		self::assertSame( 0, LocalTime::toTimestamp( '' ) );
		self::assertSame( 0, LocalTime::toTimestamp( 'no date at all' ) );
	}
}
