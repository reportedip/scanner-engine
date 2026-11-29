<?php
/**
 * Tests for the engine setting defaults.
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

use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\Settings;
use ReportedIP\Scanner\Engine\Tests\Support\FakeHost;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * A fresh install has no stored settings and must still scan sensibly.
 */
final class SettingsDefaultsTest extends TestCase {

	/**
	 * Host without settings falls back to the engine defaults.
	 *
	 * @return void
	 */
	public function test_fresh_install_runs_with_defaults(): void {
		Runtime::setHost( new FakeHost() );

		self::assertSame( 'standard', Settings::get( 'sensitivity' ) );
		self::assertTrue( Settings::get( 'scan_uploads' ) );
		self::assertSame( 'weekly', Settings::get( 'frequency' ) );
	}

	/**
	 * A stored host value beats the default.
	 *
	 * @return void
	 */
	public function test_host_value_wins(): void {
		Runtime::setHost(
			new FakeHost(
				array(
					'sensitivity'  => 'high',
					'scan_uploads' => false,
				)
			)
		);

		self::assertSame( 'high', Settings::get( 'sensitivity' ) );
		self::assertFalse( Settings::get( 'scan_uploads' ) );
	}
}
