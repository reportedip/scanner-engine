<?php
/**
 * Smoke test: the test autoloader resolves the package namespace.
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

use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Proves that Composer, the bootstrap and the base test case work together.
 */
final class BootstrapTest extends TestCase {

	/**
	 * A real class from src is resolved through the PSR-4 autoloader.
	 *
	 * @return void
	 */
	public function test_autoloader_resolves_namespace(): void {
		$this->assertTrue( class_exists( \ReportedIP\Scanner\Engine\ScanState::class ) );
	}
}
