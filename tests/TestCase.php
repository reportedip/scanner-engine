<?php
/**
 * Base test case with the Brain Monkey setup shared by all unit tests.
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

namespace ReportedIP\Scanner\Engine\Tests;

use Brain\Monkey;
use Mockery\Adapter\Phpunit\MockeryPHPUnitIntegration;
use PHPUnit\Framework\TestCase as PHPUnitTestCase;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\Tests\Support\FakeHost;
use ReportedIP\Scanner\Engine\Tests\Support\Translations;

/**
 * Sets up Brain Monkey and the test host around every test.
 */
abstract class TestCase extends PHPUnitTestCase {

	use MockeryPHPUnitIntegration;

	/**
	 * Starts Brain Monkey and registers a fresh FakeHost.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();
		Monkey\setUp();
		Monkey\Functions\when( 'is_multisite' )->justReturn( false );
		Runtime::setHost( new FakeHost() );
	}

	/**
	 * Forgets the host and stops Brain Monkey.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		Translations::reset();
		Runtime::reset();
		Monkey\tearDown();
		parent::tearDown();
	}

	/**
	 * Lets the gettext stubs answer from the shipped formal German catalog until the test ends. The mails of the
	 * maintenance plugin go out in the Sie form; de_DE itself uses du, like German on wordpress.org.
	 *
	 * @return void
	 */
	protected function useGermanCatalog(): void {
		Translations::load( dirname( __DIR__ ) . '/languages/reportedip-malware-scanner-de_DE_formal.po' );
	}
}
