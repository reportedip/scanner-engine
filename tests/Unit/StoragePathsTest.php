<?php
/**
 * Tests for StoragePaths: the storage directory comes from the host.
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
use ReportedIP\Scanner\Engine\Storage\StoragePaths;
use ReportedIP\Scanner\Engine\Tests\Support\FakeHost;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Covers path normalisation and host replacement.
 */
final class StoragePathsTest extends TestCase {

	/**
	 * The trailing slash of the host path is dropped.
	 *
	 * @return void
	 */
	public function test_base_dir_is_the_host_storage_dir_without_trailing_slash(): void {
		Runtime::setHost( new FakeHost( array(), '/srv/site/wp-content/scanner-data/' ) );

		self::assertSame( '/srv/site/wp-content/scanner-data', StoragePaths::baseDir() );
	}

	/**
	 * Nothing caches the old host path.
	 *
	 * @return void
	 */
	public function test_replacing_the_host_takes_effect_immediately(): void {
		Runtime::setHost( new FakeHost( array(), '/one' ) );
		self::assertSame( '/one', StoragePaths::baseDir() );

		Runtime::setHost( new FakeHost( array(), '/two' ) );
		self::assertSame( '/two', StoragePaths::baseDir() );
	}
}
