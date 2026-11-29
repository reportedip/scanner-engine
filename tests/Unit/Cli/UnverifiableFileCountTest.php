<?php
/**
 * Tests for the count of files that stayed unverified during a wp.org outage.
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

namespace ReportedIP\Scanner\Engine\Tests\Unit\Cli;

use Brain\Monkey\Functions;
use ReportedIP\Scanner\Engine\Tests\Support\CliTestCase;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * The scan command warns with this count; a missing checksum set (HTTP 404) is no outage.
 */
final class UnverifiableFileCountTest extends CliTestCase {

	/**
	 * One installed plugin, no theme match, English locale.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		Functions\when( 'wp_normalize_path' )->alias(
			static fn( string $path ): string => str_replace( '\\', '/', $path )
		);
		Functions\when( 'get_plugins' )->justReturn( array( 'demo/demo.php' => array( 'Version' => '1.0' ) ) );
		Functions\when( 'get_theme_root' )->justReturn( WP_CONTENT_DIR . '/themes' );
		Functions\when( 'get_locale' )->justReturn( 'en_US' );
	}

	/**
	 * Verifies two files of the plugin, one of them twice.
	 *
	 * @return WhitelistManager
	 */
	private function verifyPluginFiles(): WhitelistManager {
		$manager = new WhitelistManager();
		$manager->get_hash_verification( WP_PLUGIN_DIR . '/demo/evil.php', md5( 'a' ) );
		$manager->get_hash_verification( WP_PLUGIN_DIR . '/demo/evil.php', md5( 'a' ) );
		$manager->get_hash_verification( WP_PLUGIN_DIR . '/demo/other.php', md5( 'b' ) );

		return $manager;
	}

	/**
	 * A transport error marks every file of the plugin once.
	 *
	 * @return void
	 */
	public function test_failed_request_counts_each_file_once(): void {
		Functions\when( 'wp_remote_get' )->justReturn( new \WP_Error( 'http_request_failed', 'timed out' ) );
		Functions\when( 'wp_remote_retrieve_response_code' )->justReturn( '' );

		self::assertSame( 2, $this->verifyPluginFiles()->get_unverifiable_file_count() );
	}

	/**
	 * wp.org answering 404 means the plugin has no checksums, not that they are unavailable.
	 *
	 * @return void
	 */
	public function test_missing_checksums_are_no_outage(): void {
		Functions\when( 'wp_remote_get' )->justReturn( array( 'response' => array( 'code' => 404 ) ) );
		Functions\when( 'wp_remote_retrieve_response_code' )->justReturn( 404 );

		self::assertSame( 0, $this->verifyPluginFiles()->get_unverifiable_file_count() );
	}
}
