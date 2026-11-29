<?php
/**
 * Tests that no export or list of the whitelists hands out feed entries.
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
use ReportedIP\Scanner\Engine\Cli\Context;
use ReportedIP\Scanner\Engine\Cli\DbWhitelistCommand;
use ReportedIP\Scanner\Engine\Cli\ExitCode;
use ReportedIP\Scanner\Engine\Cli\WhitelistCommand;
use ReportedIP\Scanner\Engine\Database\DbWhitelistManager;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWhitelistFeed;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;
use ReportedIP\Scanner\Engine\Tests\Support\FindingsCliTestCase;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * The feed whitelists are a paid asset of the central service: the scan uses them, but a list or an export goes to an
 * admin or into a file and carries only what the operator approved on this site.
 */
final class WhitelistFeedNotExportedTest extends FindingsCliTestCase {

	/**
	 * Hash the operator approved.
	 */
	private const OPERATOR_HASH = 'aaaabbbbccccddddeeeeffff00001111';

	/**
	 * Database key the operator approved.
	 */
	private const OPERATOR_KEY = 'option_42_script_tag';

	/**
	 * Runs a whitelist command and returns the exit code.
	 *
	 * @param object               $command    Command group.
	 * @param string               $method     Subcommand method.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return int
	 */
	private function run_command( object $command, string $method, array $assoc_args = array() ): int {
		return $this->exitCode(
			static function () use ( $command, $method, $assoc_args ): void {
				$command->$method( array(), $assoc_args );
			}
		);
	}

	/**
	 * Every table and line the CLI printed, as one string.
	 *
	 * @return string
	 */
	private function printed(): string {
		return $this->output() . (string) wp_json_encode( FakeWpCli::$tables );
	}

	/**
	 * Asserts that a text carries no entry of the feed.
	 *
	 * @param string $text  Output or export.
	 * @param string $label What the text is.
	 * @return void
	 */
	private static function assertNoFeedEntry( string $text, string $label ): void {
		foreach ( array( FakeWhitelistFeed::HASH, FakeWhitelistFeed::PATTERN, FakeWhitelistFeed::DB_OPTION, 'Approved centrally' ) as $needle ) {
			self::assertStringNotContainsString( $needle, $text, $label . ' holds the feed entry ' . $needle );
		}
	}

	/**
	 * The file scan uses the feed hash and pattern; list and export of the CLI and every manager method that hands out
	 * entries show only the operator approval, with path, reason and date.
	 *
	 * @return void
	 */
	public function test_file_whitelist_lists_and_exports_only_operator_entries(): void {
		$this->register( null, null, null, new FakeWhitelistFeed() );
		$manager = Context::whitelist();
		self::assertSame( '', $manager->add_hash_to_whitelist( self::OPERATOR_HASH, 'checked by hand', 'wp-content/plugins/demo/vendor.php' ) );

		self::assertTrue( $manager->is_hash_whitelisted( FakeWhitelistFeed::HASH ), 'the scan uses the feed hash' );
		self::assertTrue( $manager->is_feature_whitelisted( ABSPATH . FakeWhitelistFeed::PATTERN . 'x.php', 'all' ), 'the scan uses the feed pattern' );

		self::assertSame( array( self::OPERATOR_HASH ), array_keys( $manager->get_user_whitelist() ) );
		Functions\expect( '_deprecated_function' )->once()->with( WhitelistManager::class . '::get_all_whitelist', '1.0.1', 'get_user_whitelist()' );
		self::assertSame( array( self::OPERATOR_HASH ), array_keys( $manager->get_all_whitelist() ), 'the former merged getter, deprecated' );

		$export = (string) $manager->export_whitelist_json();
		self::assertNoFeedEntry( $export, 'export_whitelist_json()' );
		$hashes = json_decode( $export, true )['hashes'];
		self::assertCount( 1, $hashes );
		self::assertSame( self::OPERATOR_HASH, $hashes[0]['hash'] );
		self::assertSame( 'wp-content/plugins/demo/vendor.php', $hashes[0]['path'] );
		self::assertSame( 'checked by hand', $hashes[0]['reason'] );
		self::assertNotSame( '', $hashes[0]['added'] );

		self::assertSame( ExitCode::CLEAN, $this->run_command( new WhitelistCommand(), 'list_' ) );
		self::assertSame( ExitCode::CLEAN, $this->run_command( new WhitelistCommand(), 'export' ) );
		$target = $this->fixtureDir . '/whitelist.json';
		self::assertSame( ExitCode::CLEAN, $this->run_command( new WhitelistCommand(), 'export', array( 'file' => $target ) ) );

		self::assertNoFeedEntry( $this->printed(), 'whitelist list and export' );
		self::assertNoFeedEntry( (string) file_get_contents( $target ), 'whitelist export --file' );
		self::assertSame( self::OPERATOR_HASH, FakeWpCli::$tables[0]['items'][0]['value'] );
		self::assertCount( 1, FakeWpCli::$tables[0]['items'] );
		self::assertStringContainsString( 'Exported 1 entries', $this->output() );
	}

	/**
	 * The database scan uses the feed entry; list and export of the CLI and every manager method that hands out entries
	 * show only the operator approval with its reason.
	 *
	 * @return void
	 */
	public function test_db_whitelist_lists_and_exports_only_operator_entries(): void {
		$this->register( null, null, null, new FakeWhitelistFeed() );
		$manager = Context::dbWhitelist();
		self::assertTrue( $manager->add_to_whitelist( self::OPERATOR_KEY, 'theme widget' ) );

		self::assertTrue( $manager->is_default_whitelisted( 'option_7_feed', FakeWhitelistFeed::DB_OPTION ), 'the scan uses the feed entry' );

		self::assertSame( array( self::OPERATOR_KEY ), array_keys( $manager->get_whitelist() ) );
		Functions\expect( '_deprecated_function' )->once()->with( DbWhitelistManager::class . '::get_default_whitelist', '1.0.1', 'get_whitelist()' );
		self::assertSame( array( self::OPERATOR_KEY ), array_keys( $manager->get_default_whitelist() ), 'the former package and feed getter, deprecated' );

		$export = (string) $manager->export_whitelist_json();
		self::assertNoFeedEntry( $export, 'export_whitelist_json()' );
		self::assertSame(
			array(
				array(
					'type'       => 'option',
					'identifier' => '42_script_tag',
					'reason'     => 'theme widget',
				),
			),
			json_decode( $export, true )['findings']
		);

		self::assertSame( ExitCode::CLEAN, $this->run_command( new DbWhitelistCommand(), 'list_' ) );
		self::assertSame( ExitCode::CLEAN, $this->run_command( new DbWhitelistCommand(), 'export' ) );
		$target = $this->fixtureDir . '/db-whitelist.json';
		self::assertSame( ExitCode::CLEAN, $this->run_command( new DbWhitelistCommand(), 'export', array( 'file' => $target ) ) );

		self::assertNoFeedEntry( $this->printed(), 'db-whitelist list and export' );
		self::assertNoFeedEntry( (string) file_get_contents( $target ), 'db-whitelist export --file' );
		self::assertSame( self::OPERATOR_KEY, FakeWpCli::$tables[0]['items'][0]['value'] );
		self::assertCount( 1, FakeWpCli::$tables[0]['items'] );
	}
}
