<?php
/**
 * Base test case for the WP-CLI commands.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Tests\Support
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Tests\Support;

use Brain\Monkey\Functions;
use ReportedIP\Scanner\Engine\Cli\Context;
use ReportedIP\Scanner\Engine\Cli\Output;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\Tests\Support\Cli\ExitException;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Gives every test its own storage below the system temp directory, stubs the WordPress calls and captures exit codes.
 */
abstract class CliTestCase extends TestCase {

	/**
	 * Name prefix of the fixture directories.
	 */
	private const FIXTURE_PREFIX = 'reportedip-cli-';

	/**
	 * Fixture directory of the running test.
	 *
	 * @var string
	 */
	protected string $fixtureDir = '';

	/**
	 * Storage directory handed to the host.
	 *
	 * @var string
	 */
	protected string $storageDir = '';

	/**
	 * Creates the fixture, registers a host on it and stubs WordPress.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		$this->fixtureDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . self::FIXTURE_PREFIX . uniqid( '', true );
		$this->storageDir = $this->fixtureDir . '/storage';
		mkdir( $this->storageDir, 0777, true );
		Runtime::setHost( new FakeHost( array(), $this->storageDir ) );

		FakeWpCli::reset();
		Output::useFacade( FakeWpCli::class );
		Context::reset();

		Functions\when( 'wp_mkdir_p' )->alias(
			static function ( $dir ) {
				return is_dir( $dir ) || @mkdir( $dir, 0777, true );
			}
		);
		Functions\when( 'get_option' )->justReturn( array() );
		Functions\when( 'update_option' )->justReturn( true );
		Functions\when( 'get_transient' )->justReturn( false );
		Functions\when( 'get_site_transient' )->justReturn( false );
		Functions\when( 'set_transient' )->justReturn( true );
		Functions\when( 'delete_transient' )->justReturn( true );
		Functions\when( 'wp_next_scheduled' )->justReturn( false );
		Functions\when( '_get_cron_array' )->justReturn( array() );
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );
		Functions\when( 'wp_clear_scheduled_hook' )->justReturn( 0 );
		Functions\when( 'wp_generate_password' )->justReturn( 'abcd1234' );
		Functions\when( 'current_time' )->justReturn( gmdate( 'Y-m-d H:i:s' ) );
		Functions\when( 'wp_timezone' )->justReturn( new \DateTimeZone( 'UTC' ) );
		Functions\when( 'mysql2date' )->alias(
			static function ( $format, $date ) {
				$datetime = date_create( (string) $date, wp_timezone() );

				return in_array( $format, array( 'U', 'G' ), true ) ? $datetime->getTimestamp() + $datetime->getOffset() : $datetime->format( $format );
			}
		);
		Functions\when( 'wp_date' )->alias(
			static function ( $format, $timestamp = null ) {
				return gmdate( $format, $timestamp ?? time() );
			}
		);
		Functions\when( 'is_wp_error' )->alias(
			static function ( $thing ) {
				return $thing instanceof \WP_Error;
			}
		);
	}

	/**
	 * Forgets the CLI state and removes the fixture directory, but only one this test created.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		FakeWpCli::reset();
		Output::useFacade( 'WP_CLI' );
		Context::reset();

		if ( $this->ownsFixture( $this->fixtureDir ) ) {
			$this->removeTree( $this->fixtureDir );
		}

		parent::tearDown();
	}

	/**
	 * Runs a command and returns its exit code, 0 when it ends without halting.
	 *
	 * @param callable $command Command call.
	 * @return int
	 */
	protected function exitCode( callable $command ): int {
		try {
			$command();
		} catch ( ExitException $exit ) {
			return $exit->getCode();
		}

		return 0;
	}

	/**
	 * Everything the command printed, one message per line.
	 *
	 * @return string
	 */
	protected function output(): string {
		return FakeWpCli::text();
	}

	/**
	 * Whether a path is a direct child of the resolved temp directory with the fixture prefix, never a symlink.
	 *
	 * @param string $dir Path to check.
	 * @return bool
	 */
	private function ownsFixture( string $dir ): bool {
		if ( '' === $dir || is_link( $dir ) ) {
			return false;
		}

		$resolved = realpath( $dir );
		$temp     = realpath( sys_get_temp_dir() );
		if ( false === $resolved || false === $temp || ! is_dir( $resolved ) ) {
			return false;
		}

		return 0 === strpos( basename( $resolved ), self::FIXTURE_PREFIX ) && dirname( $resolved ) === $temp;
	}

	/**
	 * Removes a directory tree; links are unlinked, never followed.
	 *
	 * @param string $dir Directory inside the fixture.
	 * @return void
	 */
	private function removeTree( string $dir ): void {
		foreach ( (array) scandir( $dir ) as $item ) {
			if ( '.' === $item || '..' === $item ) {
				continue;
			}
			$path = $dir . DIRECTORY_SEPARATOR . $item;
			if ( is_dir( $path ) && ! is_link( $path ) ) {
				$this->removeTree( $path );
			} else {
				@unlink( $path );
			}
		}
		@rmdir( $dir );
	}
}
