<?php
/**
 * Tests for the doctor command.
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
use ReportedIP\Scanner\Engine\Cli\DoctorCommand;
use ReportedIP\Scanner\Engine\Cli\ExitCode;
use ReportedIP\Scanner\Engine\Cli\Registrar;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\Tests\Support\CliTestCase;
use ReportedIP\Scanner\Engine\Tests\Support\FakeHost;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;

/**
 * Covers the rows of the doctor and its exit code.
 */
final class DoctorCommandTest extends CliTestCase {

	/**
	 * Registers a controller whose file engine reports a result from ten days ago, and a reachable wp.org.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		Functions\when( 'wp_remote_head' )->justReturn( array( 'response' => array( 'code' => 200 ) ) );
		Functions\when( 'wp_remote_retrieve_response_code' )->justReturn( 200 );

		$engine = new class() {

			/**
			 * Result of a scan ten days ago.
			 *
			 * @return array<string, mixed>
			 */
			public function get_last_scan_results(): array {
				return array(
					'timestamp' => gmdate( 'Y-m-d H:i:s', time() - 10 * DAY_IN_SECONDS ),
					'status'    => 'clean',
				);
			}
		};
		$controller = new ScanController( $engine, null );

		Registrar::register( 'scanner-test', static fn(): ScanController => $controller );
	}

	/**
	 * Runs the doctor and returns its exit code.
	 *
	 * @return int
	 */
	private function doctor(): int {
		return $this->exitCode(
			static function (): void {
				( new DoctorCommand() )( array(), array() );
			}
		);
	}

	/**
	 * Rows of the printed table, keyed by check id.
	 *
	 * @return array<string, array<string, string>>
	 */
	private function rows(): array {
		return array_column( FakeWpCli::$tables[ count( FakeWpCli::$tables ) - 1 ]['items'], null, 'id' );
	}

	/**
	 * Exactly the seven checks, each with a status, a finding and a next step.
	 *
	 * @return void
	 */
	public function test_lists_each_check_with_next_step(): void {
		self::assertSame( ExitCode::CLEAN, $this->doctor() );

		$rows = $this->rows();
		self::assertSame( array( 'php', 'storage', 'wporg', 'themes', 'cron', 'last_scan', 'verifier', 'open_findings' ), array_keys( $rows ) );
		foreach ( $rows as $id => $row ) {
			self::assertContains( $row['status'], array( 'ok', 'warn', 'fail' ), $id );
			self::assertNotSame( '', trim( $row['detail'] ), $id );
			self::assertNotSame( '', trim( $row['next'] ), $id );
		}

		self::assertSame( 'ok', $rows['storage']['status'] );
		self::assertSame( 'warn', $rows['cron']['status'] );
		self::assertStringContainsString( 'wp scanner-test scan schedule', $rows['cron']['next'] );
		self::assertSame( 'warn', $rows['last_scan']['status'] );
		self::assertStringContainsString( '10 days', $rows['last_scan']['detail'] );
		self::assertStringContainsString( 'local', $rows['verifier']['detail'] );
		self::assertSame( 'ok', $rows['open_findings']['status'] );
	}

	/**
	 * The cron check warns while either the file or the database scan is unscheduled.
	 *
	 * @return void
	 */
	public function test_cron_warns_when_either_scan_is_unscheduled(): void {
		$scheduled = array( 'test_scan' => time() + HOUR_IN_SECONDS );
		Functions\when( 'wp_next_scheduled' )->alias(
			static function ( $hook ) use ( &$scheduled ) {
				return $scheduled[ $hook ] ?? false;
			}
		);

		$this->doctor();
		$cron = $this->rows()['cron'];
		self::assertSame( 'warn', $cron['status'] );
		self::assertStringContainsString( 'database scan', $cron['detail'] );
		self::assertStringNotContainsString( 'file scan', $cron['detail'] );

		$scheduled['test_db_scan'] = time() + DAY_IN_SECONDS;
		$this->doctor();
		$cron = $this->rows()['cron'];
		self::assertSame( 'ok', $cron['status'] );
		self::assertStringContainsString( 'next database scan', $cron['detail'] );
	}

	/**
	 * A storage path that cannot become a directory fails the storage check and exits with 2.
	 *
	 * @return void
	 */
	public function test_exit_two_when_storage_unwritable(): void {
		$blocker = $this->fixtureDir . '/not-a-directory';
		file_put_contents( $blocker, 'file' );
		Runtime::setHost( new FakeHost( array(), $blocker ) );

		self::assertSame( ExitCode::NOT_STARTED, $this->doctor() );

		$storage = $this->rows()['storage'];
		self::assertSame( 'fail', $storage['status'] );
		self::assertStringContainsString( $blocker, $storage['next'] );
	}

	/**
	 * The age of the last scan reads the stored wall clock time of a non-UTC site without adding the offset twice: a scan 8
	 * days and 30 minutes ago in Berlin is 8 days old, not 7.
	 *
	 * @return void
	 */
	public function test_last_scan_age_on_a_site_east_of_utc(): void {
		Functions\when( 'wp_timezone' )->justReturn( new \DateTimeZone( 'Europe/Berlin' ) );
		$stamp  = ( new \DateTime( '@' . ( time() - 8 * DAY_IN_SECONDS - 30 * MINUTE_IN_SECONDS ) ) )->setTimezone( new \DateTimeZone( 'Europe/Berlin' ) )->format( 'Y-m-d H:i:s' );
		$engine = new class( $stamp ) {

			/**
			 * Builds the double.
			 *
			 * @param string $stamp Stored local time.
			 */
			public function __construct( private string $stamp ) {
			}

			/**
			 * Result with the stored local time.
			 *
			 * @return array<string, mixed>
			 */
			public function get_last_scan_results(): array {
				return array(
					'timestamp' => $this->stamp,
					'status'    => 'clean',
				);
			}
		};
		$controller = new ScanController( $engine, null );
		Registrar::register( 'scanner-test', static fn(): ScanController => $controller );

		$this->doctor();

		self::assertStringContainsString( 'Last scan 8 days ago', $this->rows()['last_scan']['detail'] );
	}

	/**
	 * WP-CLI shows the first line of the docblock as the short description in `wp help`: it is one whole sentence, and
	 * the help names no product, since every host (also a white label one) shows it.
	 *
	 * @return void
	 */
	public function test_help_has_a_one_line_summary_and_no_product_name(): void {
		$doc   = (string) ( new \ReflectionMethod( DoctorCommand::class, '__invoke' ) )->getDocComment();
		$lines = array_map( static fn( string $line ): string => trim( (string) preg_replace( '#^\s*/?\*+/?#', '', $line ) ), explode( "\n", $doc ) );
		$lines = array_values( array_filter( $lines, static fn( string $line ): bool => $line !== '' ) );

		self::assertStringEndsWith( '.', $lines[0] );
		self::assertStringStartsWith( 'Every row', $lines[1] );
		self::assertStringNotContainsString( 'Scanner Pro', $doc );
		self::assertStringNotContainsString( 'ReportedIP', $doc );
	}
}
