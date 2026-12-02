<?php
/**
 * Tests for the rows of Doctor::checks(), the contract of the status pages.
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

use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use ReportedIP\Scanner\Engine\Diagnostics\Doctor;
use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\Tests\Support\CliTestCase;
use ReportedIP\Scanner\Engine\Tests\Support\Translations;

/**
 * A status page reads the rows of Doctor::checks() without the CLI: seven rows in a fixed order, each with exactly the
 * keys id, status, detail and next, and the commands of the next steps under the prefix of the host.
 */
final class DoctorChecksTest extends CliTestCase {

	/**
	 * A reachable wp.org.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();
		Functions\when( 'wp_remote_head' )->justReturn( array( 'response' => array( 'code' => 200 ) ) );
		Functions\when( 'wp_remote_retrieve_response_code' )->justReturn( 200 );
	}

	/**
	 * Forgets a loaded catalog.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		Translations::reset();
		parent::tearDown();
	}

	/**
	 * Controller without stored results.
	 *
	 * @return ScanController
	 */
	private function controller(): ScanController {
		$engine = new class() {

			/**
			 * No stored result.
			 *
			 * @return false
			 */
			public function get_last_scan_results() {
				return false;
			}
		};

		return new ScanController( $engine, null );
	}

	/**
	 * Open findings row, by ID.
	 *
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private function openFindings(): array {
		return array_column( Doctor::checks( $this->controller(), 'wp my-scanner' ), null, 'id' )['open_findings'];
	}

	/**
	 * The last scan row names the packages whose checksums the last file scan still waits for, without changing its status.
	 *
	 * @return void
	 */
	public function test_last_scan_names_packages_waiting_for_checksums(): void {
		$engine = new class() {

			/**
			 * A file result of today with one package waiting for its checksums.
			 *
			 * @return array<string, mixed>
			 */
			public function get_last_scan_results(): array {
				return array(
					'timestamp'    => gmdate( 'Y-m-d H:i:s' ),
					'status'       => 'warning',
					'verification' => array( 'checksums_pending' => 1 ),
				);
			}
		};

		$row = array_column( Doctor::checks( new ScanController( $engine, null ), 'wp my-scanner' ), null, 'id' )['last_scan'];

		self::assertSame( 'ok', $row['status'] );
		self::assertSame( 'Last scan 0 days ago, status warning; 1 package still waits for its checksums', $row['detail'] );
	}

	/**
	 * Open low findings alone keep the row ok and only show their number; medium and above warn, critical fails.
	 *
	 * @return void
	 */
	public function test_only_medium_and_above_turn_the_row(): void {
		$findings = array();
		$add      = static function ( string $severity ) use ( &$findings ): void {
			$findings[] = array(
				'fingerprint'   => 'file:' . md5( $severity ),
				'kind'          => FindingsLedger::KIND_FILE,
				'severity'      => $severity,
				'identifier'    => 'wp-content/plugins/x/' . $severity . '.php',
				'verify_status' => 'unknown',
			);
			( new FindingsLedger() )->reconcile( $findings, FindingsLedger::KIND_FILE );
		};

		$add( 'low' );
		$row = $this->openFindings();
		self::assertSame( array( 'ok', '1 open finding, 0 critical', '-' ), array( $row['status'], $row['detail'], $row['next'] ) );

		$add( 'medium' );
		self::assertSame( 'warn', $this->openFindings()['status'] );

		$add( 'critical' );
		self::assertSame( 'fail', $this->openFindings()['status'] );
	}

	/**
	 * The messages go through gettext with plurals, so a status page shows them in the language of the site; one finding
	 * reads in the singular in English too.
	 *
	 * @return void
	 */
	public function test_messages_are_translatable_with_plurals(): void {
		self::assertSame( 'No open findings', $this->openFindings()['detail'] );

		( new FindingsLedger() )->reconcile(
			array(
				array(
					'fingerprint'   => 'file:' . str_repeat( 'a', 32 ),
					'kind'          => FindingsLedger::KIND_FILE,
					'severity'      => 'high',
					'identifier'    => 'wp-content/uploads/x.php',
					'verify_status' => 'unknown',
				),
			),
			FindingsLedger::KIND_FILE
		);
		self::assertSame( '1 open finding, 0 critical', $this->openFindings()['detail'] );

		$catalog = $this->fixtureDir . '/de_DE.po';
		file_put_contents(
			$catalog,
			implode(
				"
",
				array(
					'msgid ""',
					'msgstr ""',
					'',
					'msgid "No open findings"',
					'msgstr "Keine offenen Funde"',
					'',
					'msgid "%1$d open finding, %2$d critical"',
					'msgid_plural "%1$d open findings, %2$d critical"',
					'msgstr[0] "%1$d offener Fund, davon %2$d kritisch"',
					'msgstr[1] "%1$d offene Funde, davon %2$d kritisch"',
					'',
					'msgid "Run: %s"',
					'msgstr "Ausführen: %s"',
					'',
				)
			)
		);
		Translations::load( $catalog );

		$row = $this->openFindings();
		self::assertSame( '1 offener Fund, davon 0 kritisch', $row['detail'] );
		self::assertSame( 'Ausführen: wp my-scanner findings list --status=open', $row['next'] );
		self::assertSame( 'open_findings', $row['id'], 'machine keys stay untouched' );
		self::assertSame( 'warn', $row['status'] );
	}

	/**
	 * Row shape and order, the statuses a page maps to badges, and the commands under the given prefix.
	 *
	 * @return void
	 */
	public function test_rows_have_a_fixed_shape_and_order(): void {
		$rows = Doctor::checks( $this->controller(), 'wp my-scanner' );

		self::assertSame( array( 'php', 'storage', 'wporg', 'themes', 'cron', 'last_scan', 'verifier', 'open_findings' ), array_column( $rows, 'id' ) );
		foreach ( $rows as $row ) {
			self::assertSame( array( 'id', 'status', 'detail', 'next' ), array_keys( $row ), $row['id'] );
			self::assertContains( $row['status'], array( 'ok', 'warn', 'fail' ), $row['id'] );
			self::assertNotSame( '', $row['detail'], $row['id'] );
			self::assertTrue( '-' === $row['next'] || 'ok' !== $row['status'], $row['id'] . ': an ok row has nothing to do' );
		}

		$by_id = array_column( $rows, null, 'id' );
		self::assertSame( 'Run: wp my-scanner scan run', $by_id['last_scan']['next'] );
		self::assertSame( 'Run: wp my-scanner scan schedule', $by_id['cron']['next'] );
	}

	/**
	 * Plans the scanner events of the fake host (hook test_<event>) at the given times; human_time_diff() counts hours.
	 *
	 * @param array<string, int> $next Next run by hook.
	 * @return void
	 */
	private function schedule( array $next ): void {
		Functions\when( 'wp_next_scheduled' )->alias( static fn( $hook ) => $next[ $hook ] ?? false );
		Functions\when( 'human_time_diff' )->alias( static fn( $from, $to ): string => (int) round( ( $to - $from ) / HOUR_IN_SECONDS ) . ' hours' );
	}

	/**
	 * Cron row, by ID.
	 *
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private function cron(): array {
		return array_column( Doctor::checks( $this->controller(), 'wp my-scanner' ), null, 'id' )['cron'];
	}

	/**
	 * A planned event whose run is due for more than an hour means WP-Cron does not run: the row warns, names each such
	 * event with the time since it was due and says how to get WP-Cron going. An event due for less is no finding.
	 *
	 * @return void
	 */
	public function test_cron_warns_about_events_overdue_for_more_than_an_hour(): void {
		$now = time();
		$this->schedule(
			array(
				'test_scan'    => $now - 24 * DAY_IN_SECONDS,
				'test_db_scan' => $now + DAY_IN_SECONDS,
				'test_digest'  => $now - 30 * MINUTE_IN_SECONDS,
				'test_feed'    => $now - 2 * HOUR_IN_SECONDS,
			)
		);

		$cron = $this->cron();

		self::assertSame( 'warn', $cron['status'] );
		self::assertSame( 'Overdue: test_scan (576 hours), test_feed (2 hours)', $cron['detail'] );
		self::assertStringContainsString( 'wp cron event run --due-now', $cron['next'] );
	}

	/**
	 * Every planned event in the future or due for at most an hour: ok, with the next runs of both scans.
	 *
	 * @return void
	 */
	public function test_cron_is_ok_while_no_event_is_more_than_an_hour_overdue(): void {
		$now = time();
		$this->schedule(
			array(
				'test_scan'    => $now - HOUR_IN_SECONDS + 60,
				'test_db_scan' => $now + DAY_IN_SECONDS,
				'test_digest'  => $now + 2 * DAY_IN_SECONDS,
			)
		);

		$cron = $this->cron();

		self::assertSame( 'ok', $cron['status'] );
		self::assertStringStartsWith( 'Next file scan ', $cron['detail'] );
		self::assertSame( '-', $cron['next'] );
	}

	/**
	 * A sub site leaves the scheduled file scan to the main site: no own file scan event is no finding, the row names the
	 * main site. When the host turns that off (plugin not active on the main site), the missing event warns again.
	 *
	 * @return void
	 */
	public function test_cron_on_a_sub_site_names_the_main_site_for_the_file_scan(): void {
		Functions\when( 'is_multisite' )->justReturn( true );
		Functions\when( 'get_current_blog_id' )->justReturn( 2 );
		Functions\when( 'is_main_site' )->justReturn( false );
		Functions\when( 'wp_date' )->justReturn( '2026-12-03 01:00' );
		$this->schedule( array( 'test_db_scan' => time() + DAY_IN_SECONDS ) );

		$cron = $this->cron();

		self::assertSame( array( 'ok', 'Next file scan on the main site, next database scan 2026-12-03 01:00', '-' ), array( $cron['status'], $cron['detail'], $cron['next'] ) );

		Filters\expectApplied( 'reportedip_scanner_network_owns_file_scan' )->andReturn( false );
		$cron = $this->cron();

		self::assertSame( array( 'warn', 'Not scheduled: file scan', 'Run: wp my-scanner scan schedule' ), array( $cron['status'], $cron['detail'], $cron['next'] ) );
	}

	/**
	 * A missing and an overdue scan show in one row; the next step plans the missing one first.
	 *
	 * @return void
	 */
	public function test_cron_names_missing_and_overdue_scans_together(): void {
		$this->schedule( array( 'test_db_scan' => time() - 3 * HOUR_IN_SECONDS ) );

		$cron = $this->cron();

		self::assertSame( 'warn', $cron['status'] );
		self::assertSame( 'Not scheduled: file scan; Overdue: test_db_scan (3 hours)', $cron['detail'] );
		self::assertSame( 'Run: wp my-scanner scan schedule', $cron['next'] );
	}

	/**
	 * Rows an add-on hands in through reportedip_scanner_doctor_checks follow the built-in rows in the same shape; a row
	 * without ID, with an unknown status, without a detail or with the ID of another row is dropped, an ok row has nothing
	 * to do.
	 *
	 * @return void
	 */
	public function test_add_on_rows_follow_the_built_in_rows(): void {
		$seen = array();
		Filters\expectApplied( 'reportedip_scanner_doctor_checks' )->once()->andReturnUsing(
			static function ( $rows, $prefix ) use ( &$seen ): array {
				$seen = array( $rows, $prefix );

				return array(
					array(
						'id'     => 'feed',
						'status' => 'warn',
						'detail' => 'Rule feed last updated 4 days ago',
						'next'   => 'Run: wp my-scanner feed sync',
					),
					array(
						'id'     => 'extra',
						'status' => 'ok',
						'detail' => 'Fine',
						'next'   => 'Nothing',
					),
					array(
						'id'     => 'storage',
						'status' => 'fail',
						'detail' => 'Shadows the storage row',
					),
					array(
						'id'     => 'state',
						'status' => 'critical',
						'detail' => 'Unknown status',
					),
					array(
						'id'     => 'empty',
						'status' => 'warn',
						'detail' => '',
					),
					array(
						'status' => 'warn',
						'detail' => 'No ID',
					),
					'no row',
				);
			}
		);

		$rows = Doctor::checks( $this->controller(), 'wp my-scanner' );

		self::assertSame( array( array(), 'wp my-scanner' ), $seen, 'the filter starts empty and gets the command prefix' );
		self::assertSame( array( 'php', 'storage', 'wporg', 'themes', 'cron', 'last_scan', 'verifier', 'open_findings', 'feed', 'extra' ), array_column( $rows, 'id' ) );
		$by_id = array_column( $rows, null, 'id' );
		self::assertSame(
			array(
				'id'     => 'feed',
				'status' => 'warn',
				'detail' => 'Rule feed last updated 4 days ago',
				'next'   => 'Run: wp my-scanner feed sync',
			),
			$by_id['feed']
		);
		self::assertSame( '-', $by_id['extra']['next'] );
		self::assertSame( 'ok', $by_id['storage']['status'] );
	}

	/**
	 * The row of a rule feed names how old the data is; without data or without a time it says so. The texts come from the
	 * engine catalog, so every host shows them in the language of the site.
	 *
	 * @return void
	 */
	public function test_feed_row_names_the_age_of_the_rules(): void {
		Functions\when( 'human_time_diff' )->alias( static fn( $from, $to ): string => (int) round( ( $to - $from ) / DAY_IN_SECONDS ) . ' days' );

		self::assertSame(
			array(
				'id'     => 'feed',
				'status' => 'ok',
				'detail' => 'Rule feed last updated 1 days ago',
				'next'   => '-',
			),
			Doctor::feedRow( 'ok', DAY_IN_SECONDS, true, 'Run: wp my-scanner feed sync' )
		);
		self::assertSame(
			array(
				'id'     => 'feed',
				'status' => 'warn',
				'detail' => 'Rule feed last updated 4 days ago',
				'next'   => 'Run: wp my-scanner feed sync',
			),
			Doctor::feedRow( 'warn', 4 * DAY_IN_SECONDS, true, 'Run: wp my-scanner feed sync' )
		);
		self::assertSame( 'Rule feed data is present, but no successful update is recorded', Doctor::feedRow( 'warn', null, true )['detail'] );
		self::assertSame( 'No rule feed data yet, scans wait until the first update has arrived', Doctor::feedRow( 'fail', 60, false )['detail'] );
		self::assertSame( '-', Doctor::feedRow( 'fail', null, false )['next'] );
	}

	/**
	 * Runs the cron row with the given next runs of the recurring events and the given cron array, as often as needed for
	 * the clock not to tick during the run, so a boundary of exactly one hour is tested exactly.
	 *
	 * @param callable(int): array<string, int>      $next Next run by hook, from the time of the run.
	 * @param callable(int): array<int, array<mixed>> $cron Cron array, from the time of the run.
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private function cronAt( callable $next, callable $cron ): array {
		for ( $try = 0; $try < 5; $try++ ) {
			$now = time();
			$this->schedule( $next( $now ) );
			Functions\when( '_get_cron_array' )->justReturn( $cron( $now ) );
			$row = $this->cron();
			if ( time() === $now ) {
				return $row;
			}
		}
		self::fail( 'The clock ticked during every run.' );
	}

	/**
	 * An event due exactly one hour ago is not overdue yet, one second more is.
	 *
	 * @return void
	 */
	public function test_cron_counts_exactly_one_hour_as_not_overdue(): void {
		$recurring = static fn( int $offset ): callable => static fn( int $now ): array => array(
			'test_scan'    => $now - HOUR_IN_SECONDS - $offset,
			'test_db_scan' => $now + DAY_IN_SECONDS,
		);
		$none      = static fn( int $now ): array => array();

		self::assertSame( 'ok', $this->cronAt( $recurring( 0 ), $none )['status'] );
		self::assertSame( 'warn', $this->cronAt( $recurring( 1 ), $none )['status'] );
	}

	/**
	 * The next chunk of a running scan carries the scan ID as argument; a chunk due for more than an hour means the chunk
	 * chain hangs, the row names its hook and how long it is overdue, also while both recurring scans lie in the future.
	 *
	 * @return void
	 */
	public function test_cron_warns_about_a_stalled_chunk_chain(): void {
		$future = static fn( int $now ): array => array(
			'test_scan'    => $now + DAY_IN_SECONDS,
			'test_db_scan' => $now + DAY_IN_SECONDS,
		);
		$event  = static fn( string $scan ): array => array(
			md5( serialize( array( $scan ) ) ) => array(
				'schedule' => false,
				'args'     => array( $scan ),
			),
		);

		$row = $this->cronAt(
			$future,
			static fn( int $now ): array => array(
				$now - 3 * HOUR_IN_SECONDS => array( 'test_scan_chunk' => $event( 'scan_a' ) ),
				$now - 2 * HOUR_IN_SECONDS => array( 'test_scan_chunk' => $event( 'scan_b' ) ),
				$now + 60                  => array( 'test_db_scan_chunk' => $event( 'db_scan_c' ) ),
				$now - 5 * HOUR_IN_SECONDS => array( 'other_plugin_hook' => $event( 'x' ) ),
				'version'                  => 2,
			)
		);
		self::assertSame( 'warn', $row['status'] );
		self::assertSame( 'Overdue: test_scan_chunk (3 hours)', $row['detail'] );
		self::assertStringContainsString( 'Open the site once', $row['next'] );

		foreach ( array(
			0 => 'ok',
			1 => 'warn',
		) as $offset => $status ) {
			$row = $this->cronAt(
				$future,
				static fn( int $now ): array => array(
					$now - HOUR_IN_SECONDS - $offset => array( 'test_db_scan_chunk' => $event( 'db_scan_c' ) ),
				)
			);
			self::assertSame( $status, $row['status'], 'chunk due ' . ( HOUR_IN_SECONDS + $offset ) . ' s ago' );
		}
	}

	/**
	 * A running scan whose next chunk event got lost (the cron option was overwritten) or that made no progress for more
	 * than 30 minutes warns with its chunk hook and the time since its last progress. A scan with its next chunk planned
	 * and recent progress, and a lost event within the first minutes, stay ok.
	 *
	 * @return void
	 */
	public function test_cron_warns_about_a_scan_without_next_chunk_or_progress(): void {
		$future = static fn( int $now ): array => array(
			'test_scan'    => $now + DAY_IN_SECONDS,
			'test_db_scan' => $now + DAY_IN_SECONDS,
		);
		$event  = static fn( string $scan ): array => array(
			md5( serialize( array( $scan ) ) ) => array(
				'schedule' => false,
				'args'     => array( $scan ),
			),
		);
		$state  = static function ( string $file, string $scan, int $age ): void {
			( new \ReportedIP\Scanner\Engine\Storage\ResultStore() )->write(
				$file,
				array(
					'kind'       => 'db',
					'scan_id'    => $scan,
					'phase'      => 'users',
					'updated_at' => time() - $age,
				)
			);
		};
		$none   = static fn( int $now ): array => array();

		$state( 'db-scan-state.json', 'db_scan_1', 3 * HOUR_IN_SECONDS );
		$row = $this->cronAt( $future, $none );
		self::assertSame( array( 'warn', 'Overdue: test_db_scan_chunk (3 hours)' ), array( $row['status'], $row['detail'] ), 'lost event' );

		$state( 'db-scan-state.json', 'db_scan_1', 2 * MINUTE_IN_SECONDS );
		self::assertSame( 'ok', $this->cronAt( $future, $none )['status'], 'lost event, last progress two minutes ago' );

		$state( 'db-scan-state.json', 'db_scan_1', 40 * MINUTE_IN_SECONDS );
		$row = $this->cronAt( $future, static fn( int $now ): array => array( $now + 60 => array( 'test_db_scan_chunk' => $event( 'db_scan_1' ) ) ) );
		self::assertSame( 'warn', $row['status'], 'event planned, no progress for 40 minutes' );

		$state( 'db-scan-state.json', 'db_scan_1', MINUTE_IN_SECONDS );
		self::assertSame( 'ok', $this->cronAt( $future, static fn( int $now ): array => array( $now + 60 => array( 'test_db_scan_chunk' => $event( 'db_scan_1' ) ) ) )['status'], 'running' );

		$state( 'db-scan-state.json', 'db_scan_1', 10 * MINUTE_IN_SECONDS );
		self::assertSame( 'warn', $this->cronAt( $future, static fn( int $now ): array => array( $now + 60 => array( 'test_db_scan_chunk' => $event( 'db_scan_other' ) ) ) )['status'], 'an event of another scan is no successor' );
	}

	/**
	 * With DISABLE_WP_CRON only the system cron job runs the events: the advice names it instead of opening the site.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 * @return void
	 */
	public function test_cron_advice_without_wp_cron_names_the_system_cron(): void {
		define( 'DISABLE_WP_CRON', true );

		$row = $this->cronAt(
			static fn( int $now ): array => array(
				'test_scan'    => $now - DAY_IN_SECONDS,
				'test_db_scan' => $now + DAY_IN_SECONDS,
			),
			static fn( int $now ): array => array()
		);

		self::assertSame( 'warn', $row['status'] );
		self::assertSame( 'WP-Cron is switched off on this site (DISABLE_WP_CRON). Check that the system cron job runs wp cron event run --due-now every five minutes.', $row['next'] );
	}

	/**
	 * A filter result that is no list adds no row and breaks none.
	 *
	 * @return void
	 */
	public function test_add_on_result_that_is_no_list_is_ignored(): void {
		foreach ( array( 'no list', null, 42 ) as $result ) {
			Filters\expectApplied( 'reportedip_scanner_doctor_checks' )->once()->andReturn( $result );

			self::assertSame( array( 'php', 'storage', 'wporg', 'themes', 'cron', 'last_scan', 'verifier', 'open_findings' ), array_column( Doctor::checks( $this->controller(), 'wp my-scanner' ), 'id' ) );
		}
	}

	/**
	 * The wordpress.org row names a plugin folder that holds another package than the wordpress.org plugin of its name,
	 * from the cached set alone, and warns with the command that names its differing files.
	 *
	 * @return void
	 */
	public function test_wporg_row_names_a_slug_mismatch(): void {
		Functions\when( 'wp_normalize_path' )->alias( static fn( string $path ): string => str_replace( '\\', '/', $path ) );
		Functions\when( 'wp_get_themes' )->justReturn( array() );
		Functions\when( 'get_theme_root' )->justReturn( WP_CONTENT_DIR . '/themes' );
		Functions\when( 'wp_remote_get' )->alias(
			static function (): void {
				throw new \LogicException( 'the doctor must not ask wordpress.org for checksums' );
			}
		);
		Functions\when( 'get_plugins' )->justReturn( array( 'facet-example/facet-example.php' => array( 'Version' => '1.0.1' ) ) );
		mkdir( $this->storageDir . '/checksums/plugins', 0777, true );
		file_put_contents( $this->storageDir . '/checksums/plugins/facet-example-1.0.1.json', (string) json_encode( array( 'strings.php' => array( 'md5' => md5( 's' ) ) ) ) );

		$row = array_column( Doctor::checks( new ScanController( null, null, new \ReportedIP\Scanner\Engine\Whitelist\WhitelistManager() ), 'wp my-scanner' ), null, 'id' )['wporg'];
		self::assertSame( 'warn', $row['status'] );
		self::assertSame( 'api.wordpress.org answers; not compared, another package than on wordpress.org under the same name: facet-example', $row['detail'] );
		self::assertSame( 'Make sure these plugins come from their vendor; wp my-scanner checksums verify --plugin=facet-example names their PHP files that differ from wordpress.org.', $row['next'] );
	}

	/**
	 * The theme row: without a theme provider themes are checked for findings only, with one it counts the themes with a
	 * cached set and sends nothing.
	 *
	 * @return void
	 */
	public function test_theme_row_names_the_theme_checksums(): void {
		$rows = array_column( Doctor::checks( $this->controller(), 'wp my-scanner' ), null, 'id' );
		self::assertSame( 'ok', $rows['themes']['status'] );
		self::assertSame( 'Themes are checked for findings only; theme checksums need the Business plan', $rows['themes']['detail'] );
		Filters\expectApplied( 'reportedip_scanner_theme_checksums_note' )->once()->with( $rows['themes']['detail'], 'doctor' )->andReturn( 'Themes are checked for findings.' );
		self::assertSame( 'Themes are checked for findings.', array_column( Doctor::checks( $this->controller(), 'wp my-scanner' ), null, 'id' )['themes']['detail'], 'a host words the row itself' );

		Functions\when( 'wp_get_themes' )->justReturn( array() );
		Functions\when( 'get_plugins' )->justReturn( array() );
		$manager = new \ReportedIP\Scanner\Engine\Whitelist\WhitelistManager();
		$manager->set_theme_checksums_provider(
			new class() implements \ReportedIP\Scanner\Engine\Contracts\ThemeChecksumsInterface {

				/**
				 * Never asked by the doctor.
				 *
				 * @param string $slug    Theme.
				 * @param string $version Version.
				 * @return array{status: string}
				 */
				public function themeChecksums( string $slug, string $version ): array {
					throw new \LogicException( 'the doctor must not ask' );
				}
			}
		);
		$controller = new ScanController( null, null, $manager );
		$row        = array_column( Doctor::checks( $controller, 'wp my-scanner' ), null, 'id' )['themes'];
		self::assertSame( 'ok', $row['status'] );
		self::assertStringStartsWith( 'Theme checksums on: 0 of 0 themes', $row['detail'] );
	}
}
