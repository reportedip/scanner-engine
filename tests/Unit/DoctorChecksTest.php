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

		self::assertSame( array( 'php', 'storage', 'wporg', 'cron', 'last_scan', 'verifier', 'open_findings' ), array_column( $rows, 'id' ) );
		foreach ( $rows as $row ) {
			self::assertSame( array( 'id', 'status', 'detail', 'next' ), array_keys( $row ), $row['id'] );
			self::assertContains( $row['status'], array( 'ok', 'warn', 'fail' ), $row['id'] );
			self::assertNotSame( '', $row['detail'], $row['id'] );
			self::assertTrue( '-' === $row['next'] || 'ok' !== $row['status'], $row['id'] . ': an ok row has nothing to do' );
		}

		$by_id = array_column( $rows, null, 'id' );
		self::assertSame( 'Run: wp my-scanner scan run', $by_id['last_scan']['next'] );
		self::assertSame( 'Run: wp my-scanner scan schedule --frequency=weekly', $by_id['cron']['next'] );
	}
}
