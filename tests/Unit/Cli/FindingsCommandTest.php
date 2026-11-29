<?php
/**
 * Tests for the findings command group.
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

use ReportedIP\Scanner\Engine\Cli\ExitCode;
use ReportedIP\Scanner\Engine\Cli\FindingsCommand;
use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;
use ReportedIP\Scanner\Engine\Tests\Support\FakeVerdictProvider;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;
use ReportedIP\Scanner\Engine\Tests\Support\FindingsCliTestCase;

/**
 * Covers the ledger filters, the detail view and the status changes.
 */
final class FindingsCommandTest extends FindingsCliTestCase {

	/**
	 * Runs a findings subcommand and returns the exit code.
	 *
	 * @param string               $method     list_, show, resolve or reopen.
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return int
	 */
	private function execute( string $method, array $args = array(), array $assoc_args = array() ): int {
		return $this->exitCode(
			static function () use ( $method, $args, $assoc_args ): void {
				( new FindingsCommand() )->$method( $args, $assoc_args );
			}
		);
	}

	/**
	 * Ids of the rows of the last printed table.
	 *
	 * @return array<int, string>
	 */
	private function listedIds(): array {
		$tables = FakeWpCli::$tables;
		$table  = end( $tables );

		return false === $table ? array() : array_column( $table['items'], 'id' );
	}

	/**
	 * The list narrows down by status and by severity.
	 *
	 * @return void
	 */
	public function test_list_filters_by_status_and_severity(): void {
		$high     = $this->suspiciousFile( 'wp-content/plugins/a/high.php', md5( 'a' ), 'high' );
		$medium   = $this->suspiciousFile( 'wp-content/plugins/b/medium.php', md5( 'b' ), 'medium' );
		$critical = $this->suspiciousFile( 'wp-content/plugins/c/critical.php', md5( 'c' ), 'critical' );
		$ledger   = $this->seedLedger( array( $high, $medium, $critical ) );
		$ledger->markResolved( $this->fileId( $critical ) );
		$this->register( $this->fileResult( array( $high, $medium ) ) );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'list_', array(), array( 'status' => 'open' ) ) );
		$ids = $this->listedIds();
		sort( $ids );
		$expected = array( $this->fileId( $high ), $this->fileId( $medium ) );
		sort( $expected );
		self::assertSame( $expected, $ids );

		$this->execute( 'list_', array(), array( 'status' => 'resolved' ) );
		self::assertSame( array( $this->fileId( $critical ) ), $this->listedIds() );

		$this->execute( 'list_', array(), array( 'severity' => 'high' ) );
		self::assertSame( array( $this->fileId( $high ) ), $this->listedIds() );

		$this->execute(
			'list_',
			array(),
			array(
				'status'   => 'open',
				'severity' => 'medium',
			)
		);
		self::assertSame( array( $this->fileId( $medium ) ), $this->listedIds() );

		$table = FakeWpCli::$tables[ count( FakeWpCli::$tables ) - 1 ];
		$row   = $table['items'][0];
		self::assertSame( 'medium', $row['severity'] );
		self::assertSame( 'file', $row['type'] );
		self::assertSame( 'wp-content/plugins/b/medium.php', $row['path_or_identifier'] );
		self::assertSame( 'open', $row['status'] );
		self::assertSame( array( 'id', 'severity', 'type', 'path_or_identifier', 'status', 'first_seen', 'last_seen' ), $table['fields'] );
	}

	/**
	 * Type and date filters, the sort order and the porcelain output.
	 *
	 * @return void
	 */
	public function test_list_filters_by_type_and_since_and_sorts_by_severity(): void {
		$file   = $this->suspiciousFile( 'wp-content/plugins/a/low.php', md5( 'a' ), 'low' );
		$option = $this->optionFinding( 'widget_text' );
		$this->seedLedger( array( $file ), array( $option ) );
		$this->register( $this->fileResult( array( $file ) ), $this->dbResult( array( $option ) ) );

		$this->execute( 'list_', array(), array( 'type' => 'db' ) );
		self::assertSame( array( FindingsLedger::dbFingerprint( $option['content_fingerprint'] ) ), $this->listedIds() );

		$this->execute( 'list_' );
		self::assertSame(
			array( FindingsLedger::dbFingerprint( $option['content_fingerprint'] ), $this->fileId( $file ) ),
			$this->listedIds(),
			'high before low'
		);

		FakeWpCli::reset();
		$this->execute( 'list_', array(), array( 'since' => gmdate( 'Y-m-d' ) ) );
		self::assertCount( 2, $this->listedIds() );

		FakeWpCli::reset();
		$this->execute( 'list_', array(), array( 'since' => gmdate( 'Y-m-d', time() + 2 * 86400 ) ) );
		self::assertSame( array(), FakeWpCli::$tables );
		self::assertStringContainsString( 'No findings', $this->output() );

		FakeWpCli::reset();
		$this->execute( 'list_', array(), array( 'porcelain' => true ) );
		self::assertSame( array(), FakeWpCli::$tables );
		self::assertSame( FindingsLedger::dbFingerprint( $option['content_fingerprint'] ) . "\n" . $this->fileId( $file ), $this->output() );
	}

	/**
	 * A date that is no date ends with exit 2 and names the format.
	 *
	 * @return void
	 */
	public function test_list_rejects_an_invalid_since_date(): void {
		$this->register();

		$code = $this->execute( 'list_', array(), array( 'since' => '28.11.2026' ) );

		self::assertSame( ExitCode::NOT_STARTED, $code );
		self::assertStringContainsString( 'YYYY-MM-DD', $this->output() );
	}

	/**
	 * Show prints path, line, signatures, hash, verdict and the note of the central service, found by id and by hash.
	 *
	 * @return void
	 */
	public function test_show_prints_path_signatures_and_verdict(): void {
		$file = $this->suspiciousFile( 'wp-content/uploads/shell.php', md5( 'shell' ), 'critical' );
		$this->seedLedger( array( $file ) );
		$this->register(
			$this->fileResult( array( $file ) ),
			null,
			new FakeVerdictProvider(
				array( md5( 'shell' ) => 'rejected' ),
				array(
					md5( 'shell' ) => array(
						'customer_note' => 'This is a web shell, remove it.',
						'source'        => 'central-review',
					),
				)
			)
		);

		self::assertSame( ExitCode::CLEAN, $this->execute( 'show', array( $this->fileId( $file ) ) ) );
		$output = $this->output();
		self::assertStringContainsString( 'path_or_identifier: wp-content/uploads/shell.php', $output );
		self::assertStringContainsString( 'line: 7', $output );
		self::assertStringContainsString( 'signatures: eval_base64', $output );
		self::assertStringContainsString( 'severity: critical', $output );
		self::assertStringContainsString( 'status: open', $output );
		self::assertStringContainsString( 'hash: ' . md5( 'shell' ), $output );
		self::assertStringContainsString( 'verdict: rejected', $output );
		self::assertStringContainsString( 'customer_note: This is a web shell, remove it.', $output );
		self::assertStringContainsString( 'source: central-review', $output );

		FakeWpCli::reset();
		self::assertSame( ExitCode::CLEAN, $this->execute( 'show', array( md5( 'shell' ) ) ) );
		self::assertSame( $output, $this->output(), 'the file hash finds the same finding' );
	}

	/**
	 * A database finding shows its whitelist key, which db-whitelist add takes.
	 *
	 * @return void
	 */
	public function test_show_prints_the_whitelist_key_of_a_database_finding(): void {
		$option = $this->optionFinding( 'widget_text' );
		$this->seedLedger( array(), array( $option ) );
		$this->register( null, $this->dbResult( array( $option ) ) );

		$code = $this->execute( 'show', array( FindingsLedger::dbFingerprint( $option['content_fingerprint'] ) ) );

		self::assertSame( ExitCode::CLEAN, $code );
		self::assertStringContainsString( 'path_or_identifier: option:widget_text', $this->output() );
		self::assertStringContainsString( 'signatures: script_tag', $this->output() );
		self::assertStringContainsString( 'whitelist_key: option_42_script_tag', $this->output() );
	}

	/**
	 * An unknown id or hash ends with exit 2 and names the command that lists the ids.
	 *
	 * @return void
	 */
	public function test_show_exits_two_for_an_unknown_finding(): void {
		$this->register();

		foreach ( array( 'file:' . md5( 'x' ), md5( 'unknown' ) ) as $needle ) {
			FakeWpCli::reset();
			self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'show', array( $needle ) ) );
			self::assertStringContainsString( 'wp scanner-test findings list', $this->output() );
		}
	}

	/**
	 * Resolve and reopen change the ledger status and print it.
	 *
	 * @return void
	 */
	public function test_resolve_and_reopen_round_trip(): void {
		$file = $this->suspiciousFile();
		$this->seedLedger( array( $file ) );
		$this->register( $this->fileResult( array( $file ) ) );
		$id = $this->fileId( $file );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'resolve', array( $id ) ) );
		self::assertStringContainsString( 'now resolved', $this->output() );
		self::assertSame( array(), ( new FindingsLedger() )->getOpenEntries() );
		self::assertSame( 'resolved', ( new FindingsLedger() )->getEntries()[ $id ]['status'] );
		self::assertGreaterThan( 0, ( new FindingsLedger() )->getEntries()[ $id ]['resolved_at'] );
		self::assertArrayHasKey( $id, ( new FindingsLedger() )->getResolvedThisWeek() );

		FakeWpCli::reset();
		self::assertSame( ExitCode::CLEAN, $this->execute( 'reopen', array( $id ) ) );
		self::assertStringContainsString( 'now open', $this->output() );
		self::assertArrayHasKey( $id, ( new FindingsLedger() )->getOpenEntries() );
		self::assertSame( 0, ( new FindingsLedger() )->getEntries()[ $id ]['resolved_at'] );
	}

	/**
	 * An unknown id ends with exit 2 and the ledger stays as it was.
	 *
	 * @return void
	 */
	public function test_resolve_and_reopen_exit_two_for_an_unknown_id(): void {
		$this->register();

		foreach ( array( 'resolve', 'reopen' ) as $method ) {
			FakeWpCli::reset();
			self::assertSame( ExitCode::NOT_STARTED, $this->execute( $method, array( 'file:' . md5( 'nope' ) ) ), $method );
			self::assertStringContainsString( 'No finding with id', $this->output() );
		}
		self::assertSame( array(), ( new FindingsLedger() )->getEntries() );
	}
}
