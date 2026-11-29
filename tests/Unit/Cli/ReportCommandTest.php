<?php
/**
 * Tests for the report command.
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
use ReportedIP\Scanner\Engine\Cli\ReportCommand;
use ReportedIP\Scanner\Engine\Storage\ResultStore;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;
use ReportedIP\Scanner\Engine\Tests\Support\FindingsCliTestCase;

/**
 * Covers the three formats, the output file, the scan selection and the refusals.
 */
final class ReportCommandTest extends FindingsCliTestCase {

	/**
	 * Runs the report command and returns the exit code.
	 *
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return int
	 */
	private function execute( array $assoc_args = array() ): int {
		return $this->exitCode(
			static function () use ( $assoc_args ): void {
				( new ReportCommand() )->__invoke( array(), $assoc_args );
			}
		);
	}

	/**
	 * The HTML report of the last file scan lands in the output file.
	 *
	 * @return void
	 */
	public function test_report_writes_html_to_output_file(): void {
		$this->register( $this->fileResult( array( $this->suspiciousFile( 'wp-content/plugins/demo/evil.php' ) ) ) );
		$target = $this->fixtureDir . '/report.html';

		$code = $this->execute(
			array(
				'format' => 'html',
				'output' => $target,
			)
		);

		self::assertSame( ExitCode::CLEAN, $code );
		self::assertFileExists( $target );
		$html = (string) file_get_contents( $target );
		self::assertStringStartsWith( '<!doctype html>', $html );
		self::assertStringContainsString( 'wp-content/plugins/demo/evil.php', $html );
		self::assertStringContainsString( 'cl-malware-report', $html );
		self::assertStringContainsString( $target, $this->output() );
	}

	/**
	 * An existing output file stays untouched without --force.
	 *
	 * @return void
	 */
	public function test_report_refuses_to_overwrite_without_force(): void {
		$this->register( $this->fileResult( array() ) );
		$target = $this->fixtureDir . '/report.html';
		file_put_contents( $target, 'keep me' );

		self::assertSame( ExitCode::NOT_STARTED, $this->execute( array( 'output' => $target ) ) );
		self::assertSame( 'keep me', file_get_contents( $target ) );
		self::assertStringContainsString( '--force', $this->output() );

		FakeWpCli::reset();
		self::assertSame(
			ExitCode::CLEAN,
			$this->execute(
				array(
					'output' => $target,
					'force'  => true,
				)
			)
		);
		self::assertStringStartsWith( '<!doctype html>', (string) file_get_contents( $target ) );
	}

	/**
	 * A missing target directory ends with exit 2.
	 *
	 * @return void
	 */
	public function test_report_refuses_a_missing_target_directory(): void {
		$this->register( $this->fileResult( array() ) );

		$code = $this->execute( array( 'output' => $this->fixtureDir . '/nope/report.html' ) );

		self::assertSame( ExitCode::NOT_STARTED, $code );
		self::assertStringContainsString( 'does not exist', $this->output() );
	}

	/**
	 * The JSON report holds the stored results by scan kind.
	 *
	 * @return void
	 */
	public function test_report_json_holds_both_results(): void {
		$file   = $this->fileResult( array( $this->suspiciousFile() ) );
		$option = $this->optionFinding();
		$this->register( $file, $this->dbResult( array( $option ) ) );

		self::assertSame( ExitCode::CLEAN, $this->execute( array( 'format' => 'json' ) ) );

		$data = json_decode( $this->output(), true );
		self::assertSame( array( 'file', 'db' ), array_keys( $data ) );
		self::assertSame( $file['scan_id'], $data['file']['scan_id'] );
		self::assertSame( 'option_42_script_tag', $data['db']['categories']['options'][0]['whitelist_key'] );
	}

	/**
	 * The text report is the mail text of both scans.
	 *
	 * @return void
	 */
	public function test_report_text_holds_both_mail_texts(): void {
		$this->register(
			$this->fileResult( array( $this->suspiciousFile( 'wp-content/plugins/demo/evil.php' ) ) ),
			$this->dbResult( array( $this->optionFinding( 'widget_text' ) ) )
		);

		self::assertSame( ExitCode::CLEAN, $this->execute( array( 'format' => 'text' ) ) );

		self::assertStringContainsString( 'wp-content/plugins/demo/evil.php', $this->output() );
		self::assertStringContainsString( 'widget_text', $this->output() );
		self::assertStringContainsString( 'database security report', $this->output() );
	}

	/**
	 * --scan loads an older scan from the result store, file and database scans alike.
	 *
	 * @return void
	 */
	public function test_report_loads_a_stored_scan_by_id(): void {
		$older = $this->fileResult( array( $this->suspiciousFile( 'wp-content/plugins/old/old.php' ) ), 'scan_2026_11_01_080000_oldoldol' );
		( new ResultStore( $this->storageDir . '/scans/' ) )->write( 'scan_2026_11_01_080000_oldoldol.json', $older );
		$olderDb               = $this->dbResult( array( $this->optionFinding( 'old_option' ) ) );
		$olderDb['scan_id']    = 'db_scan_1790000000_oldoldol';
		( new ResultStore( $this->storageDir . '/db-scans/' ) )->write( 'db_scan_1790000000_oldoldol.json', $olderDb );
		$this->register( $this->fileResult( array( $this->suspiciousFile( 'wp-content/plugins/new/new.php' ) ) ) );

		self::assertSame( ExitCode::CLEAN, $this->execute( array( 'scan' => 'scan_2026_11_01_080000_oldoldol', 'format' => 'json' ) ) );
		$data = json_decode( $this->output(), true );
		self::assertSame( array( 'file' ), array_keys( $data ) );
		self::assertSame( 'wp-content/plugins/old/old.php', $data['file']['suspicious_files'][0]['file'] );

		FakeWpCli::reset();
		self::assertSame( ExitCode::CLEAN, $this->execute( array( 'scan' => 'db_scan_1790000000_oldoldol', 'format' => 'json' ) ) );
		self::assertSame( array( 'db' ), array_keys( json_decode( $this->output(), true ) ) );
	}

	/**
	 * An unknown scan id, a malformed one and an empty store end with exit 2 and a hint.
	 *
	 * @return void
	 */
	public function test_report_refusals_exit_two(): void {
		$this->register();

		$cases = array(
			'unknown scan'   => array( array( 'scan' => 'scan_2026_01_01_000000_nothing1' ), 'No stored scan' ),
			'malformed scan' => array( array( 'scan' => '../state/findings-ledger' ), 'scan ID' ),
			'no scan at all' => array( array(), 'scan run' ),
			'bad format'     => array( array( 'format' => 'pdf' ), 'html, json or text' ),
		);
		foreach ( $cases as $label => list( $assoc, $needle ) ) {
			FakeWpCli::reset();
			self::assertSame( ExitCode::NOT_STARTED, $this->execute( $assoc ), $label );
			self::assertStringContainsString( $needle, $this->output(), $label );
		}
	}
}
