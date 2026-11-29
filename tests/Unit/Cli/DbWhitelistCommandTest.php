<?php
/**
 * Tests for the db-whitelist command group.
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

use ReportedIP\Scanner\Engine\Cli\DbWhitelistCommand;
use ReportedIP\Scanner\Engine\Cli\ExitCode;
use ReportedIP\Scanner\Engine\Database\DbWhitelistManager;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;
use ReportedIP\Scanner\Engine\Tests\Support\FindingsCliTestCase;

/**
 * Covers add by whitelist key, the finding hint, remove, list, import and export.
 */
final class DbWhitelistCommandTest extends FindingsCliTestCase {

	/**
	 * Runs a db-whitelist subcommand and returns the exit code.
	 *
	 * @param string               $method     list_, add, remove, import or export.
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return int
	 */
	private function execute( string $method, array $args = array(), array $assoc_args = array() ): int {
		return $this->exitCode(
			static function () use ( $method, $args, $assoc_args ): void {
				( new DbWhitelistCommand() )->$method( $args, $assoc_args );
			}
		);
	}

	/**
	 * The user database whitelist as the manager of the current storage reads it.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	private function stored(): array {
		return ( new DbWhitelistManager() )->get_whitelist();
	}

	/**
	 * Adding a key hints at the open finding it covers and stores the reason.
	 *
	 * @return void
	 */
	public function test_db_whitelist_add_reports_matching_open_finding(): void {
		$option = $this->optionFinding( 'widget_text' );
		$other  = $this->optionFinding( 'other_option', md5( 'other' ), 43 );
		$this->seedLedger( array(), array( $option, $other ) );
		$this->register( null, $this->dbResult( array( $option, $other ) ) );

		$code = $this->execute( 'add', array( 'option_42_script_tag' ), array( 'reason' => 'theme widget' ) );

		self::assertSame( ExitCode::CLEAN, $code );
		self::assertStringContainsString( '1 open finding matches this entry', $this->output() );
		self::assertSame( 'theme widget', $this->stored()['option_42_script_tag']['reason'] );
		self::assertCount( 1, $this->stored() );

		FakeWpCli::reset();
		$this->execute( 'add', array( 'cron_' . md5( 'x' ) ), array( 'reason' => 'no finding' ) );
		self::assertStringContainsString( '0 open findings match this entry', $this->output() );
	}

	/**
	 * A missing reason, a key the scanner never builds and a failed save end with exit 2.
	 *
	 * @return void
	 */
	public function test_db_whitelist_add_refusals_exit_two(): void {
		$this->register();

		$cases = array(
			'missing reason' => array( array( 'option_42_script_tag' ), array(), 'reason' ),
			'wrong key'      => array( array( 'widget_text' ), array( 'reason' => 'r' ), 'whitelist key' ),
			'no key'         => array( array(), array( 'reason' => 'r' ), 'whitelist key' ),
		);
		foreach ( $cases as $label => list( $args, $assoc, $needle ) ) {
			FakeWpCli::reset();
			self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'add', $args, $assoc ), $label );
			self::assertStringContainsString( $needle, $this->output(), $label );
		}

		self::assertSame( array(), $this->stored() );
	}

	/**
	 * Remove deletes the key and exits 2 for an unknown one.
	 *
	 * @return void
	 */
	public function test_db_whitelist_remove(): void {
		$this->register();
		$this->execute( 'add', array( 'user_7' ), array( 'reason' => 'editor' ) );

		FakeWpCli::reset();
		self::assertSame( ExitCode::CLEAN, $this->execute( 'remove', array( 'user_7' ) ) );
		self::assertSame( array(), $this->stored() );

		FakeWpCli::reset();
		self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'remove', array( 'user_7' ) ) );
		self::assertStringContainsString( 'db-whitelist list', $this->output() );
	}

	/**
	 * The list shows the category of the key, the key, the reason and the date.
	 *
	 * @return void
	 */
	public function test_db_whitelist_list_prints_the_entries(): void {
		$this->register();
		$this->execute( 'add', array( 'cron_' . md5( 'job' ) ), array( 'reason' => 'backup job' ) );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'list_' ) );

		$table = FakeWpCli::$tables[ count( FakeWpCli::$tables ) - 1 ];
		self::assertSame( array( 'kind', 'value', 'reason', 'added' ), $table['fields'] );
		self::assertSame( 'cron', $table['items'][0]['kind'] );
		self::assertSame( 'cron_' . md5( 'job' ), $table['items'][0]['value'] );
		self::assertSame( 'backup job', $table['items'][0]['reason'] );
	}

	/**
	 * Export into a file and import into an empty store gives the same keys and reasons.
	 *
	 * @return void
	 */
	public function test_db_whitelist_import_export_round_trip(): void {
		$this->register();
		$this->execute( 'add', array( 'option_42_script_tag' ), array( 'reason' => 'theme widget' ) );
		$this->execute( 'add', array( 'post_9_iframe' ), array( 'reason' => 'video embed' ) );
		$this->execute( 'add', array( 'user_7' ), array( 'reason' => 'editor' ) );
		$before = $this->stored();
		$target = $this->fixtureDir . '/db-whitelist.json';

		self::assertSame( ExitCode::CLEAN, $this->execute( 'export', array(), array( 'file' => $target ) ) );
		self::assertSame( 'db_whitelist', json_decode( (string) file_get_contents( $target ), true )['type'] );

		$this->useEmptyStorage();
		$this->register();
		self::assertSame( array(), $this->stored() );

		FakeWpCli::reset();
		self::assertSame( ExitCode::CLEAN, $this->execute( 'import', array( $target ) ) );
		self::assertStringContainsString( 'Imported 3', $this->output() );

		$after = $this->stored();
		self::assertSame( array_keys( $before ), array_keys( $after ) );
		foreach ( $before as $key => $entry ) {
			self::assertSame( $entry['reason'], $after[ $key ]['reason'], $key );
		}

		FakeWpCli::reset();
		self::assertSame( ExitCode::CLEAN, $this->execute( 'import', array( $target ) ) );
		self::assertStringContainsString( 'Imported 0, skipped 3', $this->output() );
	}

	/**
	 * Without --file the export goes to STDOUT.
	 *
	 * @return void
	 */
	public function test_db_whitelist_export_prints_json_to_stdout(): void {
		$this->register();
		$this->execute( 'add', array( 'option_42_script_tag' ), array( 'reason' => 'theme widget' ) );
		FakeWpCli::reset();

		self::assertSame( ExitCode::CLEAN, $this->execute( 'export' ) );

		$data = json_decode( $this->output(), true );
		self::assertSame( 'db_whitelist', $data['type'] );
		self::assertSame( 'option', $data['findings'][0]['type'] );
		self::assertSame( '42_script_tag', $data['findings'][0]['identifier'] );
	}

	/**
	 * Import refuses a missing file, the wrong type and an existing export target.
	 *
	 * @return void
	 */
	public function test_db_whitelist_import_and_export_refusals_exit_two(): void {
		$this->register();
		$wrongType = $this->fixtureDir . '/wrong.json';
		file_put_contents( $wrongType, '{"type":"file_whitelist","hashes":[]}' );
		$existing = $this->fixtureDir . '/existing.json';
		file_put_contents( $existing, 'keep me' );

		foreach ( array( $this->fixtureDir . '/missing.json', $wrongType ) as $path ) {
			FakeWpCli::reset();
			self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'import', array( $path ) ), $path );
		}
		self::assertStringContainsString( 'Expected "db_whitelist"', $this->output() );

		FakeWpCli::reset();
		self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'export', array(), array( 'file' => $existing ) ) );
		self::assertSame( 'keep me', file_get_contents( $existing ) );
	}

	/**
	 * A malformed entry is skipped and counted, never fatal: array type or identifier, a missing identifier, a numeric pattern.
	 *
	 * @return void
	 */
	public function test_db_whitelist_import_skips_malformed_entries(): void {
		$this->register();
		$file = $this->fixtureDir . '/mixed.json';
		file_put_contents(
			$file,
			(string) json_encode(
				array(
					'type'     => 'db_whitelist',
					'findings' => array(
						array(
							'type'       => 'option',
							'identifier' => '42_script_tag',
							'reason'     => 'theme widget',
						),
						array(
							'type'       => array( 'option' ),
							'identifier' => '43_x',
						),
						array(
							'type'       => 'option',
							'identifier' => array( '44' ),
						),
						array( 'type' => 'option' ),
						array(
							'type'       => 'option',
							'identifier' => '45_x',
							'pattern'    => 5,
						),
						'a string entry',
					),
				)
			)
		);

		self::assertSame( ExitCode::CLEAN, $this->execute( 'import', array( $file ) ) );

		self::assertStringContainsString( 'Imported 1, skipped 5', $this->output() );
		self::assertSame( array( 'option_42_script_tag' ), array_keys( $this->stored() ) );
		self::assertSame( 'theme widget', $this->stored()['option_42_script_tag']['reason'] );
	}
}
