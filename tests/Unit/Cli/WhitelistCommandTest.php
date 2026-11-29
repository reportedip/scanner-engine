<?php
/**
 * Tests for the whitelist command group.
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
use ReportedIP\Scanner\Engine\Cli\WhitelistCommand;
use ReportedIP\Scanner\Engine\Tests\Support\FakeVerdictProvider;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;
use ReportedIP\Scanner\Engine\Tests\Support\FindingsCliTestCase;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * Covers add by path and by hash, the finding hint, remove, list, import and export.
 */
final class WhitelistCommandTest extends FindingsCliTestCase {

	/**
	 * Runs a whitelist subcommand and returns the exit code.
	 *
	 * @param string               $method     list_, add, remove, import or export.
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return int
	 */
	private function execute( string $method, array $args = array(), array $assoc_args = array() ): int {
		return $this->exitCode(
			static function () use ( $method, $args, $assoc_args ): void {
				( new WhitelistCommand() )->$method( $args, $assoc_args );
			}
		);
	}

	/**
	 * The user whitelist as the manager of the current storage reads it.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	private function stored(): array {
		return ( new WhitelistManager() )->get_user_whitelist();
	}

	/**
	 * Adding a path hints at the open finding at that path (the ledger alone is enough) and stores hash, relative path and
	 * reason.
	 *
	 * @return void
	 */
	public function test_whitelist_add_reports_matching_open_finding(): void {
		$relative = 'wp-content/plugins/cli-demo/evil.php';
		$hash     = $this->createFile( $relative, '<?php echo 1;' );
		$this->seedLedger( array( $this->suspiciousFile( $relative, md5( 'content of the earlier scan' ) ) ) );
		$this->register();

		$code = $this->execute( 'add', array( $relative ), array( 'reason' => 'vendor code' ) );

		self::assertSame( ExitCode::CLEAN, $code );
		self::assertStringContainsString( '1 open finding matches this entry', $this->output() );
		self::assertSame(
			array(
				'path'   => $relative,
				'reason' => 'vendor code',
			),
			array_intersect_key( $this->stored()[ $hash ], array_flip( array( 'path', 'reason' ) ) )
		);
		self::assertCount( 1, $this->stored() );
	}

	/**
	 * Without a matching finding the command still prints the count.
	 *
	 * @return void
	 */
	public function test_whitelist_add_reports_zero_matches(): void {
		$relative = 'wp-content/plugins/cli-demo/clean.php';
		$hash     = $this->createFile( $relative, '<?php echo 2;' );
		$this->register();

		self::assertSame( ExitCode::CLEAN, $this->execute( 'add', array( ABSPATH . $relative ), array( 'reason' => 'vendor code' ) ) );

		self::assertStringContainsString( '0 open findings match this entry', $this->output() );
		self::assertSame( $relative, $this->stored()[ $hash ]['path'], 'an absolute path inside ABSPATH is stored relative' );
	}

	/**
	 * A hash needs no file, takes the path from the stored result and counts the findings with that hash.
	 *
	 * @return void
	 */
	public function test_whitelist_add_by_hash_without_a_file(): void {
		$file = $this->suspiciousFile( 'wp-content/plugins/gone/evil.php', md5( 'gone' ) );
		$this->seedLedger( array( $file ) );
		$this->register( $this->fileResult( array( $file ) ) );

		$code = $this->execute( 'add', array( strtoupper( md5( 'gone' ) ) ), array( 'reason' => 'checked by hand' ) );

		self::assertSame( ExitCode::CLEAN, $code );
		self::assertStringContainsString( '1 open finding matches this entry', $this->output() );
		self::assertSame( 'wp-content/plugins/gone/evil.php', $this->stored()[ md5( 'gone' ) ]['path'] );
	}

	/**
	 * A missing reason, a missing file, a path outside ABSPATH and confirmed malware (by path and by hash) all end with exit 2 and store nothing.
	 *
	 * @return void
	 */
	public function test_whitelist_add_refusals_exit_two(): void {
		$relative = 'wp-content/plugins/cli-demo/known.php';
		$hash     = $this->createFile( $relative, '<?php echo 3;' );
		$this->createFile( '../outside-cli.php', '<?php echo 4;' );
		$this->register( null, null, new FakeVerdictProvider( array( $hash => 'rejected' ) ) );

		$cases = array(
			'missing reason'            => array( array( $relative ), array(), 'reason' ),
			'missing file'              => array( array( 'wp-content/nope.php' ), array( 'reason' => 'r' ), 'does not exist' ),
			'outside ABSPATH'           => array( array( '../outside-cli.php' ), array( 'reason' => 'r' ), 'outside' ),
			'confirmed malware by path' => array( array( $relative ), array( 'reason' => 'r' ), 'malware' ),
			'confirmed malware by hash' => array( array( $hash ), array( 'reason' => 'r' ), 'malware' ),
			'no target'                 => array( array(), array( 'reason' => 'r' ), 'path or a hash' ),
		);
		foreach ( $cases as $label => list( $args, $assoc, $needle ) ) {
			FakeWpCli::reset();
			self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'add', $args, $assoc ), $label );
			self::assertStringContainsString( $needle, $this->output(), $label );
		}

		self::assertSame( array(), $this->stored() );
	}

	/**
	 * Remove takes a hash or a path and exits 2 for an entry that does not exist.
	 *
	 * @return void
	 */
	public function test_whitelist_remove_by_hash_and_path(): void {
		$relative = 'wp-content/plugins/cli-demo/remove.php';
		$hash     = $this->createFile( $relative, '<?php echo 4;' );
		$this->register();
		$this->execute( 'add', array( $relative ), array( 'reason' => 'r' ) );
		$this->execute( 'add', array( md5( 'other' ) ), array( 'reason' => 'r' ) );
		self::assertCount( 2, $this->stored() );

		FakeWpCli::reset();
		self::assertSame( ExitCode::CLEAN, $this->execute( 'remove', array( $relative ) ) );
		self::assertArrayNotHasKey( $hash, $this->stored() );
		self::assertStringContainsString( 'Removed 1', $this->output() );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'remove', array( md5( 'other' ) ) ) );
		self::assertSame( array(), $this->stored() );

		FakeWpCli::reset();
		self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'remove', array( $relative ) ) );
		self::assertStringContainsString( 'whitelist list', $this->output() );
	}

	/**
	 * The list shows hash, path, reason and date of every entry.
	 *
	 * @return void
	 */
	public function test_whitelist_list_prints_the_entries(): void {
		$this->register( $this->fileResult( array( $this->suspiciousFile( 'wp-content/plugins/x/a.php', md5( 'listed' ) ) ) ) );
		$this->execute( 'add', array( md5( 'listed' ) ), array( 'reason' => 'for the list' ) );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'list_' ) );

		$table = FakeWpCli::$tables[ count( FakeWpCli::$tables ) - 1 ];
		self::assertSame( array( 'kind', 'value', 'path', 'reason', 'added' ), $table['fields'] );
		self::assertSame( 'file', $table['items'][0]['kind'] );
		self::assertSame( md5( 'listed' ), $table['items'][0]['value'] );
		self::assertSame( 'wp-content/plugins/x/a.php', $table['items'][0]['path'] );
		self::assertSame( 'for the list', $table['items'][0]['reason'] );
	}

	/**
	 * Export into a file and import into an empty store gives the same entries.
	 *
	 * @return void
	 */
	public function test_whitelist_import_export_round_trip(): void {
		$relative = 'wp-content/plugins/cli-demo/export.php';
		$hash     = $this->createFile( $relative, '<?php echo 5;' );
		$this->register();
		$this->execute( 'add', array( $relative ), array( 'reason' => 'vendor code' ) );
		$this->execute( 'add', array( md5( 'second' ) ), array( 'reason' => 'by hash' ) );
		$before = $this->stored();
		$target = $this->fixtureDir . '/whitelist.json';

		self::assertSame( ExitCode::CLEAN, $this->execute( 'export', array(), array( 'file' => $target ) ) );
		self::assertFileExists( $target );
		self::assertSame( 'file_whitelist', json_decode( (string) file_get_contents( $target ), true )['type'] );

		$this->useEmptyStorage();
		$this->register();
		self::assertSame( array(), $this->stored() );

		FakeWpCli::reset();
		self::assertSame( ExitCode::CLEAN, $this->execute( 'import', array( $target ) ) );
		self::assertStringContainsString( 'Imported 2', $this->output() );

		$after = $this->stored();
		self::assertSame( array_keys( $before ), array_keys( $after ) );
		foreach ( $before as $key => $entry ) {
			self::assertSame( $entry['path'], $after[ $key ]['path'] );
			self::assertSame( $entry['reason'], $after[ $key ]['reason'] );
		}
		self::assertArrayHasKey( $hash, $after );

		FakeWpCli::reset();
		self::assertSame( ExitCode::CLEAN, $this->execute( 'import', array( $target ) ) );
		self::assertStringContainsString( 'Imported 0, skipped 2', $this->output() );
	}

	/**
	 * Without --file the export goes to STDOUT.
	 *
	 * @return void
	 */
	public function test_whitelist_export_prints_json_to_stdout(): void {
		$this->register();
		$this->execute( 'add', array( md5( 'stdout' ) ), array( 'reason' => 'r' ) );
		FakeWpCli::reset();

		self::assertSame( ExitCode::CLEAN, $this->execute( 'export' ) );

		$data = json_decode( $this->output(), true );
		self::assertSame( 'file_whitelist', $data['type'] );
		self::assertSame( md5( 'stdout' ), $data['hashes'][0]['hash'] );
	}

	/**
	 * Import and export refuse bad input and an existing target.
	 *
	 * @return void
	 */
	public function test_whitelist_import_and_export_refusals_exit_two(): void {
		$this->register();
		$wrongType = $this->fixtureDir . '/wrong.json';
		file_put_contents( $wrongType, '{"type":"db_whitelist","findings":[]}' );
		$broken = $this->fixtureDir . '/broken.json';
		file_put_contents( $broken, '{nope' );
		$existing = $this->fixtureDir . '/existing.json';
		file_put_contents( $existing, 'keep me' );

		foreach ( array( $this->fixtureDir . '/missing.json', $wrongType, $broken ) as $path ) {
			FakeWpCli::reset();
			self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'import', array( $path ) ), $path );
		}
		self::assertStringContainsString( 'Invalid JSON', $this->output() );

		FakeWpCli::reset();
		self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'export', array(), array( 'file' => $existing ) ) );
		self::assertStringContainsString( '--force', $this->output() );
		self::assertSame( 'keep me', file_get_contents( $existing ) );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'export', array(), array( 'file' => $existing, 'force' => true ) ) );
		self::assertSame( 'file_whitelist', json_decode( (string) file_get_contents( $existing ), true )['type'] );
	}

	/**
	 * A malformed entry is skipped and counted, never fatal: an array or non hex hash, a hash with a trailing newline, a missing path.
	 *
	 * @return void
	 */
	public function test_whitelist_import_skips_malformed_entries(): void {
		$this->register();
		$file = $this->fixtureDir . '/mixed.json';
		file_put_contents(
			$file,
			(string) json_encode(
				array(
					'type'   => 'file_whitelist',
					'hashes' => array(
						array(
							'hash'   => strtoupper( md5( 'valid' ) ),
							'path'   => 'wp-content/plugins/x/valid.php',
							'reason' => 'ok',
						),
						array(
							'hash' => array( 'x' ),
							'path' => 'wp-content/plugins/x/array.php',
						),
						array( 'hash' => md5( 'no path' ) ),
						array(
							'hash' => 'not-a-hash',
							'path' => 'wp-content/plugins/x/junk.php',
						),
						array(
							'hash' => md5( 'newline' ) . "\n",
							'path' => 'wp-content/plugins/x/newline.php',
						),
						'a string entry',
					),
				)
			)
		);

		self::assertSame( ExitCode::CLEAN, $this->execute( 'import', array( $file ) ) );

		self::assertStringContainsString( 'Imported 1, skipped 5', $this->output() );
		self::assertSame( array( md5( 'valid' ) ), array_keys( $this->stored() ), 'the hash is stored in lower case' );
		self::assertSame( 'ok', $this->stored()[ md5( 'valid' ) ]['reason'] );
	}
}
