<?php
/**
 * Tests for the storage command group.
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
use ReportedIP\Scanner\Engine\Cli\StorageCommand;
use ReportedIP\Scanner\Engine\Tests\Support\CliTestCase;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;

/**
 * Covers path, size and the pruning of stored scans.
 */
final class StorageCommandTest extends CliTestCase {

	/**
	 * Runs a storage subcommand and returns the exit code.
	 *
	 * @param string               $method     path, size or prune.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return int
	 */
	private function execute( string $method, array $assoc_args = array() ): int {
		return $this->exitCode(
			static function () use ( $method, $assoc_args ): void {
				( new StorageCommand() )->$method( array(), $assoc_args );
			}
		);
	}

	/**
	 * Creates stored scans, the newest one first: file N is N minutes older than file 1.
	 *
	 * @param string $folder Folder below the storage directory.
	 * @param string $stem   File name stem.
	 * @param int    $count  Number of files.
	 * @return void
	 */
	private function seedScans( string $folder, string $stem, int $count ): void {
		mkdir( $this->storageDir . '/' . $folder, 0777, true );
		for ( $number = 1; $number <= $count; ++$number ) {
			$file = sprintf( '%s/%s/%s%02d.%s', $this->storageDir, $folder, $stem, $number, 0 === $number % 2 ? 'json' : 'php' );
			file_put_contents( $file, str_repeat( 'x', 10 ) );
			touch( $file, time() - $number * 60 );
		}
	}

	/**
	 * Names of the stored scans left in a folder.
	 *
	 * @param string $folder Folder below the storage directory.
	 * @return array<int, string>
	 */
	private function remaining( string $folder ): array {
		$names = array_values( array_diff( (array) scandir( $this->storageDir . '/' . $folder ), array( '.', '..' ) ) );
		sort( $names );

		return $names;
	}

	/**
	 * Prune keeps the newest ten of both kinds, in both file formats, and leaves the pointer file alone.
	 *
	 * @return void
	 */
	public function test_storage_prune_keeps_latest_ten(): void {
		$this->seedScans( 'scans', 'scan_', 13 );
		$this->seedScans( 'db-scans', 'db_scan_', 11 );
		file_put_contents( $this->storageDir . '/scans/latest_scan.php', 'pointer' );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'prune' ) );

		self::assertCount( 11, $this->remaining( 'scans' ), 'ten scans and the pointer file' );
		self::assertContains( 'latest_scan.php', $this->remaining( 'scans' ) );
		self::assertContains( 'scan_10.json', $this->remaining( 'scans' ) );
		self::assertNotContains( 'scan_11.php', $this->remaining( 'scans' ), 'the oldest three are gone' );
		self::assertNotContains( 'scan_13.php', $this->remaining( 'scans' ) );
		self::assertCount( 10, $this->remaining( 'db-scans' ) );
		self::assertNotContains( 'db_scan_11.php', $this->remaining( 'db-scans' ) );
		self::assertStringContainsString( 'Removed 4 stored scans (3 file scans, 1 database scans)', $this->output() );
	}

	/**
	 * A lower --keep removes more, a value below 1 is refused before anything is deleted.
	 *
	 * @return void
	 */
	public function test_storage_prune_honours_keep_and_refuses_bad_values(): void {
		$this->seedScans( 'scans', 'scan_', 5 );

		foreach ( array( '0', 'abc', '-3', '2.5' ) as $keep ) {
			self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'prune', array( 'keep' => $keep ) ), $keep );
		}
		self::assertCount( 5, $this->remaining( 'scans' ) );

		FakeWpCli::reset();
		self::assertSame( ExitCode::CLEAN, $this->execute( 'prune', array( 'keep' => '2' ) ) );
		self::assertSame( array( 'scan_01.php', 'scan_02.json' ), $this->remaining( 'scans' ) );
	}

	/**
	 * Prune on a storage without scan folders is a no-op.
	 *
	 * @return void
	 */
	public function test_storage_prune_without_scans_removes_nothing(): void {
		self::assertSame( ExitCode::CLEAN, $this->execute( 'prune' ) );
		self::assertStringContainsString( 'Removed 0 stored scans', $this->output() );
	}

	/**
	 * Path prints the storage directory, size counts bytes per sub directory and in total.
	 *
	 * @return void
	 */
	public function test_storage_path_and_size(): void {
		$this->seedScans( 'scans', 'scan_', 3 );
		mkdir( $this->storageDir . '/state', 0777, true );
		file_put_contents( $this->storageDir . '/state/a.php', 'abcde' );
		file_put_contents( $this->storageDir . '/loose.txt', 'ab' );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'path' ) );
		self::assertSame( $this->storageDir, $this->output() );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'size' ) );

		$rows = array_column( FakeWpCli::$tables[0]['items'], null, 'area' );
		self::assertSame( array( 'files' => 3, 'bytes' => 30 ), array_intersect_key( $rows['scans'], array_flip( array( 'files', 'bytes' ) ) ) );
		self::assertSame( 5, $rows['state']['bytes'] );
		self::assertSame( 2, $rows['(top level)']['bytes'] );
		self::assertSame( 5, $rows['total']['files'] );
		self::assertSame( 37, $rows['total']['bytes'] );
	}
	/**
	 * A directory that cannot be listed counts as empty instead of being walked again as its own child.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 * @return void
	 */
	public function test_storage_size_skips_a_directory_it_cannot_list(): void {
		mkdir( $this->storageDir . '/state/locked', 0777, true );
		file_put_contents( $this->storageDir . '/state/a.php', 'abcde' );
		// phpcs:ignore Squiz.PHP.Eval.Discouraged -- scandir() fails on an unreadable directory, which a test cannot create on every system.
		eval( 'namespace ReportedIP\Scanner\Engine\Cli; function scandir( $dir ) { return str_ends_with( rtrim( $dir, "/" ), "locked" ) ? false : \scandir( $dir ); }' );

		self::assertSame( ExitCode::CLEAN, $this->execute( 'size' ) );

		$rows = array_column( FakeWpCli::$tables[0]['items'], null, 'area' );
		self::assertSame( array( 'files' => 1, 'bytes' => 5 ), array_intersect_key( $rows['state'], array_flip( array( 'files', 'bytes' ) ) ) );
	}
}
