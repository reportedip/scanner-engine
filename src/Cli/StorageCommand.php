<?php
/**
 * WP-CLI command group storage.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Cli
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Cli;

use ReportedIP\Scanner\Engine\Storage\StoragePaths;

/**
 * Shows where the scanner keeps its data, how much space it takes and removes old scan results.
 */
final class StorageCommand {

	/**
	 * Number of stored scans of each kind the engine keeps after a scan.
	 */
	private const DEFAULT_KEEP = 10;

	/**
	 * Folder and file name stem of the stored scan results, per kind.
	 */
	private const SCAN_FILES = array(
		'file' => array( 'scans', 'scan_' ),
		'db'   => array( 'db-scans', 'db_scan_' ),
	);

	/**
	 * Prints the storage directory of the scanner.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner storage path
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function path( array $args, array $assoc_args ): void {
		unset( $args, $assoc_args );

		Output::line( StoragePaths::baseDir() );
	}

	/**
	 * Prints the disk space of the storage directory per sub directory and in total.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - yaml
	 *   - csv
	 *   - summary
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner storage size
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function size( array $args, array $assoc_args ): void {
		unset( $args );

		$base  = StoragePaths::baseDir();
		$rows  = array();
		$total = array(
			'files' => 0,
			'bytes' => 0,
		);
		$loose = array(
			'files' => 0,
			'bytes' => 0,
		);

		foreach ( ( is_dir( $base ) ? scandir( $base ) : false ) ?: array() as $name ) {
			$path = $base . '/' . $name;
			if ( '.' === $name || '..' === $name || is_link( $path ) ) {
				continue;
			}

			if ( is_dir( $path ) ) {
				$size   = $this->measure( $path );
				$rows[] = array(
					'area'  => $name,
					'files' => $size['files'],
					'bytes' => $size['bytes'],
				);
			} else {
				$size = array(
					'files' => 1,
					'bytes' => (int) filesize( $path ),
				);
				++$loose['files'];
				$loose['bytes'] += $size['bytes'];
			}
			$total['files'] += $size['files'];
			$total['bytes'] += $size['bytes'];
		}

		if ( $loose['files'] > 0 ) {
			$rows[] = array(
				'area'  => '(top level)',
				'files' => $loose['files'],
				'bytes' => $loose['bytes'],
			);
		}
		$rows[] = array(
			'area'  => 'total',
			'files' => $total['files'],
			'bytes' => $total['bytes'],
		);

		Output::items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, array( 'area', 'files', 'bytes' ), array_column( $rows, 'bytes', 'area' ) );
	}

	/**
	 * Removes the oldest stored scan results of the file scans and of the database scans.
	 *
	 * The engine keeps the last ten of each kind after every scan, so this matters after a lower --keep or when a host
	 * stopped pruning. The newest results always stay.
	 *
	 * ## OPTIONS
	 *
	 * [--keep=<number>]
	 * : Stored scans to keep per kind, at least 1.
	 * ---
	 * default: 10
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner storage prune --keep=3
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function prune( array $args, array $assoc_args ): void {
		unset( $args );

		$keep = (string) ( $assoc_args['keep'] ?? self::DEFAULT_KEEP );
		if ( 1 !== preg_match( '/^[1-9][0-9]*$/', $keep ) ) {
			Output::refuse( '--keep must be a whole number of at least 1.' );
			return;
		}

		$removed = array();
		foreach ( self::SCAN_FILES as $kind => list( $folder, $stem ) ) {
			$removed[ $kind ] = $this->prunePattern( StoragePaths::baseDir() . '/' . $folder . '/' . $stem, (int) $keep );
		}

		Output::success( sprintf( 'Removed %d stored scans (%d file scans, %d database scans), kept the newest %s of each kind.', array_sum( $removed ), $removed['file'], $removed['db'], $keep ) );
	}

	/**
	 * Deletes all but the newest files of one kind, in the guarded and in the legacy format.
	 *
	 * @param string $prefix Path of the folder plus the file name stem.
	 * @param int    $keep   Files to keep.
	 * @return int Files removed.
	 */
	private function prunePattern( string $prefix, int $keep ): int {
		$files = array_merge( glob( $prefix . '*.php' ) ?: array(), glob( $prefix . '*.json' ) ?: array() );

		usort(
			$files,
			static function ( string $a, string $b ): int {
				return array( filemtime( $b ), $b ) <=> array( filemtime( $a ), $a );
			}
		);

		$removed = 0;
		foreach ( array_slice( $files, $keep ) as $file ) {
			if ( @unlink( $file ) ) {
				++$removed;
			}
		}

		return $removed;
	}

	/**
	 * Counts the files and bytes below a directory, without following links.
	 *
	 * @param string $dir Directory.
	 * @return array{files: int, bytes: int}
	 */
	private function measure( string $dir ): array {
		$size = array(
			'files' => 0,
			'bytes' => 0,
		);

		foreach ( scandir( $dir ) ?: array() as $name ) {
			$path = $dir . '/' . $name;
			if ( '.' === $name || '..' === $name || is_link( $path ) ) {
				continue;
			}

			if ( is_dir( $path ) ) {
				$child          = $this->measure( $path );
				$size['files'] += $child['files'];
				$size['bytes'] += $child['bytes'];
			} else {
				++$size['files'];
				$size['bytes'] += (int) filesize( $path );
			}
		}

		return $size;
	}
}
