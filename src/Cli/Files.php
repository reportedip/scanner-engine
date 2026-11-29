<?php
/**
 * File access of the scanner commands.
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

/**
 * Reads import files and writes export and report files for the commands, which print the returned reason and exit 2.
 */
final class Files {

	/**
	 * Content of a readable file, null for anything else.
	 *
	 * @param string $path File path.
	 * @return string|null
	 */
	public static function read( string $path ): ?string {
		if ( ! is_file( $path ) || ! is_readable( $path ) ) {
			return null;
		}

		$content = file_get_contents( $path );

		return false === $content ? null : $content;
	}

	/**
	 * Writes a file, refusing to replace an existing one unless forced.
	 *
	 * @param string $path     Target path.
	 * @param string $contents Content.
	 * @param bool   $force    Replace an existing file.
	 * @return string Empty on success, otherwise the reason.
	 */
	public static function write( string $path, string $contents, bool $force ): string {
		if ( file_exists( $path ) && ! $force ) {
			return sprintf( '%s already exists. --force replaces it.', $path );
		}

		if ( ! is_dir( dirname( $path ) ) ) {
			return sprintf( 'The directory %s does not exist.', dirname( $path ) );
		}

		return false === @file_put_contents( $path, $contents, LOCK_EX ) ? sprintf( '%s could not be written.', $path ) : '';
	}
}
