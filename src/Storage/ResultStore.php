<?php
/**
 * Small JSON persistence helper for the state files of the chunk scanner.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Storage
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Storage;

/**
 * JSON file storage below a protected directory (default: StoragePaths::baseDir()/state/). Files use the guarded format
 * (GuardedJson: .php with an exit prefix) so that they cannot be fetched by URL on nginx hosts either. The directory is
 * created lazily on the first write and protected with .htaccess plus index.php, like
 * ScannerEngine::ensure_scan_directory().
 *
 * Writes atomically (temp file plus rename), reads with JSON error handling.
 */
class ResultStore {

	/**
	 * Base directory for the JSON files (with a trailing slash).
	 *
	 * @var string
	 */
	private $dir;

	/**
	 * Directory already checked or created (lazy flag).
	 *
	 * @var bool
	 */
	private $dir_ready = false;

	/**
	 * Constructor.
	 *
	 * @param string|null $dir Base directory; defaults to the state/ directory in the runtime storage.
	 */
	public function __construct( ?string $dir = null ) {
		if ( $dir === null ) {
			$dir = StoragePaths::baseDir() . '/state/';
		}

		$this->dir = rtrim( $dir, '/\\' ) . '/';
	}

	/**
	 * Reads and decodes a JSON file.
	 *
	 * @param string $filename File name (relative to the base directory).
	 * @return array<string, mixed>|null Decoded data, or null when missing or on a parse error.
	 */
	public function read( string $filename ): ?array {
		/**
		 * Guarded format first; the bare .json stays readable as a fallback for existing installations that are not migrated
		 * yet.
		 */
		foreach ( array( $this->guardedPath( $filename ), $this->dir . $filename ) as $filepath ) {
			if ( ! file_exists( $filepath ) ) {
				continue;
			}

			$raw = @file_get_contents( $filepath );
			if ( $raw === false ) {
				continue;
			}

			/**
			 * A parse error returns null: a corrupt state file must not cause a fatal error, the caller treats null as "no state".
			 */
			$data = GuardedJson::decode( $raw );
			if ( $data !== null ) {
				return $data;
			}
		}

		return null;
	}

	/**
	 * Writes data as JSON atomically (temp file plus rename).
	 *
	 * @param string               $filename File name (relative to the base directory).
	 * @param array<string, mixed> $data     Data to persist.
	 * @return bool Whether the operation succeeded.
	 */
	public function write( string $filename, array $data ): bool {
		$this->ensure_directory();

		/**
		 * GuardedJson sets JSON_INVALID_UTF8_SUBSTITUTE: match contexts of a scan can contain raw binary bytes or snippets cut
		 * inside a multibyte character. Without the flag json_encode() returns false, saveState() fails silently and every scan
		 * chunk discards its work, so the scan hangs forever on the same cursor (production stall).
		 */
		$json = GuardedJson::encode( $data );
		if ( $json === null ) {
			error_log(
				sprintf(
					'%s Malware Scanner: state file %s could not be encoded (%s)',
					\ReportedIP\Scanner\Engine\Runtime::host()->logPrefix(),
					$filename,
					json_last_error_msg()
				)
			);
			return false;
		}

		$filepath = $this->guardedPath( $filename );
		/**
		 * getmypid() makes the temp name unique per process. It can be disabled on hardened hosts, then uniqid() serves as an
		 * even more collision safe alternative.
		 */
		$unique   = function_exists( 'getmypid' ) && getmypid() !== false ? getmypid() : uniqid( '', true );
		$tmp_path = $filepath . '.tmp.' . $unique;

		if ( @file_put_contents( $tmp_path, $json ) === false ) {
			return false;
		}

		/**
		 * Atomic swap: readers see either the old or the new state, never a half written file. On Windows rename() over an
		 * existing file can fail, then the old file is removed and the rename is tried again.
		 */
		if ( ! @rename( $tmp_path, $filepath ) ) {
			@unlink( $filepath );
			if ( ! @rename( $tmp_path, $filepath ) ) {
				@unlink( $tmp_path );
				return false;
			}
		}

		/** Remove the unguarded predecessor: on nginx hosts it would stay retrievable by URL for good. */
		$legacy = $this->dir . $filename;
		if ( $legacy !== $filepath && file_exists( $legacy ) ) {
			@unlink( $legacy );
		}

		return true;
	}

	/**
	 * Deletes a file (a missing file is not an error).
	 *
	 * @param string $filename File name (relative to the base directory).
	 * @return void
	 */
	public function delete( string $filename ): void {
		/** Remove both formats: the guarded file and a possibly remaining unguarded predecessor. */
		foreach ( array( $this->guardedPath( $filename ), $this->dir . $filename ) as $filepath ) {
			if ( file_exists( $filepath ) ) {
				@unlink( $filepath );
			}
		}
	}

	/**
	 * Returns the absolute path of the guarded store (.php with an exit guard).
	 *
	 * @param string $filename File name (relative to the base directory).
	 * @return string
	 */
	private function guardedPath( string $filename ): string {
		return $this->dir . GuardedJson::guardedName( $filename );
	}

	/**
	 * Returns the base directory (with a trailing slash).
	 *
	 * @return string
	 */
	public function get_dir(): string {
		return $this->dir;
	}

	/**
	 * Returns the absolute path of a lock or helper file in the base directory (the directory is ensured first). Basis for
	 * the flock based process locks of the chunk scanner, file based on purpose because the Redis object cache does not
	 * reliably release transient locks across requests.
	 *
	 * @param string $filename File name (relative to the base directory).
	 * @return string Absolute path.
	 */
	public function lock_file_path( string $filename ): string {
		$this->ensure_directory();

		return $this->dir . $filename;
	}

	/**
	 * Creates the directory lazily and protects it against direct HTTP access, like
	 * ScannerEngine::ensure_scan_directory().
	 *
	 * @return void
	 */
	private function ensure_directory(): void {
		if ( $this->dir_ready ) {
			return;
		}
		$this->dir_ready = true;

		if ( ! file_exists( $this->dir ) ) {
			wp_mkdir_p( $this->dir );
		}

		DirectoryGuard::protect( $this->dir );

		/**
		 * Upgrade existing data once: the guard otherwise protects only newly written files, while old reports stay retrievable.
		 */
		LegacyJsonMigrator::runOnce();
	}
}
