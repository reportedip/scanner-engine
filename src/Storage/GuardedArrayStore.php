<?php
/**
 * OPcache safe, flock serialized array storage in the GuardedJson format.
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

use ReportedIP\Scanner\Engine\Runtime;

/**
 * OPcache safe array storage in the GuardedJson format, serialized with flock.
 *
 * Shared storage for the mutable array stores of the scanner: the user file whitelist, the user database whitelist and
 * the local content fingerprints.
 *
 * Background: up to 6.5.15 these stores were PHP files (return var_export(...)) read with include. On hosts with
 * opcache.validate_timestamps=0 (common on managed hosting) include keeps serving the old compiled version, so whitelist
 * entries added in the UI stayed invisible to all following scans. In addition the unlocked read-modify-write per file
 * lost entries during bulk whitelisting (lost update through the cached include state).
 *
 * This store keeps the data in the GuardedJson format (exit guard plus JSON payload), always reads it fresh with
 * file_get_contents and serializes mutations with flock. Existing legacy files are migrated losslessly on the first
 * load.
 */
final class GuardedArrayStore {

	/**
	 * Closing PHP tag, assembled on purpose: as a literal in the source the character sequence would end the PHP mode of
	 * this file.
	 */
	private const PHP_CLOSE_TAG = '?' . '>';

	/**
	 * Absolute path of the store file.
	 *
	 * @var string
	 */
	private $file_path;

	/**
	 * Optional callback that creates and hardens the target directory before writes (wp_mkdir_p plus DirectoryGuard in the
	 * respective manager).
	 *
	 * @var callable|null
	 */
	private $ensure_directory;

	/**
	 * @param string        $file_path        Absolute path of the store file.
	 * @param callable|null $ensure_directory Called before writes.
	 */
	public function __construct( string $file_path, ?callable $ensure_directory = null ) {
		$this->file_path        = $file_path;
		$this->ensure_directory = $ensure_directory;
	}

	/**
	 * Loads the data, always fresh from disk and never through OPcache.
	 *
	 * Legacy files (var_export format up to 6.5.15) are detected, read once in an OPcache safe way and rewritten in the
	 * guarded format right away. If the rewrite fails, the legacy data is returned anyway: stored data must never be lost.
	 *
	 * @return array<mixed> Data (empty for a missing or broken file).
	 */
	public function load(): array {
		if ( ! is_file( $this->file_path ) ) {
			return array();
		}

		$raw = @file_get_contents( $this->file_path );
		if ( $raw === false || $raw === '' ) {
			return array();
		}

		$data = GuardedJson::decode( $raw );
		if ( $data !== null ) {
			return $data;
		}

		/**
		 * A guarded store must NEVER be read with include: its exit would end the running request. With a broken JSON part
		 * (aborted write) decode() fails as well, but the guard at the start of the file stays recognizable. The two cases are
		 * told apart by order, not by the mere presence of the closing PHP tag: in the guard it comes before any return, in a
		 * var_export store it can only show up later inside the payload (signature patterns do carry the character sequence).
		 */
		$tagPosition    = strpos( $raw, self::PHP_CLOSE_TAG );
		$returnPosition = strpos( $raw, 'return' );
		$guardedContent = $tagPosition !== false
			&& ( $returnPosition === false || $tagPosition < $returnPosition );

		/**
		 * Legacy detection: the var_export store starts with a PHP tag, contains a return and never closes the PHP block.
		 */
		if ( ! $guardedContent && strncmp( ltrim( $raw ), '<?php', 5 ) === 0 && strpos( $raw, 'return' ) !== false ) {
			$legacy = $this->read_legacy( $raw );
			if ( is_array( $legacy ) ) {
				/** Migrated right away; the result is irrelevant on purpose, the legacy data is returned either way. */
				$this->save( $legacy );
				return $legacy;
			}
		}

		return array();
	}

	/**
	 * Stores data atomically in the GuardedJson format.
	 *
	 * @param array<mixed> $data Data to store.
	 * @return bool Whether the data was stored.
	 */
	public function save( array $data ): bool {
		if ( $this->ensure_directory !== null ) {
			call_user_func( $this->ensure_directory );
		}

		$content = GuardedJson::encode( $data );
		if ( $content === null ) {
			$this->logFailure( 'could not encode data' );
			return false;
		}

		/**
		 * Keep the .php extension: an intermediate file like ".php.tmp-1234" would be served as plain text by the web server
		 * instead of being executed, so the guard would not apply during the write window.
		 */
		$tmp = $this->file_path . '.tmp-' . uniqid( '', true ) . '.php';

		if ( @file_put_contents( $tmp, $content ) === false ) {
			$this->logFailure( 'could not write' );
			return false;
		}

		if ( ! @rename( $tmp, $this->file_path ) ) {
			/** Windows: rename over an existing file can fail. */
			$copied = @copy( $tmp, $this->file_path );
			@unlink( $tmp );
			if ( ! $copied ) {
				$this->logFailure( 'could not write' );
				return false;
			}
		}

		/**
		 * Insurance against a still compiled legacy entry: should an include of this file exist somewhere, it must not see the
		 * old version.
		 */
		$this->invalidate_opcache( $this->file_path );

		return true;
	}

	/**
	 * Read-modify-write under flock protection.
	 *
	 * The lock is blocking (unlike the chunk lock in the ScanController): whitelist mutations from AJAX or cron are short,
	 * waiting is cheaper than a lost entry. If no lock can be taken, the mutation proceeds without one: progress before
	 * perfect serialization.
	 *
	 * @param callable(array<mixed>):array<mixed> $mutator Receives the current state and returns the new one.
	 * @return bool Whether the data was stored.
	 */
	public function mutate( callable $mutator ): bool {
		if ( $this->ensure_directory !== null ) {
			call_user_func( $this->ensure_directory );
		}

		$handle = @fopen( $this->file_path . '.lock', 'c' );
		$locked = ( $handle !== false ) && flock( $handle, LOCK_EX );

		try {
			/**
			 * load() deliberately runs INSIDE the lock, otherwise the read-modify-write would be a source of lost updates again.
			 */
			$result = $mutator( $this->load() );
			if ( ! is_array( $result ) ) {
				return false;
			}

			return $this->save( $result );
		} finally {
			if ( $locked ) {
				flock( $handle, LOCK_UN );
			}
			if ( $handle !== false ) {
				fclose( $handle );
			}
		}
	}

	/**
	 * Reads legacy var_export content in an OPcache safe way.
	 *
	 * Primary path: copy the raw content into a one-off temp file and include THAT file. No compiled OPcache entry exists
	 * for the new file name, so this also works where opcache_invalidate is blocked by disable_functions. Fallback: include
	 * the original after discarding its cache entry (when possible).
	 *
	 * @param string $raw Raw legacy file content.
	 * @return array<mixed>|null Data, or null when not readable.
	 */
	private function read_legacy( string $raw ): ?array {
		$tmp = $this->file_path . '.legacy-' . uniqid( '', true ) . '.php';

		if ( @file_put_contents( $tmp, $raw ) !== false ) {
			$data = @include $tmp;
			$this->invalidate_opcache( $tmp );
			@unlink( $tmp );
			if ( is_array( $data ) ) {
				return $data;
			}
		}

		$this->invalidate_opcache( $this->file_path );
		$data = @include $this->file_path;

		return is_array( $data ) ? $data : null;
	}

	/**
	 * Discards the OPcache entry of a file, provided the function is available and not blocked by disable_functions.
	 *
	 * @param string $path File path.
	 * @return void
	 */
	private function invalidate_opcache( string $path ): void {
		if ( function_exists( 'opcache_invalidate' ) && is_callable( 'opcache_invalidate' ) ) { // @phpstan-ignore function.alreadyNarrowedType (the host can block the function at runtime)
			@opcache_invalidate( $path, true );
		}
	}

	/**
	 * Logs a storage failure through the host, when one is registered.
	 *
	 * The store also runs in contexts without a host (for example early bootstrap or tools); a missing host must not turn
	 * a failed write into a LogicException.
	 *
	 * @param string $what What failed.
	 * @return void
	 */
	private function logFailure( string $what ): void {
		if ( ! Runtime::hasHost() ) {
			return;
		}

		Runtime::host()->log( 'Malware Scanner: GuardedArrayStore ' . $what . ': ' . $this->file_path );
	}
}
