<?php
/**
 * WP-CLI command group whitelist.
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

use ReportedIP\Scanner\Engine\Findings\StoredFindings;
use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;

/**
 * Manages the user whitelist of the file scanner: approved file contents, kept by MD5 hash.
 */
final class WhitelistCommand {

	/**
	 * Columns of the whitelist table.
	 */
	private const LIST_FIELDS = array( 'kind', 'value', 'path', 'reason', 'added' );

	/**
	 * Message for a failure code that FAILURES does not know.
	 */
	private const FALLBACK = 'The entry could not be added.';

	/**
	 * Why WhitelistManager refused an entry, by failure code.
	 */
	private const FAILURES = array(
		'not_found'     => 'The file does not exist.',
		'hash_failed'   => 'The checksum of the file could not be calculated.',
		'invalid_hash'  => 'That is no MD5 hash.',
		'known_malware' => 'The central service confirmed this content as malware, a local approval is not possible.',
		'save_failed'   => 'The whitelist could not be saved, check that the storage directory is writable.',
	);

	/**
	 * Lists the approved file contents.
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
	 *     wp reportedip-scanner whitelist list
	 *
	 * @subcommand list
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function list_( array $args, array $assoc_args ): void {
		$rows = array();
		foreach ( Context::whitelist()->get_user_whitelist() as $hash => $entry ) {
			$rows[] = array(
				'kind'   => 'file',
				'value'  => (string) $hash,
				'path'   => (string) ( $entry['path'] ?? '' ),
				'reason' => (string) ( $entry['reason'] ?? '' ),
				'added'  => (string) ( $entry['added'] ?? '' ),
			);
		}

		$format = (string) ( $assoc_args['format'] ?? 'table' );
		if ( array() === $rows && 'table' === $format ) {
			Output::success( 'The whitelist is empty.' );
			return;
		}

		Output::items( $format, $rows, self::LIST_FIELDS, array( 'entries' => count( $rows ) ) );
	}

	/**
	 * Approves a file by its content, so the scanner stops reporting it.
	 *
	 * The entry is the MD5 hash of the content: a changed file is reported again. Content that the central service confirmed
	 * as malware cannot be approved. The output says how many open findings the entry covers; the next scan resolves them.
	 *
	 * ## OPTIONS
	 *
	 * <path|hash>
	 * : File path relative to the WordPress root, an absolute path inside it, or the MD5 hash of a file.
	 *
	 * --reason=<text>
	 * : Why the file is safe. Required, so the entry can be audited later.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner whitelist add wp-content/plugins/demo/vendor.php --reason="vendor code"
	 *     wp reportedip-scanner whitelist add 3f2c0d9a41b7e55a8c61d2e90b7a4f13 --reason="checked by hand"
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function add( array $args, array $assoc_args ): void {
		$target = trim( (string) ( $args[0] ?? '' ) );
		$reason = trim( (string) ( $assoc_args['reason'] ?? '' ) );
		if ( '' === $target ) {
			Output::refuse( sprintf( 'Name the path or a hash of the file: `%s whitelist add <path|hash> --reason=<text>`.', $this->wp() ) );
			return;
		}
		if ( '' === $reason ) {
			Output::refuse( '--reason is required, say why the file is safe.' );
			return;
		}

		list( $hash, $path, $failure ) = $this->isHash( $target ) ? $this->approveHash( strtolower( $target ), $reason ) : $this->approveFile( $target, $reason );
		if ( '' !== $failure ) {
			Output::refuse( $failure );
			return;
		}

		Output::success( sprintf( 'Added %s to the whitelist. The next scan resolves the findings it covers.', '' === $path ? $hash : $path . ' (' . $hash . ')' ) );

		$count = $this->openMatches( $hash, $path );
		Output::line( 1 === $count ? '1 open finding matches this entry' : sprintf( '%d open findings match this entry', $count ) );
	}

	/**
	 * Removes approved content from the whitelist, by hash or by path.
	 *
	 * A path removes every entry stored for it. A scan reports the file again when it is still flagged.
	 *
	 * ## OPTIONS
	 *
	 * <path|hash>
	 * : File path as shown by `whitelist list`, or the MD5 hash.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner whitelist remove wp-content/plugins/demo/vendor.php
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function remove( array $args, array $assoc_args ): void {
		unset( $assoc_args );

		$target  = trim( (string) ( $args[0] ?? '' ) );
		$byHash  = $this->isHash( $target ) ? strtolower( $target ) : '';
		$path    = '' === $byHash ? $this->relative( $target ) : '';
		$manager = Context::whitelist();

		$removed = 0;
		foreach ( $manager->get_user_whitelist() as $hash => $entry ) {
			if ( ( (string) $hash === $byHash || ( '' !== $path && ( $entry['path'] ?? '' ) === $path ) ) && $manager->remove_from_whitelist( (string) $hash ) ) {
				++$removed;
			}
		}

		if ( 0 === $removed ) {
			Output::refuse( sprintf( 'No whitelist entry for "%s". `%s whitelist list` shows the entries.', $target, $this->wp() ) );
			return;
		}

		Output::success( sprintf( 'Removed %d whitelist %s for %s.', $removed, 1 === $removed ? 'entry' : 'entries', $target ) );
	}

	/**
	 * Imports a whitelist file written by `whitelist export` or by the former dashboard widget.
	 *
	 * Entries that are already approved, lack a hash or path, carry a path longer than 1024 characters or content the
	 * central service confirmed as malware are skipped; reasons are sanitised and cut to 200 characters.
	 *
	 * ## OPTIONS
	 *
	 * <file>
	 * : JSON file with "type": "file_whitelist".
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner whitelist import whitelist.json
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function import( array $args, array $assoc_args ): void {
		unset( $assoc_args );

		$file = trim( (string) ( $args[0] ?? '' ) );
		$json = Files::read( $file );
		if ( null === $json ) {
			Output::refuse( sprintf( '%s is not a readable file.', $file ) );
			return;
		}

		$result = Context::whitelist()->import_whitelist_json( $json );
		if ( empty( $result['success'] ) ) {
			Output::refuse( implode( ' ', (array) $result['errors'] ) );
			return;
		}

		Output::success( sprintf( 'Imported %d, skipped %d (already approved, incomplete or refused).', (int) $result['imported'], (int) $result['skipped'] ) );
	}

	/**
	 * Exports the whitelist as JSON, to STDOUT or into a file.
	 *
	 * ## OPTIONS
	 *
	 * [--file=<path>]
	 * : Write the export into this file instead of STDOUT.
	 *
	 * [--force]
	 * : Replace the file when it exists.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner whitelist export --file=whitelist.json
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function export( array $args, array $assoc_args ): void {
		unset( $args );

		$manager = Context::whitelist();
		$json    = (string) $manager->export_whitelist_json();
		$file    = (string) ( $assoc_args['file'] ?? '' );
		if ( '' === $file ) {
			Output::line( $json );
			return;
		}

		$failure = Files::write( $file, $json, ! empty( $assoc_args['force'] ) );
		if ( '' !== $failure ) {
			Output::refuse( $failure );
			return;
		}

		Output::success( sprintf( 'Exported %d entries to %s.', count( $manager->get_user_whitelist() ), $file ) );
	}

	/**
	 * Approves a hash. The path comes from the stored scan result when it holds a file with this hash.
	 *
	 * @param string $hash   Lower case MD5 hash.
	 * @param string $reason Reason.
	 * @return array{0: string, 1: string, 2: string} Hash, path relative to ABSPATH, failure message (empty on success).
	 */
	private function approveHash( string $hash, string $reason ): array {
		$path = '';
		foreach ( StoredFindings::all( Context::controller() ) as $row ) {
			if ( FindingsLedger::KIND_FILE === $row['kind'] && strtolower( (string) ( $row['finding']['hash'] ?? '' ) ) === $hash ) {
				$path = (string) ( $row['finding']['file'] ?? '' );
				break;
			}
		}

		$code = Context::whitelist()->add_hash_to_whitelist( $hash, $reason, $path );

		return array( $hash, $path, '' === $code ? '' : self::FAILURES[ $code ] ?? self::FALLBACK );
	}

	/**
	 * Approves the current content of an existing file inside the WordPress root.
	 *
	 * @param string $target Path as typed, relative to ABSPATH or absolute.
	 * @param string $reason Reason.
	 * @return array{0: string, 1: string, 2: string} Hash, path relative to ABSPATH, failure message (empty on success).
	 */
	private function approveFile( string $target, string $reason ): array {
		$real = realpath( ABSPATH . $this->relative( $target ) );
		if ( false === $real || ! is_file( $real ) ) {
			return array( '', '', sprintf( 'The file %s does not exist.', $target ) );
		}

		$root = rtrim( wp_normalize_path( (string) realpath( ABSPATH ) ), '/' ) . '/';
		$real = wp_normalize_path( $real );
		if ( 0 !== strpos( $real, $root ) ) {
			return array( '', '', sprintf( 'The file %s is outside the WordPress directory.', $target ) );
		}

		$path   = substr( $real, strlen( $root ) );
		$result = Context::whitelist()->add_batch_to_whitelist(
			array(
				array(
					'path'   => ABSPATH . $path,
					'reason' => $reason,
				),
			)
		);

		$hash = (string) reset( $result['added'] );

		return array( $hash, $path, '' !== $hash ? '' : self::FAILURES[ (string) reset( $result['failed'] ) ] ?? self::FALLBACK );
	}

	/**
	 * Open file findings that a whitelist entry covers: the same hash in the stored result, or the same path in the ledger.
	 *
	 * @param string $hash MD5 hash of the approved content.
	 * @param string $path Path relative to ABSPATH, empty when unknown.
	 * @return int
	 */
	private function openMatches( string $hash, string $path ): int {
		$ids = array();
		foreach ( StoredFindings::all( Context::controller() ) as $row ) {
			if ( FindingsLedger::KIND_FILE === $row['kind'] && strtolower( (string) ( $row['finding']['hash'] ?? '' ) ) === $hash ) {
				$ids[ $row['fingerprint'] ] = true;
			}
		}

		$count = 0;
		foreach ( ( new FindingsLedger() )->getOpenEntries() as $id => $entry ) {
			if ( FindingsLedger::KIND_FILE !== ( $entry['kind'] ?? '' ) ) {
				continue;
			}
			if ( isset( $ids[ $id ] ) || ( '' !== $path && in_array( $path, (array) ( $entry['path_or_identifiers'] ?? array() ), true ) ) ) {
				++$count;
			}
		}

		return $count;
	}

	/**
	 * A path as relative path below ABSPATH, without a leading slash.
	 *
	 * @param string $path Path as typed.
	 * @return string
	 */
	private function relative( string $path ): string {
		$path = wp_normalize_path( $path );
		$root = wp_normalize_path( ABSPATH );

		return ltrim( 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : $path, '/' );
	}

	/**
	 * Whether a string is an MD5 hash.
	 *
	 * @param string $value Value.
	 * @return bool
	 */
	private function isHash( string $value ): bool {
		return 1 === preg_match( '/^[a-f0-9]{32}$/i', $value );
	}

	/**
	 * The wp command with the host prefix, for hints.
	 *
	 * @return string
	 */
	private function wp(): string {
		return 'wp ' . Context::prefix();
	}
}
