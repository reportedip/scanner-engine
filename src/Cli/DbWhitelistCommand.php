<?php
/**
 * WP-CLI command group db-whitelist.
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

use ReportedIP\Scanner\Engine\Database\DbWhitelistManager;
use ReportedIP\Scanner\Engine\Findings\StoredFindings;
use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;

/**
 * Manages the user whitelist of the database scanner: approved findings, kept by the whitelist key of the scan result.
 */
final class DbWhitelistCommand {

	/**
	 * Columns of the whitelist table.
	 */
	private const LIST_FIELDS = array( 'kind', 'value', 'reason', 'added' );

	/**
	 * Lists the approved database findings.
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
	 *     wp reportedip-scanner db-whitelist list
	 *
	 * @subcommand list
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function list_( array $args, array $assoc_args ): void {
		$rows = array();
		foreach ( Context::dbWhitelist()->get_whitelist() as $key => $entry ) {
			$rows[] = array(
				'kind'   => (string) strtok( (string) $key, '_' ),
				'value'  => (string) $key,
				'reason' => (string) ( $entry['reason'] ?? '' ),
				'added'  => (string) ( $entry['added_at'] ?? '' ),
			);
		}

		$format = (string) ( $assoc_args['format'] ?? 'table' );
		if ( array() === $rows && 'table' === $format ) {
			Output::success( 'The database whitelist is empty.' );
			return;
		}

		Output::items( $format, $rows, self::LIST_FIELDS, array( 'entries' => count( $rows ) ) );
	}

	/**
	 * Approves a database finding by its whitelist key, so the scanner stops reporting it.
	 *
	 * The whitelist key is the one of the scan result, `findings show <id>` prints it for a database finding: post_<id>_<pattern>,
	 * option_<id>_<pattern>, user_<id> or cron_<hash>. The output says how many open findings the entry covers; the next scan
	 * resolves them.
	 *
	 * ## OPTIONS
	 *
	 * <key>
	 * : Whitelist key of the finding.
	 *
	 * --reason=<text>
	 * : Why the finding is harmless. Required, so the entry can be audited later.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner db-whitelist add option_42_script_tag --reason="theme widget"
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function add( array $args, array $assoc_args ): void {
		$key    = trim( (string) ( $args[0] ?? '' ) );
		$reason = trim( (string) ( $assoc_args['reason'] ?? '' ) );
		if ( 1 !== preg_match( DbWhitelistManager::KEY_PATTERN, $key ) ) {
			Output::refuse( sprintf( '"%s" is no whitelist key. `%s findings show <id>` prints the key of a database finding.', $key, $this->wp() ) );
			return;
		}
		if ( '' === $reason ) {
			Output::refuse( '--reason is required, say why the finding is harmless.' );
			return;
		}

		if ( ! Context::dbWhitelist()->add_to_whitelist( $key, $reason ) ) {
			Output::refuse( 'The database whitelist could not be saved, check that the storage directory is writable.' );
			return;
		}

		Output::success( sprintf( 'Added %s to the database whitelist. The next scan resolves the findings it covers.', $key ) );

		$count = $this->openMatches( $key );
		Output::line( 1 === $count ? '1 open finding matches this entry' : sprintf( '%d open findings match this entry', $count ) );
	}

	/**
	 * Removes a key from the database whitelist.
	 *
	 * A scan reports the finding again when it is still there.
	 *
	 * ## OPTIONS
	 *
	 * <key>
	 * : Whitelist key as shown by `db-whitelist list`.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner db-whitelist remove option_42_script_tag
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function remove( array $args, array $assoc_args ): void {
		unset( $assoc_args );

		$key = trim( (string) ( $args[0] ?? '' ) );
		if ( ! Context::dbWhitelist()->remove_from_whitelist( $key ) ) {
			Output::refuse( sprintf( 'No database whitelist entry "%s". `%s db-whitelist list` shows the entries.', $key, $this->wp() ) );
			return;
		}

		Output::success( sprintf( 'Removed %s from the database whitelist.', $key ) );
	}

	/**
	 * Imports a database whitelist file written by `db-whitelist export`.
	 *
	 * Entries that are already approved, lack a type or identifier, or build a key the scanner never builds are skipped;
	 * reasons are sanitised and cut to 200 characters.
	 *
	 * ## OPTIONS
	 *
	 * <file>
	 * : JSON file with "type": "db_whitelist".
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner db-whitelist import db-whitelist.json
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

		$result = Context::dbWhitelist()->import_json( $json );
		if ( empty( $result['success'] ) ) {
			Output::refuse( implode( ' ', (array) $result['errors'] ) );
			return;
		}

		Output::success( sprintf( 'Imported %d, skipped %d (already approved, incomplete or invalid).', (int) $result['imported'], (int) $result['skipped'] ) );
	}

	/**
	 * Exports the database whitelist as JSON, to STDOUT or into a file.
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
	 *     wp reportedip-scanner db-whitelist export --file=db-whitelist.json
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function export( array $args, array $assoc_args ): void {
		unset( $args );

		$manager = Context::dbWhitelist();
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

		Output::success( sprintf( 'Exported %d entries to %s.', count( $manager->get_whitelist() ), $file ) );
	}

	/**
	 * Open database findings of the stored result that carry the whitelist key.
	 *
	 * @param string $key Whitelist key.
	 * @return int
	 */
	private function openMatches( string $key ): int {
		$ids = array();
		foreach ( StoredFindings::all( Context::controller() ) as $row ) {
			if ( FindingsLedger::KIND_DB === $row['kind'] && ( $row['finding']['whitelist_key'] ?? '' ) === $key ) {
				$ids[ $row['fingerprint'] ] = true;
			}
		}

		return count( array_intersect_key( ( new FindingsLedger() )->getOpenEntries(), $ids ) );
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
