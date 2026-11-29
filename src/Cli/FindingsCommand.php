<?php
/**
 * WP-CLI command group findings.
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

use ReportedIP\Scanner\Engine\Database\FindingNormalizer;
use ReportedIP\Scanner\Engine\Findings\FindingShape;
use ReportedIP\Scanner\Engine\Findings\StoredFindings;
use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;

/**
 * Lists, shows, resolves and reopens the findings of the ledger.
 */
final class FindingsCommand {

	/**
	 * Columns of the findings table.
	 */
	private const LIST_FIELDS = array( 'id', 'severity', 'type', 'path_or_identifier', 'status', 'first_seen', 'last_seen' );

	/**
	 * Lists the findings of the ledger, most severe first.
	 *
	 * Every finding the scanner ever reported stays in the ledger: open until it disappears, then resolved for 90 days, or
	 * whitelisted.
	 *
	 * ## OPTIONS
	 *
	 * [--status=<status>]
	 * : Only findings with this status.
	 * ---
	 * options:
	 *   - open
	 *   - resolved
	 *   - whitelisted
	 * ---
	 *
	 * [--severity=<severity>]
	 * : Only findings with exactly this severity.
	 * ---
	 * options:
	 *   - low
	 *   - medium
	 *   - high
	 *   - critical
	 * ---
	 *
	 * [--type=<type>]
	 * : Only file or only database findings.
	 * ---
	 * options:
	 *   - file
	 *   - db
	 * ---
	 *
	 * [--since=<date>]
	 * : Only findings last seen on or after this day, as YYYY-MM-DD in the site time zone.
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
	 * [--porcelain]
	 * : Print only the IDs, one per line.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner findings list --status=open
	 *     wp reportedip-scanner findings list --severity=critical --format=json
	 *
	 * @subcommand list
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function list_( array $args, array $assoc_args ): void {
		$since = (string) ( $assoc_args['since'] ?? '' );
		if ( '' !== $since && ! $this->isDate( $since ) ) {
			Output::error( sprintf( '--since "%s" is no date, use YYYY-MM-DD.', $since ) );
			Output::halt( ExitCode::NOT_STARTED );
			return;
		}

		$entries = array_filter(
			( new FindingsLedger() )->query(
				array(
					'status'   => (string) ( $assoc_args['status'] ?? '' ),
					'severity' => (string) ( $assoc_args['severity'] ?? '' ),
					'kind'     => (string) ( $assoc_args['type'] ?? '' ),
				)
			),
			static fn( array $entry ): bool => '' === $since || wp_date( 'Y-m-d', (int) ( $entry['last_seen'] ?? 0 ) ) >= $since
		);

		if ( ! empty( $assoc_args['porcelain'] ) ) {
			foreach ( array_keys( $entries ) as $id ) {
				Output::line( (string) $id );
			}
			return;
		}

		$rows = array();
		foreach ( $entries as $id => $entry ) {
			$rows[] = array(
				'id'                 => (string) $id,
				'severity'           => (string) ( $entry['severity'] ?? '' ),
				'type'               => (string) ( $entry['kind'] ?? '' ),
				'path_or_identifier' => implode( ', ', $this->locations( $entry ) ),
				'status'             => (string) ( $entry['status'] ?? '' ),
				'first_seen'         => $this->time( $entry['first_seen'] ?? 0 ),
				'last_seen'          => $this->time( $entry['last_seen'] ?? 0 ),
			);
		}

		$format = (string) ( $assoc_args['format'] ?? 'table' );
		if ( array() === $rows && 'table' === $format ) {
			Output::success( 'No findings.' );
			return;
		}

		$summary = array( 'findings' => count( $rows ) );
		foreach ( array( FindingsLedger::STATUS_OPEN, FindingsLedger::STATUS_RESOLVED, FindingsLedger::STATUS_WHITELISTED ) as $status ) {
			$summary[ $status ] = count( array_keys( array_column( $rows, 'status' ), $status, true ) );
		}
		foreach ( array_keys( FindingShape::SEVERITY_RANK ) as $severity ) {
			$summary[ $severity ] = count( array_keys( array_column( $rows, 'severity' ), $severity, true ) );
		}

		Output::items( $format, $rows, self::LIST_FIELDS, $summary );
	}

	/**
	 * Shows everything the scanner knows about one finding.
	 *
	 * The finding is named by its ledger ID or, for a file, by its MD5 hash. Signatures, line, hash and the verdict of the
	 * central service come from the last stored scan result; a finding that is no longer part of it shows the ledger data only.
	 * For a database finding the output names the whitelist key that `db-whitelist add` takes.
	 *
	 * ## OPTIONS
	 *
	 * <id|hash>
	 * : Ledger ID from `findings list`, or the MD5 hash of the file.
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: summary
	 * options:
	 *   - summary
	 *   - table
	 *   - json
	 *   - yaml
	 *   - csv
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner findings show file:3f2c0d9a41b7e55a8c61d2e90b7a4f13
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function show( array $args, array $assoc_args ): void {
		$needle  = trim( (string) ( $args[0] ?? '' ) );
		$entries = ( new FindingsLedger() )->getEntries();
		$stored  = StoredFindings::all( Context::controller() );

		$ids = isset( $entries[ $needle ] ) ? array( $needle ) : array();
		if ( array() === $ids && 1 === preg_match( '/^[a-f0-9]{32}$/i', $needle ) ) {
			foreach ( $stored as $row ) {
				if ( FindingsLedger::KIND_FILE === $row['kind'] && strtolower( (string) ( $row['finding']['hash'] ?? '' ) ) === strtolower( $needle ) && isset( $entries[ $row['fingerprint'] ] ) ) {
					$ids[] = $row['fingerprint'];
				}
			}
		}

		if ( array() === $ids ) {
			$this->unknown( $needle );
			return;
		}

		$format = (string) ( $assoc_args['format'] ?? 'summary' );
		foreach ( array_unique( $ids ) as $position => $id ) {
			if ( $position > 0 ) {
				Output::line( '' );
			}

			$details = $this->details( $id, $entries[ $id ], array_values( array_filter( $stored, static fn( array $row ): bool => $row['fingerprint'] === $id ) ) );
			Output::items( $format, array( $details ), array_keys( $details ), $details );
		}
	}

	/**
	 * Marks a finding as resolved.
	 *
	 * A resolved finding leaves the open list, and it stays in the ledger for 90 days. A later scan reopens it while the file or
	 * row is still flagged; `whitelist add` or `db-whitelist add` stops that.
	 *
	 * ## OPTIONS
	 *
	 * <id>
	 * : Ledger ID from `findings list`.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner findings resolve file:3f2c0d9a41b7e55a8c61d2e90b7a4f13
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function resolve( array $args, array $assoc_args ): void {
		unset( $assoc_args );

		$id = trim( (string) ( $args[0] ?? '' ) );
		if ( ! ( new FindingsLedger() )->markResolved( $id ) ) {
			$this->unknown( $id );
			return;
		}

		Output::success( sprintf( 'Finding %s is now resolved. A scan reopens it while it is still flagged, `%s whitelist add` stops that.', $id, $this->wp() ) );
	}

	/**
	 * Sets a resolved or whitelisted finding back to open.
	 *
	 * ## OPTIONS
	 *
	 * <id>
	 * : Ledger ID from `findings list`.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner findings reopen file:3f2c0d9a41b7e55a8c61d2e90b7a4f13
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function reopen( array $args, array $assoc_args ): void {
		unset( $assoc_args );

		$id = trim( (string) ( $args[0] ?? '' ) );
		if ( ! ( new FindingsLedger() )->reopen( $id ) ) {
			$this->unknown( $id );
			return;
		}

		Output::success( sprintf( 'Finding %s is now open.', $id ) );
	}

	/**
	 * Ends the command for an ID or hash the ledger does not know.
	 *
	 * @param string $needle ID or hash the user typed.
	 * @return void
	 */
	private function unknown( string $needle ): void {
		Output::error( sprintf( 'No finding with id or hash "%s" in the ledger. `%s findings list` shows the ids.', $needle, $this->wp() ) );
		Output::halt( ExitCode::NOT_STARTED );
	}

	/**
	 * Key and value pairs of one finding.
	 *
	 * @param string                                   $id     Ledger ID.
	 * @param array<string, mixed>                     $entry  Ledger entry.
	 * @param array<int, array<string, mixed>>         $stored Rows of the stored results with this ID.
	 * @return array<string, mixed>
	 */
	private function details( string $id, array $entry, array $stored ): array {
		$details = array(
			'id'                 => $id,
			'type'               => (string) ( $entry['kind'] ?? '' ),
			'status'             => (string) ( $entry['status'] ?? '' ),
			'severity'           => (string) ( $entry['severity'] ?? '' ),
			'path_or_identifier' => implode( ', ', $this->locations( $entry ) ),
			'first_seen'         => $this->time( $entry['first_seen'] ?? 0 ),
			'last_seen'          => $this->time( $entry['last_seen'] ?? 0 ),
		);
		if ( (int) ( $entry['resolved_at'] ?? 0 ) > 0 ) {
			$details['resolved_at'] = $this->time( $entry['resolved_at'] );
		}
		$details['confirmed']     = empty( $entry['confirmed'] ) ? 'no' : 'yes';
		$details['verify_status'] = (string) ( $stored[0]['finding']['verify_status'] ?? $entry['verify_status'] ?? '' );

		if ( array() === $stored ) {
			return $details;
		}

		$finding = $stored[0]['finding'];
		if ( FindingsLedger::KIND_FILE === $stored[0]['kind'] ) {
			$hash   = (string) ( $finding['hash'] ?? '' );
			$line   = FindingShape::primaryMatchLine( $finding );
			$cache  = Context::whitelist()->verdict_cache();
			$meta   = '' === $hash ? array() : $cache->fileVerdictMeta( $hash );
			$notes  = array_filter( array_column( array_filter( (array) ( $finding['matches'] ?? array() ), 'is_array' ), 'customer_note' ) );
			$status = '' === $hash ? null : $cache->fileVerdict( $hash );

			if ( $line > 0 ) {
				$details['line'] = $line;
			}
			$details['signatures'] = implode( ',', FindingShape::matchTypeIds( $finding ) );
			$details['hash']       = $hash;
		} else {
			$content = substr( $id, strlen( 'dbv2:' ) );
			$cache   = Context::dbWhitelist()->verdict_cache();
			$meta    = $cache->contentVerdictMeta( $content );
			$notes   = array_filter( array( (string) ( $finding['customer_note'] ?? '' ) ) );
			$status  = $cache->contentVerdict( $content );

			$details['signatures']    = FindingNormalizer::patternIdFor( $finding );
			$details['whitelist_key'] = implode( ', ', array_filter( array_unique( array_column( array_column( $stored, 'finding' ), 'whitelist_key' ) ) ) );
		}

		$details['verdict'] = $status ?? '-';
		$note               = (string) ( $meta['customer_note'] ?? '' ) ?: (string) reset( $notes );
		if ( '' !== $note ) {
			$details['customer_note'] = $note;
		}
		if ( '' !== (string) ( $meta['source'] ?? '' ) ) {
			$details['source'] = (string) $meta['source'];
		}

		return $details;
	}

	/**
	 * Paths or identifiers of an entry.
	 *
	 * @param array<string, mixed> $entry Ledger entry.
	 * @return array<int, string>
	 */
	private function locations( array $entry ): array {
		return array_map( 'strval', array_values( (array) ( $entry['path_or_identifiers'] ?? array() ) ) );
	}

	/**
	 * A Unix time as date and minute in the site time zone, a dash for no time.
	 *
	 * @param mixed $timestamp Unix time.
	 * @return string
	 */
	private function time( $timestamp ): string {
		return (int) $timestamp > 0 ? wp_date( 'Y-m-d H:i', (int) $timestamp ) : '-';
	}

	/**
	 * Whether a string is a real calendar day as YYYY-MM-DD.
	 *
	 * @param string $date Date.
	 * @return bool
	 */
	private function isDate( string $date ): bool {
		return 1 === preg_match( '/^(\d{4})-(\d{2})-(\d{2})$/', $date, $part ) && checkdate( (int) $part[2], (int) $part[3], (int) $part[1] );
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
