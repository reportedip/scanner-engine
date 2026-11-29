<?php
/**
 * WP-CLI command group signatures.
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

use ReportedIP\Scanner\Engine\Scanner\ScannerEngine;
use ReportedIP\Scanner\Engine\Signatures\SignatureDatabase;

/**
 * Lists the malware signatures, counts them and tests a file against them.
 */
final class SignaturesCommand {

	/**
	 * Severities that make `signatures test` exit with 1.
	 */
	private const FAILING_SEVERITIES = array( 'high', 'critical' );

	/**
	 * Severities in the order of the statistics.
	 */
	private const SEVERITIES = array( 'low', 'medium', 'high', 'critical' );

	/**
	 * Lists every signature with severity, category and source (bundled, feed or custom).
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
	 *     wp reportedip-scanner signatures list --format=csv
	 *
	 * @subcommand list
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function list_( array $args, array $assoc_args ): void {
		unset( $args );

		$rows = $this->entries( new SignatureDatabase() );

		Output::items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, array( 'id', 'severity', 'category', 'source' ), array( 'signatures' => count( $rows ) ) );
	}

	/**
	 * Counts the signatures in total, per source and per severity.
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
	 *     wp reportedip-scanner signatures stats
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function stats( array $args, array $assoc_args ): void {
		unset( $args );

		$database = new SignatureDatabase();
		$stats    = $database->get_signature_stats();
		$rows     = array(
			array(
				'group' => 'all',
				'name'  => 'total',
				'count' => (int) $stats['total'],
			),
		);

		$sources = array_count_values( array_column( $this->entries( $database ), 'source' ) );
		foreach ( array( 'bundled', 'feed', 'custom' ) as $source ) {
			$rows[] = array(
				'group' => 'source',
				'name'  => $source,
				'count' => $sources[ $source ] ?? 0,
			);
		}
		foreach ( self::SEVERITIES as $severity ) {
			$rows[] = array(
				'group' => 'severity',
				'name'  => $severity,
				'count' => (int) ( $stats['by_severity'][ $severity ] ?? 0 ),
			);
		}

		Output::items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, array( 'group', 'name', 'count' ), array_column( $rows, 'count', 'name' ) );
	}

	/**
	 * Checks one file against every signature and prints the matches.
	 *
	 * All signatures run, also the low severity ones that a standard scan skips. Only the signatures are tested: neither
	 * the whitelist, the checksums of wordpress.org nor the obfuscation checks apply. The file has to sit inside the
	 * WordPress directory.
	 *
	 * Exit codes: 0 no match of severity high or critical, 1 at least one such match, 2 the file is unreadable or outside
	 * the WordPress directory.
	 *
	 * ## OPTIONS
	 *
	 * <file>
	 * : Path of the file, absolute or relative to the current directory or to the WordPress root.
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
	 *     wp reportedip-scanner signatures test wp-content/uploads/shell.php
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function test( array $args, array $assoc_args ): void {
		$target = trim( (string) ( $args[0] ?? '' ) );
		$real   = $this->resolve( $target );
		if ( null === $real ) {
			Output::refuse( sprintf( '%s is not a readable file.', $target ) );
			return;
		}

		$root = rtrim( wp_normalize_path( (string) realpath( ABSPATH ) ), '/' ) . '/';
		if ( 0 !== strpos( $real, $root ) ) {
			Output::refuse( sprintf( 'The file %s is outside the WordPress directory.', $target ) );
			return;
		}

		$content = file_get_contents( $real );
		if ( false === $content ) {
			Output::refuse( sprintf( '%s could not be read.', $target ) );
			return;
		}

		$engine  = new ScannerEngine( new SignatureDatabase() );
		$rows    = array();
		$failing = false;
		foreach ( $engine->check_signatures( $content, $real, array( 'sensitivity' => 'high' ) ) as $match ) {
			$rows[]  = array(
				'id'          => (string) $match['type'],
				'severity'    => (string) $match['severity'],
				'line'        => (int) $match['line'],
				'description' => (string) $match['description'],
			);
			$failing = $failing || in_array( $match['severity'], self::FAILING_SEVERITIES, true );
		}

		$format = (string) ( $assoc_args['format'] ?? 'table' );
		if ( array() === $rows && 'table' === $format ) {
			Output::success( sprintf( 'No signature matches in %s.', $target ) );
			return;
		}

		Output::items( $format, $rows, array( 'id', 'severity', 'line', 'description' ), array( 'matches' => count( $rows ) ) );

		if ( $failing ) {
			Output::halt( ExitCode::FINDINGS );
		}
	}

	/**
	 * Every signature with its source.
	 *
	 * @param SignatureDatabase $database Signature database.
	 * @return array<int, array{id: string, severity: string, category: string, source: string}>
	 */
	private function entries( SignatureDatabase $database ): array {
		$feed = array_flip( $database->get_feed_signature_ids() );

		$rows = array();
		foreach ( $database->get_all_signatures() as $signature ) {
			$id     = (string) ( $signature['id'] ?? '' );
			$rows[] = array(
				'id'       => $id,
				'severity' => (string) ( $signature['severity'] ?? '' ),
				'category' => (string) ( $signature['category'] ?? '' ),
				'source'   => ! empty( $signature['custom'] ) ? 'custom' : ( isset( $feed[ $id ] ) ? 'feed' : 'bundled' ),
			);
		}

		return $rows;
	}

	/**
	 * Real path of a readable file, as typed or relative to the WordPress root.
	 *
	 * @param string $target Path as typed.
	 * @return string|null Normalized real path, null when no readable file is there.
	 */
	private function resolve( string $target ): ?string {
		if ( '' === $target ) {
			return null;
		}

		foreach ( array( $target, ABSPATH . ltrim( $target, '/\\' ) ) as $candidate ) {
			$real = realpath( $candidate );
			if ( false !== $real && is_file( $real ) && is_readable( $real ) ) {
				return wp_normalize_path( $real );
			}
		}

		return null;
	}
}
