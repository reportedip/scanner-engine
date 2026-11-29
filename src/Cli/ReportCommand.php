<?php
/**
 * WP-CLI command report.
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

use ReportedIP\Scanner\Engine\Reporting\ScanReport;
use ReportedIP\Scanner\Engine\ScanState;
use ReportedIP\Scanner\Engine\Storage\ResultStore;
use ReportedIP\Scanner\Engine\Storage\StoragePaths;

/**
 * Renders the stored scan results as HTML, text or JSON.
 */
final class ReportCommand {

	/**
	 * Prints the report of the last file and database scan, or of one stored scan.
	 *
	 * The HTML report is the one the dashboard shows, without the stylesheet of the admin area. The text report is the mail
	 * text. The JSON report is the stored result, keyed by scan kind. The engine keeps the last ten scans of each kind.
	 *
	 * ## OPTIONS
	 *
	 * [--scan=<id>]
	 * : ID of a stored scan, as `scan run --porcelain` prints it and the JSON report holds it. Default: the last file and database scan.
	 *
	 * [--format=<format>]
	 * : Report format.
	 * ---
	 * default: html
	 * options:
	 *   - html
	 *   - json
	 *   - text
	 * ---
	 *
	 * [--output=<file>]
	 * : Write the report into this file instead of STDOUT.
	 *
	 * [--force]
	 * : Replace the output file when it exists.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner report --output=report.html
	 *     wp reportedip-scanner report --format=text
	 *     wp reportedip-scanner report --scan=scan_2026_11_01_080000_a1b2c3d4 --format=json
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function __invoke( array $args, array $assoc_args ): void {
		unset( $args );

		$format = (string) ( $assoc_args['format'] ?? 'html' );
		if ( ! in_array( $format, ScanReport::FORMATS, true ) ) {
			Output::refuse( sprintf( 'Unknown report format "%s", use html, json or text.', $format ) );
			return;
		}

		$results = $this->results( (string) ( $assoc_args['scan'] ?? '' ) );
		if ( is_string( $results ) ) {
			Output::refuse( $results );
			return;
		}

		$report = ScanReport::render( $format, $results, Context::whitelist() );
		$file   = (string) ( $assoc_args['output'] ?? '' );
		if ( '' === $file ) {
			Output::line( $report );
			return;
		}

		$failure = Files::write( $file, $report, ! empty( $assoc_args['force'] ) );
		if ( '' !== $failure ) {
			Output::refuse( $failure );
			return;
		}

		Output::success( sprintf( 'Report written to %s.', $file ) );
	}

	/**
	 * The stored results to report on, keyed by scan kind.
	 *
	 * @param string $scanId ID of one stored scan, empty for the last scan of each kind.
	 * @return array<string, array<string, mixed>>|string The results, or the reason why there are none.
	 */
	private function results( string $scanId ) {
		$wp = 'wp ' . Context::prefix();

		if ( '' !== $scanId ) {
			if ( 1 !== preg_match( '/^(db_)?scan_[A-Za-z0-9_]+$/', $scanId ) ) {
				return sprintf( '"%s" is no scan ID. `%s scan run --porcelain` prints the ID of a scan, the JSON report holds the IDs of the last ones.', $scanId, $wp );
			}

			$kind   = 0 === strpos( $scanId, 'db_' ) ? ScanState::KIND_DB : ScanState::KIND_FILE;
			$folder = ScanState::KIND_DB === $kind ? 'db-scans' : 'scans';
			$result = ( new ResultStore( StoragePaths::baseDir() . '/' . $folder . '/' ) )->read( $scanId . '.json' );

			return null === $result ? sprintf( 'No stored scan with the ID %s. The engine keeps the last ten scans of each kind.', $scanId ) : array( $kind => $result );
		}

		$results = ScanReport::latest( Context::controller() );

		return array() === $results ? sprintf( 'No stored scan result yet. `%s scan run` creates one.', $wp ) : $results;
	}
}
