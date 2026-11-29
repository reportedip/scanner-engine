<?php
/**
 * Report of the stored scan results as one document.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Reporting
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Reporting;

use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\ScanState;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * Renders the stored results as HTML, text or JSON, for the report command and for a download in the admin of a host.
 */
final class ScanReport {

	/**
	 * Report formats.
	 */
	public const FORMATS = array( 'html', 'json', 'text' );

	/**
	 * The last stored result of each scan kind that has one.
	 *
	 * @param ScanController $controller Controller of the host.
	 * @return array<string, array<string, mixed>> Results keyed by scan kind, file first.
	 */
	public static function latest( ScanController $controller ): array {
		$results = array();
		foreach ( array( ScanState::KIND_FILE, ScanState::KIND_DB ) as $kind ) {
			$result = $controller->getStoredResult( $kind );
			if ( $result !== null ) {
				$results[ $kind ] = $result;
			}
		}

		return $results;
	}

	/**
	 * Renders results in a report format.
	 *
	 * The HTML report is the one the dashboard of the maintenance plugin shows, without the stylesheet of an admin area. The
	 * text report is the mail text. The JSON report is the stored result, keyed by scan kind.
	 *
	 * A static HTML report is meant for a file: it leaves out the selection boxes and buttons that only work inside the
	 * dashboard and shows grouped findings open.
	 *
	 * @param string                              $format    html, json or text.
	 * @param array<string, array<string, mixed>> $results   Results by scan kind.
	 * @param WhitelistManager|null               $whitelist Whitelist of the host, for the hints on approved files.
	 * @param bool                                $forFile   HTML for a file instead of the dashboard.
	 * @return string
	 */
	public static function render( string $format, array $results, ?WhitelistManager $whitelist, bool $forFile = false ): string {
		if ( $format === 'json' ) {
			return (string) wp_json_encode( $results, JSON_PRETTY_PRINT );
		}

		$generator = new ReportGenerator( $whitelist );
		$generator->set_static( $forFile );
		$parts = array();
		foreach ( $results as $kind => $result ) {
			if ( $kind === ScanState::KIND_FILE ) {
				$parts[] = $format === 'html' ? $generator->generate_html_report( $result ) : $generator->generate_email_report( $result );
			} else {
				$parts[] = $format === 'html' ? $generator->generate_database_report_html( $result ) : $generator->generate_database_email_report( $result );
			}
		}

		if ( $format === 'text' ) {
			return implode( "\n", $parts );
		}

		return '<!doctype html><html><head><meta charset="utf-8"><title>' . esc_html( Runtime::host()->brandName() ) . ' scan report</title></head><body>'
			. implode( '', $parts ) . '</body></html>';
	}
}
