<?php
/**
 * Findings of the stored scan results, keyed like the ledger.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Findings
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Findings;

use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\ScanState;

/**
 * The ledger keeps only fingerprints and locations. Signatures, hashes and whitelist keys live in the last stored results,
 * and this class joins the two through the fingerprint the host writes into the ledger.
 */
final class StoredFindings {

	/**
	 * Every finding of the last stored file and database result.
	 *
	 * Database findings without a content fingerprint stay out, like they stay out of the ledger.
	 *
	 * @param ScanController $controller Controller of the host.
	 * @return array<int, array{fingerprint: string, kind: string, category: string, finding: array<string, mixed>}>
	 */
	public static function all( ScanController $controller ): array {
		$rows = array();

		$file = $controller->getStoredResult( ScanState::KIND_FILE );
		foreach ( (array) ( $file['suspicious_files'] ?? array() ) as $finding ) {
			if ( ! is_array( $finding ) ) {
				continue;
			}

			$types = array();
			foreach ( (array) ( $finding['matches'] ?? array() ) as $match ) {
				if ( is_array( $match ) && isset( $match['type'] ) ) {
					$types[] = (string) $match['type'];
				}
			}

			$rows[] = array(
				'fingerprint' => FindingsLedger::fileFingerprint( (string) ( $finding['file'] ?? '' ), (string) ( $finding['hash'] ?? '' ), $types ),
				'kind'        => FindingsLedger::KIND_FILE,
				'category'    => '',
				'finding'     => $finding,
			);
		}

		$db = $controller->getStoredResult( ScanState::KIND_DB );
		foreach ( (array) ( $db['categories'] ?? array() ) as $category => $findings ) {
			foreach ( (array) $findings as $finding ) {
				$content = is_array( $finding ) ? (string) ( $finding['content_fingerprint'] ?? '' ) : '';
				if ( '' === $content ) {
					continue;
				}

				$rows[] = array(
					'fingerprint' => FindingsLedger::dbFingerprint( $content ),
					'kind'        => FindingsLedger::KIND_DB,
					'category'    => (string) $category,
					'finding'     => $finding,
				);
			}
		}

		return $rows;
	}
}
