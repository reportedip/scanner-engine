<?php
/**
 * Verifier used when the host provides none.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Verification
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Verification;

use ReportedIP\Scanner\Engine\Contracts\VerifierInterface;
use ReportedIP\Scanner\Engine\ScanStatusEvaluator;

/**
 * Always ready and asks nobody.
 *
 * A file finding with a real signature hit of severity high or critical gets verify_status 'unknown': no verdict, judged
 * by the signature alone, so it counts as confirmed and is mailed. So does a file the scan stopped on (scan_aborted):
 * it stays a heuristic for the status, but is mailed as unconfirmed, because it can hide a hit. Every other finding
 * without a status becomes unverified and waits for the digest, and so does a strong hit the controller tagged
 * checksums_unavailable (its package checksums did not arrive and could have cleared it). Such a finding is capped at medium:
 * without the checksums the scanner cannot tell an original file from a changed one, and a host that cannot reach
 * wordpress.org would otherwise show the signature hits of every unmodified plugin as high or critical.
 */
final class NullVerifier implements VerifierInterface {

	/**
	 * Always ready.
	 *
	 * @return bool
	 */
	public function isReady(): bool {
		return true;
	}

	/**
	 * Never has a reason to refuse.
	 *
	 * @return string
	 */
	public function readinessMessage(): string {
		return '';
	}

	/**
	 * Returns the state unchanged.
	 *
	 * @param array<string, mixed> $state File scan state.
	 * @return array<string, mixed>
	 */
	public function lookupVerdicts( array $state ): array {
		return $state;
	}

	/**
	 * Marks the suspicious files unknown when a signature hit high or critical carries them, unverified otherwise.
	 *
	 * @param array<string, mixed> $state File scan state.
	 * @return array<string, mixed>
	 */
	public function verifyFileFindings( array $state ): array {
		if ( is_array( $state['suspicious_files'] ?? null ) ) {
			$state['suspicious_files'] = $this->markUnverified( $state['suspicious_files'], true );
		}

		return $state;
	}

	/**
	 * Marks the database findings of every category unknown when a pattern hit high or critical carries them, unverified
	 * otherwise. The heuristic recent_admin stays unverified.
	 *
	 * @param array<string, mixed> $state Database scan state.
	 * @return array<string, mixed>
	 */
	public function verifyDbFindings( array $state ): array {
		$categories = is_array( $state['categories'] ?? null ) ? $state['categories'] : array();

		foreach ( $categories as $category => $findings ) {
			if ( is_array( $findings ) ) {
				$state['categories'][ $category ] = $this->markUnverified( $findings, false );
			}
		}

		return $state;
	}

	/**
	 * Sets verify_status on every finding that has no status yet.
	 *
	 * @param array<int|string, mixed> $findings   Findings.
	 * @param bool                     $signatures True for file findings (signature rule), false for database findings.
	 * @return array<int|string, mixed>
	 */
	private function markUnverified( array $findings, bool $signatures ): array {
		foreach ( $findings as $index => $finding ) {
			if ( is_array( $finding ) && ! isset( $finding['verify_status'] ) ) {
				$strong                              = $signatures
					? $this->hasStrongSignature( $finding ) && ( $finding['verify_reason'] ?? '' ) !== 'checksums_unavailable'
					: $this->isStrongDbFinding( $finding );
				$findings[ $index ]['verify_status'] = $strong ? 'unknown' : ScanStatusEvaluator::VERIFY_UNVERIFIED;
			}
			if ( $signatures && is_array( $finding ) && 'checksums_unavailable' === ( $finding['verify_reason'] ?? '' ) ) {
				$findings[ $index ]['matches'] = $this->capAtMedium( (array) ( $finding['matches'] ?? array() ) );
			}
		}

		return $findings;
	}

	/**
	 * Lowers high and critical matches to medium; a hash of the malware feed and the scan_aborted marker keep their severity.
	 *
	 * @param array<int|string, mixed> $matches Matches of a file finding.
	 * @return array<int|string, mixed>
	 */
	private function capAtMedium( array $matches ): array {
		foreach ( $matches as $index => $match ) {
			if ( is_array( $match ) && ! in_array( $match['type'] ?? '', array( 'feed_confirmed_malware', 'scan_aborted' ), true ) && in_array( $match['severity'] ?? '', array( 'high', 'critical' ), true ) ) {
				$matches[ $index ]['severity'] = 'medium';
			}
		}

		return $matches;
	}

	/**
	 * Whether a database finding is a pattern hit with severity high or critical, not the heuristic recent_admin.
	 *
	 * @param array<string, mixed> $finding Database finding.
	 * @return bool
	 */
	private function isStrongDbFinding( array $finding ): bool {
		return in_array( $finding['severity'] ?? '', array( 'high', 'critical' ), true )
			&& ! in_array( (string) ( $finding['type'] ?? '' ), ScanStatusEvaluator::DB_HEURISTIC_TYPES, true );
	}

	/**
	 * Whether a file finding has a real signature hit, not a heuristic, of severity high or critical.
	 *
	 * @param array<string, mixed> $file File finding.
	 * @return bool
	 */
	private function hasStrongSignature( array $file ): bool {
		foreach ( (array) ( $file['matches'] ?? array() ) as $match ) {
			$type = is_array( $match ) ? (string) ( $match['type'] ?? '' ) : '';
			if (
				( $type === 'scan_aborted' || ( $type !== '' && ! in_array( $type, ScanStatusEvaluator::FILE_HEURISTIC_TYPES, true ) ) )
				&& in_array( $match['severity'] ?? '', array( 'high', 'critical' ), true )
			) {
				return true;
			}
		}

		return false;
	}
}
