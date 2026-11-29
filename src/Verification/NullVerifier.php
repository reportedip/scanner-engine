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
 * by the signature alone, so it counts as confirmed and is mailed. Every other finding without a status becomes
 * unverified and waits for the digest, and so does a strong hit the controller tagged checksums_unavailable (its
 * package checksums did not arrive and could have cleared it).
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
	 * Marks the database findings of every category as unverified.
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
	 * @param bool                     $signatures Whether a signature hit high or critical makes a file finding unknown.
	 * @return array<int|string, mixed>
	 */
	private function markUnverified( array $findings, bool $signatures ): array {
		foreach ( $findings as $index => $finding ) {
			if ( is_array( $finding ) && ! isset( $finding['verify_status'] ) ) {
				$findings[ $index ]['verify_status'] = $signatures && $this->hasStrongSignature( $finding ) && ( $finding['verify_reason'] ?? '' ) !== 'checksums_unavailable'
					? 'unknown'
					: ScanStatusEvaluator::VERIFY_UNVERIFIED;
			}
		}

		return $findings;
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
				$type !== ''
				&& ! in_array( $type, ScanStatusEvaluator::FILE_HEURISTIC_TYPES, true )
				&& in_array( $match['severity'] ?? '', array( 'high', 'critical' ), true )
			) {
				return true;
			}
		}

		return false;
	}
}
