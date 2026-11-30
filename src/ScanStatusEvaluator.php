<?php
/**
 * Central status derivation for malware scanner results.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine;

/**
 * Stateless predicate and status helpers for file and DB scan results.
 *
 * Replaces the four formerly identical status loops (ScannerEngine, ScanController twice, DatabaseScanner) with one
 * shared rule: "infected" is only set when at least one CONFIRMED finding exists, validated centrally (feed or
 * verification verdict) or a real signature hit with high severity. Pure heuristic findings (obfuscation or location
 * heuristic, new admin accounts) lead to "warning" at most.
 *
 * The timeout override (status = 'timeout') stays with the callers, because it depends on the scan flow and not on the
 * findings.
 */
final class ScanStatusEvaluator {

	/**
	 * Heuristic match types of the file scan: never lead to "infected" on their own.
	 *
	 * @var array<int, string>
	 */
	public const FILE_HEURISTIC_TYPES = array( 'long_line_obfuscation', 'binary_string', 'php_in_uploads', 'stealth_marker_file', 'timestamp_folder', 'wp_config_in_extension', 'scan_aborted' );

	/**
	 * Heuristic finding types of the DB scan: a new admin is an indicator, no proof of malware.
	 *
	 * @var array<int, string>
	 */
	public const DB_HEURISTIC_TYPES = array( 'recent_admin' );

	private function __construct() {
	}

	/**
	 * Derives the status of a file scan from the suspicious files.
	 *
	 * @param array<int, array<string, mixed>> $suspicious_files Suspicious files including matches[].
	 * @return string 'clean'|'warning'|'infected'
	 */
	public static function fileStatus( array $suspicious_files ): string {
		if ( empty( $suspicious_files ) ) {
			return 'clean';
		}

		foreach ( $suspicious_files as $file ) {
			if ( is_array( $file ) && self::isConfirmedFile( $file ) ) {
				return 'infected';
			}
		}

		return 'warning';
	}

	/**
	 * Derives the status of a DB scan from the finding categories.
	 *
	 * @param array<string, array<int, array<string, mixed>>> $categories Categories posts|options|users|crons.
	 * @return string 'clean'|'warning'|'infected'
	 */
	public static function dbStatus( array $categories ): string {
		$hasFindings = false;

		foreach ( $categories as $items ) {
			if ( ! is_array( $items ) ) {
				continue;
			}
			foreach ( $items as $finding ) {
				if ( ! is_array( $finding ) ) {
					continue;
				}
				$hasFindings = true;
				if ( self::isConfirmedDbFinding( $finding ) ) {
					return 'infected';
				}
			}
		}

		return $hasFindings ? 'warning' : 'clean';
	}

	/**
	 * Is a suspicious file a confirmed malware finding?
	 *
	 * Confirmed means: classified as malware centrally (verdict 'rejected'), a malware hash confirmed by the verdict feed
	 * (feed_confirmed_malware) or a real signature hit (not a heuristic type) with severity high or critical for which the
	 * central service has not explicitly answered "unknown".
	 *
	 * @param array<string, mixed> $file File entry from suspicious_files[].
	 * @return bool
	 */
	/**
	 * Verify status for findings for which no verdict could be obtained.
	 *
	 * Distinct from 'pending': there the central service answered and merely does not know the identifier, which is a
	 * statement. 'unverified' means that no answer came at all.
	 */
	public const VERIFY_UNVERIFIED = 'unverified';

	/**
	 * Does the file finding count as confirmed?
	 *
	 * @param array<string, mixed> $file Finding record.
	 * @return bool
	 */
	public static function isConfirmedFile( array $file ): bool {
		$verify = isset( $file['verify_status'] ) ? (string) $file['verify_status'] : '';

		if ( $verify === 'rejected' ) {
			return true;
		}

		/**
		 * Not verified does not mean confirmed. Without a reachable central service the verdict is missing that tells a
		 * heuristic hit from an approval, so a finding must not trigger a report then, otherwise an outage of the central
		 * service would send false alarms fleet wide.
		 */
		if ( $verify === self::VERIFY_UNVERIFIED ) {
			return false;
		}

		$matches = isset( $file['matches'] ) && is_array( $file['matches'] ) ? $file['matches'] : array();

		/**
		 * 'pending' means the central service answered and does not know the file. That is a reason to queue it for review, but
		 * no proof of malware. Up to 6.5.29 the distributed approval list masked this gap: whatever it contained never became a
		 * finding. Since the verdicts are asked for one by one, 'pending' hits every file the central service has not seen yet,
		 * including generated files that can never appear in any checksum list. A signature hit in one of them triggered a mail
		 * headed "Suspected attack" including the request to change passwords. Confirmed malware (rejected,
		 * feed_confirmed_malware) is unaffected, and so are findings without any feedback: there the statement of the central
		 * service is missing, here it is present.
		 */
		$onlyFlagged = ( $verify === 'pending' );

		foreach ( $matches as $match ) {
			if ( is_array( $match ) && (string) ( $match['type'] ?? '' ) === 'feed_confirmed_malware' ) {
				return true;
			}
		}

		if ( $onlyFlagged ) {
			return false;
		}

		foreach ( $matches as $match ) {
			if ( ! is_array( $match ) ) {
				continue;
			}

			$type = isset( $match['type'] ) ? (string) $match['type'] : '';

			if ( $type === 'feed_confirmed_malware' ) {
				return true;
			}

			if (
				self::isHighSeverity( $match )
				&& $type !== ''
				&& ! in_array( $type, self::FILE_HEURISTIC_TYPES, true )
			) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Is a DB finding a confirmed malware finding?
	 *
	 * Confirmed means: a content fingerprint confirmed by the feed (feed_confirmed_malware), a verdict 'rejected' or a
	 * pattern based finding (post_injection, suspicious_option, suspicious_cron, not recent_admin) with severity high or
	 * critical.
	 *
	 * @param array<string, mixed> $finding DB finding.
	 * @return bool
	 */
	public static function isConfirmedDbFinding( array $finding ): bool {
		if ( ! empty( $finding['feed_confirmed_malware'] ) ) {
			return true;
		}

		$verify = isset( $finding['verify_status'] ) ? (string) $finding['verify_status'] : '';

		if ( $verify === 'rejected' ) {
			return true;
		}

		/**
		 * See isConfirmedFile(): without a verdict no report, and an explicit "unknown" of the central service is no proof
		 * either.
		 */
		if ( $verify === self::VERIFY_UNVERIFIED || $verify === 'pending' ) {
			return false;
		}

		$type = isset( $finding['type'] ) ? (string) $finding['type'] : '';

		return self::isHighSeverity( $finding )
			&& ! in_array( $type, self::DB_HEURISTIC_TYPES, true );
	}

	/**
	 * Does a match or finding have severity high or critical?
	 *
	 * @param array<string, mixed> $item Match or DB finding with a severity field.
	 * @return bool
	 */
	private static function isHighSeverity( array $item ): bool {
		return isset( $item['severity'] )
			&& ( $item['severity'] === 'critical' || $item['severity'] === 'high' );
	}
}
