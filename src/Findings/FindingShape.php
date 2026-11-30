<?php
/**
 * Read and adjust the fields of a file finding.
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

/**
 * Helpers shared by the scan controller and the verifiers, moved unchanged from ScanController.
 */
final class FindingShape {

	/**
	 * Severity ranking (higher = more urgent).
	 */
	public const SEVERITY_RANK = array(
		'critical' => 4,
		'high'     => 3,
		'medium'   => 2,
		'low'      => 1,
	);

	/**
	 * Match of a file whose hash the central service confirmed as malware.
	 *
	 * The customer facing text of the review server is the description; without one the generic note applies.
	 *
	 * @param string $customer_note Customer note of the verdict.
	 * @param string $source        Source of the verdict.
	 * @return array<string, mixed>
	 */
	public static function feedMalwareMatch( string $customer_note, string $source ): array {
		$customer_note = trim( $customer_note );

		return array(
			'type'          => 'feed_confirmed_malware',
			'severity'      => 'critical',
			'line'          => 1,
			'context'       => '',
			'description'   => $customer_note !== '' ? $customer_note : __( 'Malware file confirmed by central review', 'reportedip-malware-scanner' ),
			'customer_note' => $customer_note,
			'source'        => $source,
		);
	}

	/**
	 * Result of a file the scan stopped on (the chunk died while checking it), so the scan goes on without it: one match
	 * of type scan_aborted, high, with the hash for the verdict lookup. A file can be built to stop the scanner and hide
	 * a hit, so it gets the immediate mail of an unconfirmed finding, never less than the hit it may hide.
	 *
	 * @param string $path Absolute path.
	 * @return array<string, mixed>
	 */
	public static function unscannedFile( string $path ): array {
		$root     = wp_normalize_path( ABSPATH );
		$relative = wp_normalize_path( $path );

		return array(
			'file'          => strpos( $relative, $root ) === 0 ? substr( $relative, strlen( $root ) ) : $relative,
			'size'          => (int) @filesize( $path ),
			'modified'      => '',
			'matches'       => array(
				array(
					'type'        => 'scan_aborted',
					'severity'    => 'high',
					'line'        => 1,
					'context'     => '',
					'description' => __( 'The scan stopped while checking this file and skipped it', 'reportedip-malware-scanner' ),
				),
			),
			'hash'          => (string) @md5_file( $path ),
			'hash_verified' => false,
			'hash_source'   => 'none',
		);
	}

	/**
	 * Collects the signature type IDs of a file finding.
	 *
	 * @param array<string, mixed> $file Suspicious file entry.
	 * @return array<int, string>
	 */
	public static function matchTypeIds( array $file ): array {
		$ids = array();
		foreach ( (array) ( $file['matches'] ?? array() ) as $match ) {
			if ( is_array( $match ) && isset( $match['type'] ) ) {
				$ids[] = (string) $match['type'];
			}
		}

		return array_values( array_unique( $ids ) );
	}

	/**
	 * Byte offset of the first match (0 when the scanner supplies none: the matches only carry line numbers).
	 *
	 * @param array<string, mixed> $file Suspicious file entry.
	 * @return int
	 */
	public static function firstMatchOffset( array $file ): int {
		foreach ( (array) ( $file['matches'] ?? array() ) as $match ) {
			if ( is_array( $match ) && isset( $match['offset'] ) && is_numeric( $match['offset'] ) ) {
				return (int) $match['offset'];
			}
		}

		return 0;
	}

	/**
	 * Highest severity of the matches of a finding ('' without matches).
	 *
	 * Travels with the verify batch so that the central service can rate urgent findings first and critical ones at once.
	 *
	 * @param array<string, mixed> $file Suspicious file entry.
	 * @return string
	 */
	public static function maxSeverity( array $file ): string {
		$bestEntry = '';
		foreach ( (array) ( $file['matches'] ?? array() ) as $match ) {
			$s = is_array( $match ) ? (string) ( $match['severity'] ?? '' ) : '';
			if ( ( self::SEVERITY_RANK[ $s ] ?? 0 ) > ( self::SEVERITY_RANK[ $bestEntry ] ?? 0 ) ) {
				$bestEntry = $s;
			}
		}

		return $bestEntry;
	}

	/**
	 * Line of the most severe match (0 when none carries a real location).
	 *
	 * The most severe match is the one the central service has to judge.
	 *
	 * @param array<string, mixed> $file Suspicious file entry.
	 * @return int
	 */
	public static function primaryMatchLine( array $file ): int {
		$rank          = self::SEVERITY_RANK;
		$bestEntry     = 0;
		$bestRankValue = -1;
		foreach ( (array) ( $file['matches'] ?? array() ) as $match ) {
			$line = is_array( $match ) && isset( $match['line'] ) && is_numeric( $match['line'] ) ? (int) $match['line'] : 0;
			/**
			 * Line 1 is only a placeholder for these types (php_in_uploads otherwise carries the first risky spot); real matches on
			 * line 1 (single line templates, minified code) count.
			 */
			if ( $line < 1 || ( $line === 1 && in_array( (string) ( $match['type'] ?? '' ), array( 'feed_confirmed_malware', 'php_in_uploads', 'timestamp_folder', 'wp_config_in_extension' ), true ) ) ) {
				continue;
			}
			$r = $rank[ (string) ( $match['severity'] ?? '' ) ] ?? 0;
			if ( $r > $bestRankValue ) {
				$bestRankValue = $r;
				$bestEntry     = $line;
			}
		}

		return $bestEntry;
	}

	/**
	 * Derives the absolute path from a (relative) scan result path.
	 *
	 * The path below ABSPATH wins: WP-CLI and wp-cron.php run with ABSPATH as working directory, where the relative path
	 * exists as well, and the checksum lookup only knows absolute paths. A path that exists only as given (an absolute one)
	 * stays as it is.
	 *
	 * @param string $relative Relative path from the scan result.
	 * @return string Absolute path.
	 */
	public static function absolutePathFor( string $relative ): string {
		if ( $relative === '' ) {
			return $relative;
		}

		$absolute = ABSPATH . ltrim( $relative, '/' );

		return file_exists( $absolute ) || ! file_exists( $relative ) ? $absolute : $relative;
	}

	/**
	 * Applies the severity floor 'high' to all matches of a finding (low/medium/info are raised, critical stays).
	 *
	 * @param array<int, array<string, mixed>> $matches Match list.
	 * @return array<int, array<string, mixed>> Adjusted match list.
	 */
	public static function applySeverityFloor( array $matches ): array {
		foreach ( $matches as $index => $match ) {
			if ( ! is_array( $match ) ) {
				continue;
			}
			$matches[ $index ]['severity'] = self::floorSeverity( (string) ( $match['severity'] ?? 'medium' ) );
		}

		return $matches;
	}

	/**
	 * Raises a single severity to at least 'high' (critical stays).
	 *
	 * @param string $severity Previous severity.
	 * @return string
	 */
	public static function floorSeverity( string $severity ): string {
		return $severity === 'critical' ? 'critical' : 'high';
	}
}
