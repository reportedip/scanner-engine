<?php
/**
 * Contract for the source of verdicts on file hashes and content fingerprints.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Contracts
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Contracts;

/**
 * Answers whether a hash or fingerprint is known as clean or as malware.
 */
interface VerdictProviderInterface {

	/**
	 * Verdict on a file hash.
	 *
	 * @param string $hash MD5 hash of the file.
	 * @return string|null approved, rejected, pending or null when unknown.
	 */
	public function fileVerdict( string $hash ): ?string;

	/**
	 * Verdict on a database content fingerprint.
	 *
	 * @param string $fingerprint Content fingerprint.
	 * @return string|null approved, rejected, pending or null when unknown.
	 */
	public function contentVerdict( string $fingerprint ): ?string;

	/**
	 * Customer note and source of the verdict on a file hash.
	 *
	 * @param string $hash MD5 hash of the file.
	 * @return array<string, string> customer_note and source when known, otherwise empty.
	 */
	public function fileVerdictMeta( string $hash ): array;

	/**
	 * Customer note and source of the verdict on a content fingerprint.
	 *
	 * @param string $fingerprint Content fingerprint.
	 * @return array<string, string> customer_note and source when known, otherwise empty.
	 */
	public function contentVerdictMeta( string $fingerprint ): array;
}
