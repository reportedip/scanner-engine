<?php
/**
 * Verdict provider used when the host provides none.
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

use ReportedIP\Scanner\Engine\Contracts\VerdictProviderInterface;

/**
 * Knows no verdicts.
 */
final class NullVerdictProvider implements VerdictProviderInterface {

	/**
	 * No verdict.
	 *
	 * @param string $hash MD5 hash.
	 * @return string|null
	 */
	public function fileVerdict( string $hash ): ?string {
		return null;
	}

	/**
	 * No verdict.
	 *
	 * @param string $fingerprint Content fingerprint.
	 * @return string|null
	 */
	public function contentVerdict( string $fingerprint ): ?string {
		return null;
	}

	/**
	 * No metadata.
	 *
	 * @param string $hash MD5 hash.
	 * @return array<string, string>
	 */
	public function fileVerdictMeta( string $hash ): array {
		return array();
	}

	/**
	 * No metadata.
	 *
	 * @param string $fingerprint Content fingerprint.
	 * @return array<string, string>
	 */
	public function contentVerdictMeta( string $fingerprint ): array {
		return array();
	}
}
