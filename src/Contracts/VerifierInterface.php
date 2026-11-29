<?php
/**
 * Contract for the strategy that verifies scan findings.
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
 * Looks up and verifies the findings of a scan and tells whether a scan may start at all.
 */
interface VerifierInterface {

	/**
	 * Whether the verifier has what it needs to keep false positives out of a scan.
	 *
	 * @return bool
	 */
	public function isReady(): bool;

	/**
	 * Operator-facing reason why the verifier is not ready, '' when it is.
	 *
	 * @return string
	 */
	public function readinessMessage(): string;

	/**
	 * Looks up verdicts for the candidates of a file scan, the step before its findings are verified.
	 *
	 * @param array<string, mixed> $state File scan state.
	 * @return array<string, mixed> Updated state.
	 */
	public function lookupVerdicts( array $state ): array;

	/**
	 * Verifies the suspicious files of a file scan.
	 *
	 * @param array<string, mixed> $state File scan state.
	 * @return array<string, mixed> Updated state.
	 */
	public function verifyFileFindings( array $state ): array;

	/**
	 * Verifies the findings of a database scan.
	 *
	 * @param array<string, mixed> $state Database scan state.
	 * @return array<string, mixed> Updated state.
	 */
	public function verifyDbFindings( array $state ): array;
}
