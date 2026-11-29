<?php
/**
 * Verifier double for unit tests.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Tests\Support
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Tests\Support;

use ReportedIP\Scanner\Engine\Contracts\VerifierInterface;

/**
 * Readiness set by the test; every call is recorded and the state passes through.
 */
final class FakeVerifier implements VerifierInterface {

	/**
	 * Names of the called methods in order.
	 *
	 * @var list<string>
	 */
	public array $calls = array();

	/**
	 * Readiness.
	 *
	 * @var bool
	 */
	public bool $ready;

	/**
	 * Reason when not ready.
	 *
	 * @var string
	 */
	public string $message;

	/**
	 * Builds the double.
	 *
	 * @param bool   $ready   Readiness.
	 * @param string $message Reason when not ready.
	 */
	public function __construct( bool $ready = true, string $message = 'feed missing' ) {
		$this->ready   = $ready;
		$this->message = $message;
	}

	/**
	 * Returns the readiness.
	 *
	 * @return bool
	 */
	public function isReady(): bool {
		return $this->ready;
	}

	/**
	 * Returns the reason, '' when ready.
	 *
	 * @return string
	 */
	public function readinessMessage(): string {
		return $this->ready ? '' : $this->message;
	}

	/**
	 * Records the call.
	 *
	 * @param array<string, mixed> $state State.
	 * @return array<string, mixed>
	 */
	public function lookupVerdicts( array $state ): array {
		$this->calls[] = 'lookupVerdicts';

		return $state;
	}

	/**
	 * Records the call.
	 *
	 * @param array<string, mixed> $state State.
	 * @return array<string, mixed>
	 */
	public function verifyFileFindings( array $state ): array {
		$this->calls[] = 'verifyFileFindings';

		return $state;
	}

	/**
	 * Records the call.
	 *
	 * @param array<string, mixed> $state State.
	 * @return array<string, mixed>
	 */
	public function verifyDbFindings( array $state ): array {
		$this->calls[] = 'verifyDbFindings';

		return $state;
	}
}
