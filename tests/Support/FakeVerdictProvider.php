<?php
/**
 * In-memory verdict provider for unit tests.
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

use ReportedIP\Scanner\Engine\Contracts\VerdictProviderInterface;

/**
 * Answers from fixed maps: identifier to verdict, identifier to metadata.
 */
final class FakeVerdictProvider implements VerdictProviderInterface {

	/**
	 * Verdicts by hash or fingerprint.
	 *
	 * @var array<string, string>
	 */
	public array $verdicts;

	/**
	 * Metadata by hash or fingerprint.
	 *
	 * @var array<string, array<string, string>>
	 */
	public array $meta;

	/**
	 * Builds the provider.
	 *
	 * @param array<string, string>                $verdicts Verdicts by identifier.
	 * @param array<string, array<string, string>> $meta     Metadata by identifier.
	 */
	public function __construct( array $verdicts = array(), array $meta = array() ) {
		$this->verdicts = $verdicts;
		$this->meta     = $meta;
	}

	/**
	 * Verdict on a hash.
	 *
	 * @param string $hash Hash.
	 * @return string|null
	 */
	public function fileVerdict( string $hash ): ?string {
		return $this->verdicts[ $hash ] ?? null;
	}

	/**
	 * Verdict on a fingerprint.
	 *
	 * @param string $fingerprint Fingerprint.
	 * @return string|null
	 */
	public function contentVerdict( string $fingerprint ): ?string {
		return $this->verdicts[ $fingerprint ] ?? null;
	}

	/**
	 * Metadata of a hash.
	 *
	 * @param string $hash Hash.
	 * @return array<string, string>
	 */
	public function fileVerdictMeta( string $hash ): array {
		return $this->meta[ $hash ] ?? array();
	}

	/**
	 * Metadata of a fingerprint.
	 *
	 * @param string $fingerprint Fingerprint.
	 * @return array<string, string>
	 */
	public function contentVerdictMeta( string $fingerprint ): array {
		return $this->meta[ $fingerprint ] ?? array();
	}
}
