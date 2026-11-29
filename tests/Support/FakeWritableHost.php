<?php
/**
 * Test host that lets the settings command store values.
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

use ReportedIP\Scanner\Engine\Contracts\SettingsWriterInterface;

/**
 * FakeHost that records every saved setting.
 */
final class FakeWritableHost extends FakeHost implements SettingsWriterInterface {

	/**
	 * Saved settings by key.
	 *
	 * @var array<string, mixed>
	 */
	public array $saved = array();

	/**
	 * Result of saveSetting().
	 *
	 * @var bool
	 */
	public bool $accept = true;

	/**
	 * Records the value.
	 *
	 * @param string $key   Setting key.
	 * @param mixed  $value Value.
	 * @return bool
	 */
	public function saveSetting( string $key, mixed $value ): bool {
		if ( $this->accept ) {
			$this->saved[ $key ] = $value;
		}

		return $this->accept;
	}
}
