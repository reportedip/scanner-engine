<?php
/**
 * In-memory host for unit tests.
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

use ReportedIP\Scanner\Engine\Contracts\HostInterface;

/**
 * Host with predictable names: every option and hook is prefixed with test_.
 */
class FakeHost implements HostInterface {

	/**
	 * Recorded log() calls.
	 *
	 * @var array<int, array{level: string, message: string}>
	 */
	public array $logs = array();

	/**
	 * Brand name.
	 *
	 * @var string
	 */
	public string $brand = 'Test Brand';

	/**
	 * Error log prefix.
	 *
	 * @var string
	 */
	public string $prefix = '[Test Brand]';

	/**
	 * Alert recipients.
	 *
	 * @var list<string>
	 */
	public array $recipients = array( 'tech@example.test' );

	/**
	 * Host plugin folder.
	 *
	 * @var string
	 */
	public string $slug = 'scanner-test-host';

	/**
	 * Storage directory.
	 *
	 * @var string
	 */
	public string $storage_dir;

	/**
	 * Stored settings.
	 *
	 * @var array<string, mixed>
	 */
	private array $settings;

	/**
	 * Builds the host.
	 *
	 * @param array<string, mixed> $settings    Stored settings, empty for a fresh install.
	 * @param string               $storage_dir Storage directory, default below WP_CONTENT_DIR.
	 */
	public function __construct( array $settings = array(), string $storage_dir = '' ) {
		$this->settings    = $settings;
		$this->storage_dir = '' !== $storage_dir ? $storage_dir : WP_CONTENT_DIR . '/scanner-test-storage';
	}

	/**
	 * Returns the stored setting or the default.
	 *
	 * @param string $key     Setting key.
	 * @param mixed  $default Default.
	 * @return mixed
	 */
	public function setting( string $key, mixed $default = null ): mixed {
		return array_key_exists( $key, $this->settings ) ? $this->settings[ $key ] : $default;
	}

	/**
	 * Returns test_ plus the key.
	 *
	 * @param string $key Engine key.
	 * @return string
	 */
	public function optionName( string $key ): string {
		return 'test_' . $key;
	}

	/**
	 * Returns test_ plus the event.
	 *
	 * @param string $event Engine event.
	 * @return string
	 */
	public function hookName( string $event ): string {
		return 'test_' . $event;
	}

	/**
	 * Records the message.
	 *
	 * @param string $message Message.
	 * @param string $level   Level.
	 * @return void
	 */
	public function log( string $message, string $level = 'debug' ): void {
		$this->logs[] = array(
			'level'   => $level,
			'message' => $message,
		);
	}

	/**
	 * Returns the brand name.
	 *
	 * @return string
	 */
	public function brandName(): string {
		return $this->brand;
	}

	/**
	 * Returns the error log prefix.
	 *
	 * @return string
	 */
	public function logPrefix(): string {
		return $this->prefix;
	}

	/**
	 * Returns the alert recipients.
	 *
	 * @return list<string>
	 */
	public function notificationRecipients(): array {
		return $this->recipients;
	}

	/**
	 * Returns the host plugin folder.
	 *
	 * @return string
	 */
	public function selfSlug(): string {
		return $this->slug;
	}

	/**
	 * Returns the storage directory.
	 *
	 * @return string
	 */
	public function storageDir(): string {
		return $this->storage_dir;
	}
}
