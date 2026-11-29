<?php
/**
 * Minimal WordPress class stubs for unit tests.
 *
 * Brain Monkey only mocks functions, never classes. Every stub is guarded with class_exists.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Tests\Unit
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

if ( ! defined( 'WP_PLUGIN_DIR' ) ) {
	define( 'WP_PLUGIN_DIR', WP_CONTENT_DIR . '/plugins' );
}

if ( ! class_exists( 'WP_Error' ) ) {
	/**
	 * Heavily simplified WP_Error stub.
	 */
	class WP_Error {

		/**
		 * Error code.
		 *
		 * @var string
		 */
		public $code;

		/**
		 * Error message.
		 *
		 * @var string
		 */
		public $message;

		/**
		 * Error data.
		 *
		 * @var mixed
		 */
		public $data;

		/**
		 * Builds the error.
		 *
		 * @param string|int $code    Error code.
		 * @param string     $message Error message.
		 * @param mixed      $data    Error data.
		 */
		public function __construct( $code = '', $message = '', $data = '' ) {
			$this->code    = (string) $code;
			$this->message = (string) $message;
			$this->data    = $data;
		}

		/**
		 * Returns the error code.
		 *
		 * @return string
		 */
		public function get_error_code(): string {
			return $this->code;
		}

		/**
		 * Returns the error message.
		 *
		 * @return string
		 */
		public function get_error_message(): string {
			return $this->message;
		}

		/**
		 * Returns all error messages.
		 *
		 * @return array<int, string>
		 */
		public function get_error_messages(): array {
			return '' === $this->message ? array() : array( $this->message );
		}

		/**
		 * Returns the error data.
		 *
		 * @return mixed
		 */
		public function get_error_data() {
			return $this->data;
		}
	}
}

if ( ! class_exists( 'WP_Upgrader' ) ) {
	/**
	 * WP_Upgrader stub: only the static lock API, steerable through $lockAvailable.
	 */
	class WP_Upgrader {

		/**
		 * Whether create_lock() succeeds.
		 *
		 * @var bool
		 */
		public static $lockAvailable = true;

		/**
		 * Lock names passed to create_lock().
		 *
		 * @var array<int, string>
		 */
		public static $createdLocks = array();

		/**
		 * Lock names passed to release_lock().
		 *
		 * @var array<int, string>
		 */
		public static $releasedLocks = array();

		/**
		 * Records a lock request.
		 *
		 * @param string   $lock_name       Lock name.
		 * @param int|null $release_timeout Ignored.
		 * @return bool
		 */
		public static function create_lock( $lock_name, $release_timeout = null ): bool {
			self::$createdLocks[] = (string) $lock_name;
			return self::$lockAvailable;
		}

		/**
		 * Records a lock release.
		 *
		 * @param string $lock_name Lock name.
		 * @return bool
		 */
		public static function release_lock( $lock_name ): bool {
			self::$releasedLocks[] = (string) $lock_name;
			return true;
		}

		/**
		 * Resets the recorded state.
		 *
		 * @return void
		 */
		public static function reset(): void {
			self::$lockAvailable = true;
			self::$createdLocks  = array();
			self::$releasedLocks = array();
		}
	}
}

if ( ! function_exists( '__' ) ) {
	/**
	 * Gettext stub: the source text, or its translation when a test loaded a catalog.
	 *
	 * @param string $text   Source text.
	 * @param string $domain Text domain.
	 * @return string
	 */
	function __( $text, $domain = 'default' ) {
		return \ReportedIP\Scanner\Engine\Tests\Support\Translations::translate( (string) $text );
	}
}

if ( ! function_exists( 'esc_html__' ) ) {
	/**
	 * Gettext stub for esc_html__(). Escaping is stubbed away like esc_html() in the tests.
	 *
	 * @param string $text   Source text.
	 * @param string $domain Text domain.
	 * @return string
	 */
	function esc_html__( $text, $domain = 'default' ) {
		return \ReportedIP\Scanner\Engine\Tests\Support\Translations::translate( (string) $text );
	}
}

if ( ! function_exists( '_n' ) ) {
	/**
	 * Gettext stub for plurals: singular for one, plural otherwise.
	 *
	 * @param string $single Singular source text.
	 * @param string $plural Plural source text.
	 * @param int    $number Count.
	 * @param string $domain Text domain.
	 * @return string
	 */
	function _n( $single, $plural, $number, $domain = 'default' ) {
		return \ReportedIP\Scanner\Engine\Tests\Support\Translations::plural( (string) $single, (string) $plural, (int) $number );
	}
}
