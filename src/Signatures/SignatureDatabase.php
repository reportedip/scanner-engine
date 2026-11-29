<?php
/**
 * Malware detection signatures: loading, filtering, statistics and custom signatures.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Signatures
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

namespace ReportedIP\Scanner\Engine\Signatures;

use ReportedIP\Scanner\Engine\Storage\GuardedArrayStore;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Handles loading and managing malware detection signatures.
 *
 * Signatures come from PHP data files (legacy fallback: signatures.json). The class provides signature filtering,
 * statistics and custom signature management.
 *
 * Signatures load lazily: the constructor only stores paths, the first call of a getter reads the data files. Dashboard
 * and widget requests can therefore instantiate the class for free.
 *
 * The public API keeps the snake_case method names of the legacy class, so a class alias shim in the host stays backward
 * compatible.
 */
class SignatureDatabase {

	/**
	 * @var array<int|string, array<string, mixed>> Loaded signature definitions
	 */
	private $signatures = array();

	/**
	 * @var array<int, array<string, mixed>> User-defined custom signatures
	 */
	private $custom_signatures = array();

	/**
	 * @var string Path to signatures JSON file (legacy)
	 */
	private $signatures_file;

	/**
	 * @var string Path to data directory (new structure)
	 */
	private $data_dir;

	/**
	 * Directory of the signatures received through the feed (runtime storage).
	 *
	 * Deliberately outside the plugin directory, so a plugin update does not overwrite the data.
	 *
	 * @var string
	 */
	private $feed_dir;

	/**
	 * @var array<string, array<int, array<string, mixed>>> Cache of loaded categories
	 */
	private $loaded_categories = array();

	/**
	 * @var bool Whether signatures have been loaded yet (lazy loading guard)
	 */
	private $loaded = false;

	/**
	 * Constructor.
	 *
	 * Deliberately loads NO signatures, it only remembers the paths.
	 *
	 * @param string|null $data_dir Optional path to the data directory
	 *                              (default: <package>/data).
	 * @param string|null $feed_dir Optional directory of the feed signatures
	 *                              (default: StoragePaths::baseDir()/signatures).
	 */
	public function __construct( $data_dir = null, $feed_dir = null ) {
		$module_dir = ( $data_dir !== null )
			? rtrim( dirname( $data_dir ), '/\\' )
			: dirname( __DIR__, 2 );

		$this->data_dir        = ( $data_dir !== null )
			? rtrim( $data_dir, '/\\' )
			: $module_dir . '/data';
		$this->signatures_file = $module_dir . '/signatures.json';

		if ( $feed_dir !== null ) {
			$this->feed_dir = rtrim( $feed_dir, '/\\' );
		} elseif ( defined( 'WP_CONTENT_DIR' ) ) {
			$this->feed_dir = \ReportedIP\Scanner\Engine\Storage\StoragePaths::baseDir() . '/signatures';
		} else {
			$this->feed_dir = '';
		}
	}

	/**
	 * Ensure signatures are loaded (idempotent lazy-load guard).
	 *
	 * @return void
	 */
	private function ensure_loaded() {
		if ( $this->loaded ) {
			return;
		}
		$this->loaded = true;
		$this->load_signatures();
	}

	/**
	 * Loads malware signatures from PHP array files, falling back to JSON.
	 *
	 * @return bool Success status
	 */
	public function load_signatures() {
		$this->loaded = true;

		$signatures_dir = $this->data_dir . '/signatures';

		if ( file_exists( $signatures_dir ) && is_dir( $signatures_dir ) ) {
			return $this->load_signatures_from_php();
		}

		return $this->load_signatures_from_json();
	}

	/**
	 * Load signatures from new PHP array structure
	 *
	 * @return bool Success status
	 */
	private function load_signatures_from_php() {
		$signatures_dir = $this->data_dir . '/signatures';
		$files          = glob( $signatures_dir . '/*.php' );

		if ( empty( $files ) ) {
			return false;
		}

		$this->signatures = array();

		foreach ( $files as $file ) {
			$category            = basename( $file, '.php' );
			$category_signatures = $this->load_category( $category );

			if ( ! empty( $category_signatures ) ) {
				$this->signatures = array_merge( $this->signatures, $category_signatures );
			}
		}

		$this->signatures = $this->merge_feed_signatures( $this->signatures );

		$custom = get_option( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'custom_signatures' ), array() );
		if ( is_array( $custom ) ) {
			$this->custom_signatures = $custom;
		}

		return ! empty( $this->signatures );
	}

	/**
	 * Layers the signatures received through the feed over the bundled data.
	 *
	 * The feed is the leading source: for the same ID its version wins, so a faulty signature can be corrected centrally
	 * without rolling out a plugin update. An entry with 'disabled' removes the local signature. Without a feed directory
	 * the data stays unchanged.
	 *
	 * @param array<int|string, array<string, mixed>> $local Locally shipped signatures.
	 * @return array<int, array<string, mixed>>
	 */
	private function merge_feed_signatures( array $local ) {
		$feed = $this->load_feed_signatures();

		if ( $feed === array() ) {
			return array_values( $local );
		}

		$indexed = array();
		$unkeyed = array();

		foreach ( $local as $signature ) {
			if ( ! is_array( $signature ) ) {
				continue;
			}
			$id = isset( $signature['id'] ) ? (string) $signature['id'] : '';
			if ( $id === '' ) {
				$unkeyed[] = $signature;
				continue;
			}
			$indexed[ $id ] = $signature;
		}

		foreach ( $feed as $signature ) {
			$id = (string) $signature['id'];

			if ( ! empty( $signature['disabled'] ) ) {
				unset( $indexed[ $id ] );
				continue;
			}

			$indexed[ $id ] = $signature;
		}

		return array_merge( $unkeyed, array_values( $indexed ) );
	}

	/**
	 * Reads the signatures from the feed directory.
	 *
	 * The patterns are already validated here: the SignatureFeedClient sorts out everything that does not compile during the
	 * sync. Validating again at this point would run over the whole data set on every scan without finding anything.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	private function load_feed_signatures() {
		if ( ! is_dir( $this->feed_dir ) ) {
			return array();
		}

		$files = glob( $this->feed_dir . '/*.php' );
		if ( $files === false || $files === array() ) {
			return array();
		}

		$collected = array();

		foreach ( $files as $file ) {
			/**
			 * Deliberately no include: the feed data is mutable (daily cron) and on hosts with opcache.validate_timestamps=0 it
			 * would stay at the first compiled state. The store always reads fresh and copes with both storage formats; including
			 * the guarded version would end the whole request at the exit of the guard.
			 */
			$signatures = ( new GuardedArrayStore( $file ) )->load();

			if ( empty( $signatures ) ) {
				continue;
			}

			foreach ( $signatures as $signature ) {
				if ( ! is_array( $signature ) || empty( $signature['id'] ) ) {
					continue;
				}

				/** Disabled entries carry no pattern and must not need one. */
				if ( ! empty( $signature['disabled'] ) ) {
					$collected[] = $signature;
					continue;
				}

				if ( empty( $signature['pattern'] ) || ! is_string( $signature['pattern'] ) ) {
					continue;
				}

				$collected[] = $signature;
			}
		}

		return $collected;
	}

	/**
	 * Load signatures from legacy JSON file
	 *
	 * @return bool Success status
	 */
	private function load_signatures_from_json() {
		if ( ! file_exists( $this->signatures_file ) ) {
			return false;
		}

		$json_content = file_get_contents( $this->signatures_file );
		if ( empty( $json_content ) ) {
			return false;
		}

		$data = json_decode( $json_content, true );
		if ( json_last_error() !== JSON_ERROR_NONE || ! isset( $data['signatures'] ) ) {
			return false;
		}

		$this->signatures = $data['signatures'];

		$custom = get_option( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'custom_signatures' ), array() );
		if ( is_array( $custom ) ) {
			$this->custom_signatures = $custom;
		}

		return true;
	}

	/**
	 * Load specific signature category
	 *
	 * @param string $category Category name
	 * @return array<int, array<string, mixed>> Signatures for that category
	 */
	public function load_category( $category ) {
		if ( isset( $this->loaded_categories[ $category ] ) ) {
			return $this->loaded_categories[ $category ];
		}

		$file_path = $this->data_dir . '/signatures/' . $category . '.php';

		if ( ! file_exists( $file_path ) ) {
			return array();
		}

		$signatures = include $file_path;

		if ( ! is_array( $signatures ) ) {
			return array();
		}

		$signatures = self::decodeSignatureFields( $signatures );

		$this->loaded_categories[ $category ] = $signatures;

		return $signatures;
	}

	/**
	 * Resolves the encoded fields of the bundled signature files.
	 *
	 * The shipped package holds regex patterns and descriptions as base64 (`p64`/`d64`) instead of plaintext, otherwise
	 * external hoster virus scanners flag the plugin directory itself (the patterns contain eval/base64_decode/webshell
	 * names). Tolerant for both forms: repository source files and feed signatures still carry `pattern`/`description`
	 * in plaintext.
	 *
	 * @param array<int, array<string, mixed>> $signatures Raw signature list.
	 * @return array<int, array<string, mixed>> Signatures with plaintext fields.
	 */
	private static function decodeSignatureFields( array $signatures ): array {
		foreach ( $signatures as &$sig ) {
			if ( ! is_array( $sig ) ) {
				continue;
			}

			if ( isset( $sig['p64'] ) && ! isset( $sig['pattern'] ) ) {
				$decoded = base64_decode( (string) $sig['p64'], true );
				if ( $decoded !== false ) {
					$sig['pattern'] = $decoded;
				}
				unset( $sig['p64'] );
			}

			if ( isset( $sig['d64'] ) && ! isset( $sig['description'] ) ) {
				$decoded = base64_decode( (string) $sig['d64'], true );
				if ( $decoded !== false ) {
					$sig['description'] = $decoded;
				}
				unset( $sig['d64'] );
			}
		}
		unset( $sig );

		return $signatures;
	}

	/**
	 * Get available signature categories
	 *
	 * @return array<int, string> List of category names
	 */
	public function get_available_categories() {
		$signatures_dir = $this->data_dir . '/signatures';

		if ( ! file_exists( $signatures_dir ) || ! is_dir( $signatures_dir ) ) {
			return array();
		}

		$files      = glob( $signatures_dir . '/*.php' );
		$categories = array();

		foreach ( $files as $file ) {
			$categories[] = basename( $file, '.php' );
		}

		return $categories;
	}

	/**
	 * Reload category from file
	 *
	 * @param string $category Category name
	 * @return bool Success status
	 */
	public function reload_category( $category ) {
		unset( $this->loaded_categories[ $category ] );
		$signatures = $this->load_category( $category );
		return ! empty( $signatures );
	}

	/**
	 * Get all signatures
	 *
	 * @return array<int|string, array<string, mixed>> All signatures including custom ones
	 */
	public function get_all_signatures() {
		$this->ensure_loaded();
		return array_merge( $this->signatures, $this->custom_signatures );
	}

	/**
	 * Get signatures filtered by category
	 *
	 * @param string $category Category to filter by
	 * @return array<int|string, array<string, mixed>> Filtered signatures
	 */
	public function get_signatures_by_category( $category ) {
		$all_signatures = $this->get_all_signatures();
		return array_filter(
			$all_signatures,
			function ( $sig ) use ( $category ) {
				return isset( $sig['category'] ) && $sig['category'] === $category;
			}
		);
	}

	/**
	 * Get signatures filtered by severity
	 *
	 * @param string $severity Severity level to filter by
	 * @return array<int|string, array<string, mixed>> Filtered signatures
	 */
	public function get_signatures_by_severity( $severity ) {
		$all_signatures = $this->get_all_signatures();
		return array_filter(
			$all_signatures,
			function ( $sig ) use ( $severity ) {
				return isset( $sig['severity'] ) && $sig['severity'] === $severity;
			}
		);
	}

	/**
	 * Get signatures by minimum severity level
	 *
	 * @param string $min_severity Minimum severity (low, medium, high, critical)
	 * @return array<int|string, array<string, mixed>> Filtered signatures
	 */
	public function get_signatures_by_min_severity( $min_severity ) {
		$severity_levels = array(
			'low'      => 1,
			'medium'   => 2,
			'high'     => 3,
			'critical' => 4,
		);

		$min_level = isset( $severity_levels[ $min_severity ] ) ? $severity_levels[ $min_severity ] : 1;

		$all_signatures = $this->get_all_signatures();
		return array_filter(
			$all_signatures,
			function ( $sig ) use ( $severity_levels, $min_level ) {
				if ( ! isset( $sig['severity'] ) || ! isset( $severity_levels[ $sig['severity'] ] ) ) {
					return false;
				}
				return $severity_levels[ $sig['severity'] ] >= $min_level;
			}
		);
	}

	/**
	 * Add custom signature
	 *
	 * @param array<string, mixed> $signature Signature definition
	 * @return bool Success status
	 */
	public function add_custom_signature( $signature ) {
		if ( ! isset( $signature['id'], $signature['pattern'], $signature['description'], $signature['severity'], $signature['category'] ) ) {
			return false;
		}

		$this->ensure_loaded();

		$signature['custom']       = true;
		$this->custom_signatures[] = $signature;

		/** autoload=false: potentially large pattern arrays do not belong in the alloptions cache. */
		$this->fix_custom_signatures_autoload();
		return update_option( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'custom_signatures' ), $this->custom_signatures, false );
	}

	/**
	 * Sets the autoload flag of the stored option to false once.
	 *
	 * update_option() only changes the flag together with a value change; wp_set_option_autoload() (WP 6.4+) fixes existing
	 * installations.
	 *
	 * @return void
	 */
	private function fix_custom_signatures_autoload() {
		if ( function_exists( 'wp_set_option_autoload' ) && get_option( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'custom_signatures' ) ) !== false ) {
			wp_set_option_autoload( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'custom_signatures' ), false );
		}
	}

	/**
	 * Remove custom signature
	 *
	 * @param string $signature_id Signature ID to remove
	 * @return bool Success status
	 */
	public function remove_custom_signature( $signature_id ) {
		$this->ensure_loaded();

		$this->custom_signatures = array_filter(
			$this->custom_signatures,
			function ( $sig ) use ( $signature_id ) {
				return $sig['id'] !== $signature_id;
			}
		);

		$this->fix_custom_signatures_autoload();
		return update_option( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'custom_signatures' ), $this->custom_signatures, false );
	}

	/**
	 * Get statistics about loaded signatures
	 *
	 * @return array<string, mixed> Statistics data
	 */
	public function get_signature_stats() {
		$all_signatures = $this->get_all_signatures();

		$stats = array(
			'total'       => count( $all_signatures ),
			'custom'      => count( $this->custom_signatures ),
			'by_category' => array(),
			'by_severity' => array(),
		);

		foreach ( $all_signatures as $signature ) {
			if ( isset( $signature['category'] ) ) {
				if ( ! isset( $stats['by_category'][ $signature['category'] ] ) ) {
					$stats['by_category'][ $signature['category'] ] = 0;
				}
				++$stats['by_category'][ $signature['category'] ];
			}

			if ( isset( $signature['severity'] ) ) {
				if ( ! isset( $stats['by_severity'][ $signature['severity'] ] ) ) {
					$stats['by_severity'][ $signature['severity'] ] = 0;
				}
				++$stats['by_severity'][ $signature['severity'] ];
			}
		}

		return $stats;
	}

	/**
	 * IDs of the signatures that the feed delivered, so a caller can tell them from the bundled ones.
	 *
	 * A feed entry that replaces a bundled signature counts as feed, an entry that only disables one is not listed.
	 *
	 * @return array<int, string>
	 */
	public function get_feed_signature_ids() {
		$ids = array();
		foreach ( $this->load_feed_signatures() as $signature ) {
			if ( empty( $signature['disabled'] ) ) {
				$ids[] = (string) $signature['id'];
			}
		}

		return $ids;
	}

	/**
	 * Get signature by ID
	 *
	 * @param string $signature_id Signature ID
	 * @return array<string, mixed>|null Signature data or null if not found
	 */
	public function get_signature_by_id( $signature_id ) {
		$all_signatures = $this->get_all_signatures();
		foreach ( $all_signatures as $signature ) {
			if ( isset( $signature['id'] ) && $signature['id'] === $signature_id ) {
				return $signature;
			}
		}
		return null;
	}

	/**
	 * Validate signature structure
	 *
	 * @param array<string, mixed> $signature Signature to validate
	 * @return bool|string True if valid, error message otherwise
	 */
	public function validate_signature( $signature ) {
		$required_fields = array( 'id', 'pattern', 'description', 'severity', 'category' );

		foreach ( $required_fields as $field ) {
			if ( ! isset( $signature[ $field ] ) || empty( $signature[ $field ] ) ) {
				return sprintf( 'Missing required field: %s', $field );
			}
		}

		if ( @preg_match( '/' . $signature['pattern'] . '/i', '' ) === false ) {
			return 'Invalid regex pattern';
		}

		$valid_severities = array( 'low', 'medium', 'high', 'critical' );
		if ( ! in_array( $signature['severity'], $valid_severities ) ) {
			return 'Invalid severity level';
		}

		return true;
	}
}
