<?php
/**
 * Whitelist management for database scan findings.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Database
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

namespace ReportedIP\Scanner\Engine\Database;

use ReportedIP\Scanner\Engine\Contracts\VerdictProviderInterface;
use ReportedIP\Scanner\Engine\Contracts\WhitelistFeedInterface;
use ReportedIP\Scanner\Engine\Storage\GuardedArrayStore;
use ReportedIP\Scanner\Engine\Verification\NullVerdictProvider;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Manages database finding whitelists to prevent false positives from being reported repeatedly. The public API keeps
 * the snake_case method names of the legacy class, so a class alias shim in the host stays backward compatible.
 */
class DbWhitelistManager {

	/**
	 * Keys the scanner builds: post_<id>_<pattern>, option_<name>_<pattern> (option_<id>_<pattern> before 1.0.7), user_<id>
	 * and cron_<md5>.
	 */
	public const KEY_PATTERN = '/^(post|option|user|cron)_\S+$/';

	/**
	 * Option key by option_id as stored before 1.0.7, with the pattern keys of DatabaseScanner::get_option_patterns().
	 */
	private const OPTION_ID_KEY = '/^option_(\d+)_(eval|base64_decode|backdoor_transient)$/';

	/**
	 * Host option key of the flag that the option_id keys were moved to option names (once per site).
	 */
	private const MIGRATED_OPTION = 'db_whitelist_option_names';

	/**
	 * Longest key an imported entry may build, in characters.
	 */
	public const MAX_KEY_LENGTH = 255;

	/**
	 * Longest reason an entry keeps, in characters; a longer imported reason is cut.
	 */
	public const MAX_REASON_LENGTH = 200;

	/**
	 * @var string Whitelist option name (host key db_whitelist)
	 */
	private $whitelist_option;

	/**
	 * @var array Cached whitelist
	 */
	private $whitelist = null;

	/**
	 * @var array Default whitelist (plugin's own findings)
	 */
	private $default_whitelist = null;

	/**
	 * @var array Post content patterns for whitelisting
	 */
	private $post_content_patterns = null;

	/**
	 * @var string Path to data directory (new structure)
	 */
	private $data_dir;

	/**
	 * @var string Path to persistent user whitelist file
	 */
	private $user_whitelist_file;

	/**
	 * @var string Path of the local approved content fingerprint store
	 *             (batch approved plus operator whitelisting)
	 */
	private $local_content_whitelist_file;

	/**
	 * @var WhitelistFeedInterface|null Feed whitelist source; null means no feed data.
	 */
	private $feed_client;

	/**
	 * @var array<string, bool>|null Set of the locally approved content fingerprints
	 */
	private $local_content_whitelist = null;

	/**
	 * @var GuardedArrayStore|null OPcache safe store of the user DB whitelist
	 *                             (created lazily)
	 */
	private $user_store = null;

	/**
	 * @var GuardedArrayStore|null OPcache safe store of the local
	 *                             approved content fingerprint store (created lazily)
	 */
	private $local_content_store = null;

	/**
	 * @var array<int, string>|null Safe CDN domain list (loaded lazily)
	 */
	private $safe_cdn_domains = null;

	/**
	 * Constructor
	 *
	 * @param WhitelistFeedInterface|null $feed     Feed whitelist source; without it no feed data is merged.
	 * @param string|null              $data_dir    Bundled data directory; a missing
	 *                                              db-whitelist subdirectory loads nothing.
	 *                                              Default: <package>/data.
	 */
	public function __construct( ?WhitelistFeedInterface $feed = null, ?string $data_dir = null ) {
		/**
		 * Path assignments only: the whitelists load lazily through the existing null guards of the accessor methods, the
		 * directory is created only in the write path.
		 */
		$this->data_dir                     = rtrim( $data_dir ?? dirname( __DIR__, 2 ) . '/data', '/\\' );
		$this->whitelist_option             = \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'db_whitelist' );
		$this->user_whitelist_file          = \ReportedIP\Scanner\Engine\Storage\StoragePaths::baseDir() . '/db-whitelist/user-db-whitelist.php';
		$this->local_content_whitelist_file = \ReportedIP\Scanner\Engine\Storage\StoragePaths::baseDir() . '/db-whitelist/feed-content-whitelist-local.php';
		$this->feed_client                  = $feed;
	}

	/**
	 * @var VerdictProviderInterface|null Verdict store
	 */
	private $verdict_cache = null;

	/**
	 * Gets the verdict store lazily.
	 *
	 * Since 6.5.30 neither approvals nor malware verdicts exist as a feed file on the installation. Whatever is stored here
	 * this installation asked for itself through the lookup route, which keeps parity with the file path in
	 * WhitelistManager::verdict_cache().
	 *
	 * @return VerdictProviderInterface NullVerdictProvider until the host sets one.
	 */
	public function verdict_cache() {
		if ( $this->verdict_cache === null ) {
			$this->verdict_cache = new NullVerdictProvider();
		}

		return $this->verdict_cache;
	}

	/**
	 * Sets the verdict store (tests and dependency injection).
	 *
	 * @param VerdictProviderInterface $cache Verdict store.
	 * @return void
	 */
	public function set_verdict_cache( VerdictProviderInterface $cache ) {
		$this->verdict_cache = $cache;
	}

	/**
	 * Checks whether a content fingerprint is approved (feed data OR the local store from batch verification and operator
	 * whitelisting).
	 *
	 * @param string $fingerprint 32-Hex-Content-Fingerprint
	 * @return bool True when the fingerprint is approved.
	 */
	public function isContentFingerprintApproved( $fingerprint ) {
		$fingerprint = strtolower( (string) $fingerprint );
		if ( $fingerprint === '' ) {
			return false;
		}

		if ( $this->local_content_whitelist === null ) {
			$this->local_content_whitelist = $this->load_local_content_whitelist();
		}
		if ( isset( $this->local_content_whitelist[ $fingerprint ] ) ) {
			return true;
		}

		return $this->verdict_cache()->contentVerdict( $fingerprint ) === 'approved';
	}

	/**
	 * Checks whether a content fingerprint is listed as confirmed malware in the verdict feed (rejected escalates to
	 * critical).
	 *
	 * @param string $fingerprint 32-Hex-Content-Fingerprint
	 * @return bool True when the fingerprint is confirmed as malware.
	 */
	public function isKnownMalwareContentFingerprint( $fingerprint ) {
		$fingerprint = strtolower( (string) $fingerprint );
		if ( $fingerprint === '' ) {
			return false;
		}

		return $this->verdict_cache()->contentVerdict( $fingerprint ) === 'rejected';
	}

	/**
	 * Returns the verdict info (reason/customer_note/source) of a confirmed malware content fingerprint from the feed, so
	 * the customer facing plain text written by the server can be passed through to the database scan report.
	 *
	 * @param string $fingerprint 32-Hex-Content-Fingerprint
	 * @return array<string, string> {reason, customer_note, source} (empty when unknown).
	 */
	public function getMalwareContentFingerprintInfo( $fingerprint ) {
		$fingerprint = strtolower( (string) $fingerprint );
		if ( $fingerprint === '' ) {
			return array(
				'reason'        => '',
				'customer_note' => '',
				'source'        => '',
			);
		}

		$meta = $this->verdict_cache()->contentVerdictMeta( $fingerprint );

		return array(
			'reason'        => '',
			'customer_note' => (string) ( $meta['customer_note'] ?? '' ),
			'source'        => (string) ( $meta['source'] ?? '' ),
		);
	}

	/**
	 * Adds a content fingerprint to the local approved store (batch verification 'approved' plus operator whitelisting).
	 *
	 * The store is kept apart from the feed data (feed-content-whitelist-local.php) and is never overwritten by the feed.
	 *
	 * @param string $fingerprint 32-Hex-Content-Fingerprint
	 * @return bool True on success (including an entry that already exists).
	 */
	public function addApprovedContentFingerprint( $fingerprint ) {
		$fingerprint = strtolower( (string) $fingerprint );
		if ( preg_match( '/^[a-f0-9]{32}$/', $fingerprint ) !== 1 ) {
			return false;
		}

		if ( $this->local_content_whitelist === null ) {
			$this->local_content_whitelist = $this->load_local_content_whitelist();
		}

		if ( isset( $this->local_content_whitelist[ $fingerprint ] ) ) {
			return true;
		}

		$this->local_content_whitelist[ $fingerprint ] = true;

		/**
		 * Read-modify-write under lock: the store is written fingerprint by fingerprint during the scan, parallel chunks must
		 * not overwrite each other's entries.
		 */
		return $this->local_content_store()->mutate(
			function ( array $stored ) use ( $fingerprint ) {
				$set                 = $this->normalize_fingerprint_list( $stored );
				$set[ $fingerprint ] = true;

				return array_keys( $set );
			}
		);
	}

	/**
	 * Loads the local approved content fingerprint store as a set.
	 *
	 * @return array<string, bool> Fingerprint => true
	 */
	private function load_local_content_whitelist() {
		return $this->normalize_fingerprint_list( $this->local_content_store()->load() );
	}

	/**
	 * Normalizes a fingerprint list (strings) into a set.
	 *
	 * @param array<mixed> $stored Raw list from the store.
	 * @return array<string, bool> Fingerprint => true
	 */
	private function normalize_fingerprint_list( array $stored ) {
		$set = array();

		foreach ( $stored as $entry ) {
			if ( is_string( $entry ) && $entry !== '' ) {
				$set[ strtolower( $entry ) ] = true;
			}
		}

		return $set;
	}

	/**
	 * Ensure user whitelist directory exists with protection
	 */
	private function ensure_user_whitelist_directory() {
		$base_dir      = \ReportedIP\Scanner\Engine\Storage\StoragePaths::baseDir() . '/';
		$whitelist_dir = $base_dir . 'db-whitelist/';

		if ( ! file_exists( $base_dir ) ) {
			wp_mkdir_p( $base_dir );
		}
		\ReportedIP\Scanner\Engine\Storage\DirectoryGuard::protect( $base_dir );

		if ( ! file_exists( $whitelist_dir ) ) {
			wp_mkdir_p( $whitelist_dir );
		}
		\ReportedIP\Scanner\Engine\Storage\DirectoryGuard::protect( $whitelist_dir );
	}

	/**
	 * Load whitelist from database
	 */
	private function load_whitelist() {
		$this->whitelist = $this->load_user_whitelist_from_file();

		if ( ! is_array( $this->whitelist ) ) {
			$this->whitelist = array();
		}

		$this->migrate_option_id_keys();
	}

	/**
	 * Option approvals stored before 1.0.7 are keyed by option_id (option_<id>_<pattern>). The first load moves each one to
	 * the name of its option (option_<name>_<pattern>), so it survives a transient written again under a new id, and drops a
	 * key whose option is gone (option ids are not reused). It runs once per site (host option MIGRATED_OPTION): later loads
	 * ask the database nothing and never read a key of an option named only with digits as an old id key. A failed query or
	 * write migrates nothing and leaves the flag unset.
	 *
	 * @return void
	 */
	private function migrate_option_id_keys() {
		global $wpdb;

		$flag = \ReportedIP\Scanner\Engine\Runtime::host()->optionName( self::MIGRATED_OPTION );
		if ( get_option( $flag ) || ! is_object( $wpdb ) ) {
			return;
		}

		$legacy = array();
		foreach ( array_keys( $this->whitelist ) as $key ) {
			if ( preg_match( self::OPTION_ID_KEY, (string) $key, $m ) === 1 ) {
				$legacy[ (string) $key ] = array( (int) $m[1], $m[2] );
			}
		}

		$moves = array();
		if ( $legacy !== array() ) {
			$ids  = array_values( array_unique( array_column( $legacy, 0 ) ) );
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT option_id, option_name FROM {$wpdb->options} WHERE option_id IN (" . implode( ',', array_fill( 0, count( $ids ), '%d' ) ) . ')', $ids ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
			if ( ! is_array( $rows ) ) {
				return;
			}
			$names = array_column( $rows, 'option_name', 'option_id' );
			foreach ( $legacy as $key => list( $id, $pattern ) ) {
				$moves[ $key ] = isset( $names[ $id ] ) && $names[ $id ] !== '' ? 'option_' . $names[ $id ] . '_' . $pattern : '';
			}
		}

		$move = static function ( array $whitelist ) use ( $moves ) {
			foreach ( $moves as $old => $new ) {
				if ( isset( $whitelist[ $old ] ) ) {
					if ( $new !== '' ) {
						$whitelist[ $new ] = $whitelist[ $old ];
					}
					unset( $whitelist[ $old ] );
				}
			}

			return $whitelist;
		};

		if ( $moves !== array() ) {
			if ( ! $this->user_store()->mutate( $move ) ) {
				return;
			}
			$this->whitelist = $move( $this->whitelist );
		}
		update_option( $flag, 1, false );
	}

	/**
	 * Load user whitelist from persistent file
	 *
	 * @return array User whitelist
	 */
	private function load_user_whitelist_from_file() {
		if ( file_exists( $this->user_whitelist_file ) ) {
			return $this->user_store()->load();
		}

		$option_whitelist = get_option( $this->whitelist_option, array() );
		if ( is_array( $option_whitelist ) && ! empty( $option_whitelist ) ) {
			$this->save_user_whitelist_to_file( $option_whitelist );
			return $option_whitelist;
		}

		return array();
	}

	/**
	 * Save user whitelist to persistent file
	 *
	 * @param array $whitelist Whitelist data
	 * @return bool Success status
	 */
	private function save_user_whitelist_to_file( $whitelist ) {
		return $this->user_store()->save( $whitelist );
	}

	/**
	 * Gets the OPcache safe store of the user DB whitelist lazily.
	 *
	 * @return GuardedArrayStore
	 */
	private function user_store() {
		if ( $this->user_store === null ) {
			$manager          = $this;
			$this->user_store = new GuardedArrayStore(
				$this->user_whitelist_file,
				function () use ( $manager ) {
					$manager->ensure_user_whitelist_directory();
				}
			);
		}

		return $this->user_store;
	}

	/**
	 * Gets the OPcache safe store of the local approved content fingerprints lazily.
	 *
	 * @return GuardedArrayStore
	 */
	private function local_content_store() {
		if ( $this->local_content_store === null ) {
			$manager                   = $this;
			$this->local_content_store = new GuardedArrayStore(
				$this->local_content_whitelist_file,
				function () use ( $manager ) {
					$manager->ensure_user_whitelist_directory();
				}
			);
		}

		return $this->local_content_store;
	}

	/**
	 * Load default whitelist from the bundled PHP array files plus the feed.
	 *
	 * Missing bundled files load nothing; the feed is merged either way.
	 */
	private function load_default_whitelist() {
		return $this->load_default_whitelist_from_php();
	}

	/**
	 * Load default whitelist from new PHP array structure
	 */
	private function load_default_whitelist_from_php() {
		$this->default_whitelist     = array();
		$this->post_content_patterns = array(
			'iframe_domains'       => array(),
			'script_domains'       => array(),
			'script_code_patterns' => array(),
			'iframe_code_patterns' => array(),
		);

		$options_file = $this->data_dir . '/db-whitelist/options.php';
		if ( file_exists( $options_file ) ) {
			$options = include $options_file;
			if ( is_array( $options ) ) {
				$this->default_whitelist = array_merge( $this->default_whitelist, $options );
			}
		}

		$crons_file = $this->data_dir . '/db-whitelist/crons.php';
		if ( file_exists( $crons_file ) ) {
			$crons = include $crons_file;
			if ( is_array( $crons ) ) {
				$this->default_whitelist = array_merge( $this->default_whitelist, $crons );
			}
		}

		$iframe_domains_file = $this->data_dir . '/db-whitelist/iframe-domains.php';
		if ( file_exists( $iframe_domains_file ) ) {
			$domains = include $iframe_domains_file;
			if ( is_array( $domains ) ) {
				$this->post_content_patterns['iframe_domains'] = $domains;
			}
		}

		$script_domains_file = $this->data_dir . '/db-whitelist/script-domains.php';
		if ( file_exists( $script_domains_file ) ) {
			$domains = include $script_domains_file;
			if ( is_array( $domains ) ) {
				$this->post_content_patterns['script_domains'] = $domains;
			}
		}

		$script_patterns_file = $this->data_dir . '/db-whitelist/script-patterns.php';
		if ( file_exists( $script_patterns_file ) ) {
			$patterns = include $script_patterns_file;
			if ( is_array( $patterns ) ) {
				$this->post_content_patterns['script_code_patterns'] = $patterns;
			}
		}

		$iframe_patterns_file = $this->data_dir . '/db-whitelist/iframe-patterns.php';
		if ( file_exists( $iframe_patterns_file ) ) {
			$patterns = include $iframe_patterns_file;
			if ( is_array( $patterns ) ) {
				$this->post_content_patterns['iframe_code_patterns'] = $patterns;
			}
		}

		$this->merge_feed_db_whitelist();

		return ! empty( $this->default_whitelist ) || ! empty( array_filter( $this->post_content_patterns ) );
	}

	/**
	 * Mapping of the feed stores to the categories of this manager.
	 *
	 * The store ID of the feed matches the file name in the package, while the internal categories are named differently:
	 * without this table the centrally maintained data would go nowhere.
	 *
	 * @var array<string, string>
	 */
	private const FEED_BUCKET_MAP = array(
		'options'         => 'default',
		'crons'           => 'default',
		'iframe-domains'  => 'iframe_domains',
		'script-domains'  => 'script_domains',
		'script-patterns' => 'script_code_patterns',
		'iframe-patterns' => 'iframe_code_patterns',
	);

	/**
	 * Layers the centrally maintained database whitelist over the package data.
	 *
	 * If the feed store is missing (never synchronized, feed disabled), the package data stays in place: false positive
	 * suppression must not depend on it.
	 *
	 * @return void
	 */
	private function merge_feed_db_whitelist() {
		$entries = $this->feed_client !== null ? $this->feed_client->dbWhitelist() : array();

		if ( $entries === array() ) {
			return;
		}

		/**
		 * Patterns are indexed by type and pattern instead of appended: the feed carries the same entries as the package, so
		 * plain appending would double the data on every sync.
		 */
		$indexed = array();
		foreach ( $this->post_content_patterns as $category => $patterns ) {
			foreach ( (array) $patterns as $pattern ) {
				if ( is_array( $pattern ) && ! empty( $pattern['pattern'] ) ) {
					$indexed[ $category ][ $this->feed_pattern_key( $pattern ) ] = $pattern;
				}
			}
		}

		foreach ( $entries as $entry ) {
			if ( ! is_array( $entry ) || empty( $entry['bucket'] ) ) {
				continue;
			}

			$bucket = (string) $entry['bucket'];
			if ( ! isset( self::FEED_BUCKET_MAP[ $bucket ] ) ) {
				continue;
			}

			$category = self::FEED_BUCKET_MAP[ $bucket ];
			$payload  = $this->strip_feed_meta( $entry );

			if ( $category === 'default' ) {
				if ( ! empty( $entry['entry_key'] ) && is_string( $entry['entry_key'] ) ) {
					$this->default_whitelist[ $entry['entry_key'] ] = $payload;
				}
				continue;
			}

			if ( ! empty( $payload['pattern'] ) ) {
				$indexed[ $category ][ $this->feed_pattern_key( $payload ) ] = $payload;
			}
		}

		foreach ( $indexed as $category => $patterns ) {
			$this->post_content_patterns[ $category ] = array_values( $patterns );
		}
	}

	/**
	 * Identity of a content pattern (type plus pattern).
	 *
	 * @param array<string, mixed> $entry Pattern entry.
	 * @return string
	 */
	private function feed_pattern_key( array $entry ) {
		$type = isset( $entry['type'] ) ? (string) $entry['type'] : 'exact';

		return $type . '|' . (string) $entry['pattern'];
	}

	/**
	 * Removes the transport fields of the feed.
	 *
	 * ID, store and identifier serve distribution only and do not belong in the payload data.
	 *
	 * @param array<string, mixed> $entry Feed entry.
	 * @return array<string, mixed>
	 */
	private function strip_feed_meta( array $entry ) {
		unset( $entry['id'], $entry['bucket'], $entry['entry_key'], $entry['disabled'] );

		return $entry;
	}

	/**
	 * The operator entries, like get_whitelist().
	 *
	 * Until 1.0.0 this returned the default whitelist of the package and the feed, and engine 1.0.1 removed it. It is
	 * back as an alias, so a host on ^1.0 does not fail, but feed entries never leave the engine: the scan reads them
	 * through is_default_whitelisted() and is_post_content_whitelisted().
	 *
	 * @deprecated 1.0.1 Use get_whitelist().
	 *
	 * @return array Operator entries by key.
	 */
	public function get_default_whitelist() {
		if ( function_exists( '_deprecated_function' ) ) {
			_deprecated_function( __METHOD__, '1.0.1', 'get_whitelist()' );
		}

		return $this->get_whitelist();
	}

	/**
	 * Check if finding matches default whitelist pattern
	 *
	 * @param string $key Finding key (e.g., option_123_base64_decode)
	 * @param string $identifier Option name or cron hook (optional, for direct check)
	 * @return bool True if matches default whitelist
	 */
	public function is_default_whitelisted( $key, $identifier = null ) {
		/**
		 * Lazy reload: without an eager load in the constructor the default whitelist would otherwise never be available (false
		 * positives).
		 */
		if ( $this->default_whitelist === null ) {
			$this->load_default_whitelist();
		}

		if ( empty( $this->default_whitelist ) ) {
			return false;
		}

		if ( $identifier !== null ) {
			return isset( $this->default_whitelist[ $identifier ] );
		}

		return false;
	}

	/**
	 * Check if finding is whitelisted
	 *
	 * @param string $key Finding key
	 * @return bool True if whitelisted
	 */
	public function is_whitelisted( $key ) {
		if ( $this->whitelist === null ) {
			$this->load_whitelist();
		}

		if ( isset( $this->whitelist[ $key ] ) ) {
			return true;
		}

		return $this->is_default_whitelisted( $key );
	}

	/**
	 * Add finding to whitelist
	 *
	 * @param string $key Finding key
	 * @param string $reason Reason for whitelisting
	 * @return bool True on success
	 */
	public function add_to_whitelist( $key, $reason = '' ) {
		if ( $this->whitelist === null ) {
			/** Also loads and migrates the stored options into the file, so it must run BEFORE mutate(). */
			$this->load_whitelist();
		}

		$entry = array(
			'added_at' => current_time( 'mysql' ),
			'added_by' => get_current_user_id(),
			'reason'   => sanitize_text_field( $reason ),
		);

		$saved = $this->user_store()->mutate(
			function ( array $whitelist ) use ( $key, $entry ) {
				$whitelist[ $key ] = $entry;

				return $whitelist;
			}
		);

		if ( $saved ) {
			$this->whitelist[ $key ] = $entry;
		}

		return $saved;
	}

	/**
	 * Remove finding from whitelist
	 *
	 * @param string $key Finding key
	 * @return bool True on success
	 */
	public function remove_from_whitelist( $key ) {
		if ( $this->whitelist === null ) {
			$this->load_whitelist();
		}

		if ( ! isset( $this->whitelist[ $key ] ) ) {
			return false;
		}

		unset( $this->whitelist[ $key ] );

		return $this->user_store()->mutate(
			function ( array $whitelist ) use ( $key ) {
				unset( $whitelist[ $key ] );

				return $whitelist;
			}
		);
	}

	/**
	 * Get all whitelisted items
	 *
	 * @return array Whitelist
	 */
	public function get_whitelist() {
		if ( $this->whitelist === null ) {
			$this->load_whitelist();
		}

		return $this->whitelist;
	}

	/**
	 * Clear entire whitelist
	 *
	 * @return bool True on success
	 */
	public function clear_whitelist() {
		$this->whitelist = array();
		return $this->save_user_whitelist_to_file( array() );
	}

	/**
	 * Get whitelist count
	 *
	 * @return int Number of whitelisted items
	 */
	public function get_count() {
		if ( $this->whitelist === null ) {
			$this->load_whitelist();
		}

		return count( $this->whitelist );
	}

	/**
	 * Checks whether a host belongs to the safe CDN list.
	 *
	 * Matching: the host is exactly one of the listed domains OR a subdomain of one (host ends with '.' . domain), case
	 * insensitive.
	 *
	 * @param string $host Host name (without scheme or path).
	 * @return bool True when the host counts as a safe CDN.
	 */
	public function isSafeCdnHost( $host ) {
		$host = strtolower( trim( (string) $host ) );
		if ( $host === '' ) {
			return false;
		}

		if ( $this->safe_cdn_domains === null ) {
			$this->safe_cdn_domains = $this->load_safe_cdn_domains();
		}

		foreach ( $this->safe_cdn_domains as $domain ) {
			if ( $host === $domain ) {
				return true;
			}

			$suffix     = '.' . $domain;
			$suffix_len = strlen( $suffix );
			if ( strlen( $host ) > $suffix_len && substr_compare( $host, $suffix, -$suffix_len ) === 0 ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Loads the safe CDN domain list from the data file data/db-whitelist/safe-cdn-domains.php (same convention as the other
	 * db-whitelist data files).
	 *
	 * @return array<int, string> Domain list (lowercase)
	 */
	private function load_safe_cdn_domains() {
		$domains = array();

		$file = $this->data_dir . '/db-whitelist/safe-cdn-domains.php';
		if ( file_exists( $file ) ) {
			$list = include $file;
			if ( is_array( $list ) ) {
				foreach ( $list as $domain ) {
					if ( is_string( $domain ) && $domain !== '' ) {
						$domains[] = strtolower( $domain );
					}
				}
			}
		}

		/**
		 * Centrally maintained domains are added. They are single values in the feed because the package file is a plain string
		 * list.
		 */
		foreach ( $this->feed_client !== null ? $this->feed_client->dbWhitelist() : array() as $entry ) {
			if ( ! is_array( $entry ) || 'safe-cdn-domains' !== ( $entry['bucket'] ?? '' ) ) {
				continue;
			}

			if ( ! empty( $entry['value'] ) && is_string( $entry['value'] ) ) {
				$domains[] = strtolower( $entry['value'] );
			}
		}

		return array_values( array_unique( $domains ) );
	}

	/**
	 * Check if post content is whitelisted based on patterns
	 *
	 * @param string $content Post content to check
	 * @param string $pattern_type Pattern type (script_tag, iframe_tag, etc.)
	 * @return bool True if content matches whitelisted patterns
	 */
	public function is_post_content_whitelisted( $content, $pattern_type ) {
		if ( $this->post_content_patterns === null ) {
			$this->load_default_whitelist();
		}

		if ( empty( $this->post_content_patterns ) ) {
			return false;
		}

		if ( $pattern_type === 'iframe_tag' ) {
			return $this->check_iframe_whitelist( $content );
		} elseif ( $pattern_type === 'script_tag' ) {
			return $this->check_script_whitelist( $content );
		}

		return false;
	}

	/**
	 * Check iframe content against whitelist
	 *
	 * @param string $content Content to check
	 * @return bool True if whitelisted
	 */
	private function check_iframe_whitelist( $content ) {
		$urls = $this->extract_iframe_urls( $content );

		if ( empty( $urls ) ) {
			return false;
		}

		$iframe_domains  = isset( $this->post_content_patterns['iframe_domains'] ) ? $this->post_content_patterns['iframe_domains'] : array();
		$iframe_patterns = isset( $this->post_content_patterns['iframe_code_patterns'] ) ? $this->post_content_patterns['iframe_code_patterns'] : array();

		foreach ( $urls as $url ) {
			if ( $this->is_url_whitelisted( $url, $iframe_domains ) ) {
				return true;
			}
		}

		foreach ( $iframe_patterns as $pattern_data ) {
			if ( $this->matches_pattern( $content, $pattern_data ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Check script content against whitelist
	 *
	 * A script with a source is approved by the script domains alone; the code patterns describe inline code, and a URL
	 * or attribute that happens to contain such a snippet approves nothing.
	 *
	 * @param string $content Content to check
	 * @return bool True if whitelisted
	 */
	private function check_script_whitelist( $content ) {
		$urls = $this->extract_script_urls( $content );

		$script_domains  = isset( $this->post_content_patterns['script_domains'] ) ? $this->post_content_patterns['script_domains'] : array();
		$script_patterns = isset( $this->post_content_patterns['script_code_patterns'] ) ? $this->post_content_patterns['script_code_patterns'] : array();

		foreach ( $urls as $url ) {
			if ( $this->is_url_whitelisted( $url, $script_domains ) ) {
				return true;
			}
		}
		if ( $urls !== array() ) {
			return false;
		}

		foreach ( $script_patterns as $pattern_data ) {
			if ( $this->matches_pattern( $content, $pattern_data ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Extract iframe URLs from content
	 *
	 * @param string $content Content to extract from
	 * @return array Array of URLs
	 */
	private function extract_iframe_urls( $content ) {
		$urls = array();

		if ( preg_match_all( '/<iframe[^>]+src=["\']([^"\']+)["\']/', $content, $matches ) ) {
			$urls = $matches[1];
		}

		return $urls;
	}

	/**
	 * Extract script URLs from content
	 *
	 * @param string $content Content to extract from
	 * @return array Array of URLs
	 */
	private function extract_script_urls( $content ) {
		$urls = array();

		if ( preg_match_all( '/<script[^>]+src=["\']([^"\']+)["\']/', $content, $matches ) ) {
			$urls = $matches[1];
		}

		return $urls;
	}

	/**
	 * Check if URL matches whitelisted domains
	 *
	 * @param string $url URL to check
	 * @param array $domain_list List of whitelisted domains
	 * @return bool True if whitelisted
	 */
	private function is_url_whitelisted( $url, $domain_list ) {
		if ( empty( $domain_list ) ) {
			return false;
		}

		$parsed_url = parse_url( $url );
		if ( ! isset( $parsed_url['host'] ) ) {
			return false;
		}

		$host     = $parsed_url['host'];
		$full_url = $url;

		foreach ( $domain_list as $domain_data ) {
			if ( ! isset( $domain_data['pattern'] ) || ! isset( $domain_data['type'] ) ) {
				continue;
			}

			$pattern = $domain_data['pattern'];
			$type    = $domain_data['type'];

			if ( $type === 'exact' ) {
				if ( self::url_matches_entry( $full_url, (string) $pattern ) ) {
					return true;
				}
			} elseif ( $type === 'contains' ) {
				if ( stripos( $full_url, $pattern ) !== false ) {
					return true;
				}
			} elseif ( $type === 'regex' ) {
				$regex = $this->prepare_regex( $pattern );
				if ( @preg_match( $regex, $full_url ) ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * Whether a URL loads from the host of an entry (host, or host and path), the way a browser reads the URL: the host
	 * itself or a subdomain of it, below the path of the entry when it has one.
	 *
	 * Userinfo (@) or a port other than 443 in the authority, and dot segments in the path, let the browser load
	 * something else than the host and path read here; such a URL matches no entry. A foreign host that carries the
	 * entry in its path, its query or as the start of its own name does not match either.
	 *
	 * @param string $url   Normalised URL.
	 * @param string $entry Host with an optional path, for example youtube.com/embed.
	 * @return bool
	 */
	public static function url_matches_entry( $url, $entry ) {
		$parts = explode( '/', strtolower( (string) preg_replace( '#^[a-z][a-z0-9+.-]*://#i', '', trim( $entry ) ) ), 2 );
		$below = isset( $parts[1] ) && trim( $parts[1], '/' ) !== '' ? '/' . trim( $parts[1], '/' ) : '';
		$host  = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		$path  = (string) wp_parse_url( $url, PHP_URL_PATH );
		if (
			$host === '' || $parts[0] === ''
			|| preg_match( '#^(?:https?:)?//([^/?\#]*)#i', $url, $authority ) !== 1
			|| preg_match( '/@|:(?!443$)/', $authority[1] ) === 1
			|| preg_match( '#(?:^|/)(?:\.|%2e){1,2}(?:/|$)#i', $path ) === 1
		) {
			return false;
		}

		return ( $host === $parts[0] || substr( $host, -strlen( '.' . $parts[0] ) ) === '.' . $parts[0] ) && ( $below === '' || strpos( $path . '/', $below . '/' ) === 0 );
	}

	/**
	 * Check if content matches a pattern
	 *
	 * @param string $content Content to check
	 * @param array $pattern_data Pattern data with type and pattern
	 * @return bool True if matches
	 */
	private function matches_pattern( $content, $pattern_data ) {
		if ( ! isset( $pattern_data['pattern'] ) || ! isset( $pattern_data['type'] ) ) {
			return false;
		}

		$pattern = $pattern_data['pattern'];
		$type    = $pattern_data['type'];

		if ( $type === 'regex' ) {
			$regex = $this->prepare_regex( $pattern );
			return @preg_match( $regex, $content ) === 1;
		} elseif ( $type === 'exact' ) {
			return stripos( $content, $pattern ) !== false;
		} elseif ( $type === 'contains' ) {
			return stripos( $content, $pattern ) !== false;
		}

		return false;
	}

	/**
	 * Prepare regex pattern (handle if it's already delimited or not)
	 *
	 * @param string $pattern Pattern string
	 * @return string Regex pattern with delimiters
	 */
	private function prepare_regex( $pattern ) {
		if ( preg_match( '/^\/.*\/[a-z]*$/i', $pattern ) ) {
			return $pattern;
		}

		return '/' . preg_quote( $pattern, '/' ) . '/i';
	}

	/**
	 * Export selected findings as JSON for API import
	 *
	 * @param array $finding_keys Array of finding keys to export
	 * @return string JSON formatted export
	 */
	public function export_json( $finding_keys ) {
		if ( empty( $finding_keys ) || ! is_array( $finding_keys ) ) {
			return '';
		}

		/**
		 * Read through the central getter (transient to file fallback chain), not directly past the legacy transient.
		 */
		$scan_result = DatabaseScanner::lastResult();

		if ( empty( $scan_result ) ) {
			return '';
		}

		$categories = isset( $scan_result['categories'] ) ? $scan_result['categories'] : array();
		$findings   = array();

		foreach ( $categories as $category_name => $category_findings ) {
			foreach ( $category_findings as $finding ) {
				if ( ! isset( $finding['whitelist_key'] ) || ! in_array( $finding['whitelist_key'], $finding_keys ) ) {
					continue;
				}

				$export_finding = array(
					'type'       => $category_name,
					'identifier' => '',
					'pattern'    => isset( $finding['pattern'] ) ? $finding['pattern'] : '',
					'reason'     => 'False positive reported from ' . get_site_url(),
				);

				if ( $category_name === 'options' && isset( $finding['option_name'] ) ) {
					$export_finding['identifier'] = $finding['option_name'];
				} elseif ( $category_name === 'crons' && isset( $finding['hook'] ) ) {
					$export_finding['identifier'] = $finding['hook'];
				} elseif ( $category_name === 'posts' && isset( $finding['post_id'] ) ) {
					$export_finding['identifier'] = 'post_' . $finding['post_id'];
					$export_finding['context']    = isset( $finding['context'] ) ? substr( $finding['context'], 0, 500 ) : '';
				} elseif ( $category_name === 'users' && isset( $finding['user_id'] ) ) {
					$export_finding['identifier'] = 'user_' . $finding['user_id'];
				}

				if ( ! empty( $export_finding['identifier'] ) ) {
					$findings[] = $export_finding;
				}
			}
		}

		$export = array(
			'type'     => 'db_whitelist',
			'version'  => '1.0',
			'site'     => get_site_url(),
			'exported' => current_time( 'mysql' ),
			'findings' => $findings,
		);

		return wp_json_encode( $export, JSON_PRETTY_PRINT );
	}

	/**
	 * Exports the user whitelist in the format import_json() reads, one finding per key.
	 *
	 * The key splits at its first underscore (post_42_pattern becomes type post, identifier 42_pattern), which is the inverse
	 * of the key import_json() builds. Keys without an identifier cannot be rebuilt and stay out.
	 *
	 * @return string JSON formatted export
	 */
	public function export_whitelist_json() {
		$findings = array();
		foreach ( $this->get_whitelist() as $key => $entry ) {
			$parts = explode( '_', (string) $key, 2 );
			if ( count( $parts ) !== 2 || $parts[1] === '' ) {
				continue;
			}

			$findings[] = array(
				'type'       => $parts[0],
				'identifier' => $parts[1],
				'reason'     => isset( $entry['reason'] ) ? (string) $entry['reason'] : '',
			);
		}

		$export = array(
			'type'     => 'db_whitelist',
			'version'  => '1.0',
			'site'     => get_site_url(),
			'exported' => current_time( 'mysql' ),
			'findings' => $findings,
		);

		return wp_json_encode( $export, JSON_PRETTY_PRINT );
	}

	/**
	 * Import database whitelist from JSON format
	 *
	 * Each entry must build a key the scanner builds itself (KEY_PATTERN) of at most MAX_KEY_LENGTH characters; the reason
	 * is sanitised and cut to MAX_REASON_LENGTH. Entries that fail are skipped.
	 *
	 * @param string $json JSON string
	 * @return array Import results
	 */
	public function import_json( $json ) {
		$data = json_decode( $json, true );

		if ( json_last_error() !== JSON_ERROR_NONE ) {
			return array(
				'success'  => false,
				'imported' => 0,
				'skipped'  => 0,
				'errors'   => array( 'Invalid JSON format: ' . json_last_error_msg() ),
			);
		}

		if ( ! isset( $data['type'] ) || $data['type'] !== 'db_whitelist' ) {
			return array(
				'success'  => false,
				'imported' => 0,
				'skipped'  => 0,
				'errors'   => array( 'Invalid whitelist type. Expected "db_whitelist"' ),
			);
		}

		if ( ! isset( $data['findings'] ) || ! is_array( $data['findings'] ) ) {
			return array(
				'success'  => false,
				'imported' => 0,
				'skipped'  => 0,
				'errors'   => array( 'Missing or invalid findings array' ),
			);
		}

		if ( $this->whitelist === null ) {
			$this->load_whitelist();
		}

		$imported = 0;
		$skipped  = 0;
		$errors   = array();
		$entries  = array();

		foreach ( $data['findings'] as $finding ) {
			if ( ! is_array( $finding ) || ! isset( $finding['type'], $finding['identifier'] ) || ! is_string( $finding['type'] ) || ! is_string( $finding['identifier'] ) || $finding['type'] === '' || $finding['identifier'] === '' || ( ! empty( $finding['pattern'] ) && ! is_string( $finding['pattern'] ) ) ) {
				++$skipped;
				continue;
			}

			$key = $finding['type'] . '_' . $finding['identifier'];
			if ( ! empty( $finding['pattern'] ) ) {
				$key .= '_' . $finding['pattern'];
			}

			if ( strlen( $key ) > self::MAX_KEY_LENGTH || preg_match( self::KEY_PATTERN, $key ) !== 1 || isset( $this->whitelist[ $key ] ) || isset( $entries[ $key ] ) ) {
				++$skipped;
				continue;
			}

			$reason          = isset( $finding['reason'] ) && is_string( $finding['reason'] ) ? $finding['reason'] : 'Imported from JSON';
			$entries[ $key ] = array(
				'added_at' => current_time( 'mysql' ),
				'added_by' => get_current_user_id(),
				'reason'   => mb_substr( sanitize_text_field( $reason ), 0, self::MAX_REASON_LENGTH ),
				'source'   => 'import',
			);

			++$imported;
		}

		if ( $imported > 0 ) {
			$saved = $this->user_store()->mutate(
				function ( array $whitelist ) use ( $entries ) {
					foreach ( $entries as $key => $entry ) {
						$whitelist[ $key ] = $entry;
					}

					return $whitelist;
				}
			);

			if ( $saved ) {
				foreach ( $entries as $key => $entry ) {
					$this->whitelist[ $key ] = $entry;
				}
			} else {
				$errors[] = 'Failed to save imported whitelist';
			}
		}

		return array(
			'success'  => empty( $errors ),
			'imported' => $imported,
			'skipped'  => $skipped,
			'errors'   => $errors,
		);
	}
}
