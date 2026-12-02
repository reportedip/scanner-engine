<?php
/**
 * Whitelist and checksum management for the malware scanner.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Whitelist
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

namespace ReportedIP\Scanner\Engine\Whitelist;

use ReportedIP\Scanner\Engine\Contracts\ThemeChecksumsInterface;
use ReportedIP\Scanner\Engine\Contracts\VerdictProviderInterface;
use ReportedIP\Scanner\Engine\Contracts\WhitelistFeedInterface;
use ReportedIP\Scanner\Engine\Storage\GuardedArrayStore;
use ReportedIP\Scanner\Engine\Verification\NullVerdictProvider;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Handles whitelist management and hash verification.
 *
 * Manages whitelisted files using MD5 hashes to prevent false positives. Integrates with the WordPress core checksums
 * API and maintains the local whitelist.
 *
 * The public API keeps the snake_case method names of the legacy class, so a class alias shim in the host stays backward
 * compatible.
 */
class WhitelistManager {

	/**
	 * Longest path an imported entry may carry, in characters.
	 */
	public const MAX_PATH_LENGTH = 1024;

	/**
	 * Longest reason an entry keeps, in characters; a longer imported reason is cut.
	 */
	public const MAX_REASON_LENGTH = 200;

	/**
	 * How long a "no checksum set" answer holds before the set is asked again. wordpress.org publishes the set of a new
	 * release some hours after it, so a whole day kept the files of an update day without their set.
	 */
	private const NO_SET_MARKER_TTL = 2 * HOUR_IN_SECONDS;

	/**
	 * How long after an update a wordpress.org plugin without the set of its release waits for it (checksums_pending).
	 */
	private const PENDING_RELEASE_WINDOW = 2 * DAY_IN_SECONDS;

	/**
	 * Files PHP runs, by path.
	 */
	private const CODE_FILE = '/\.(php\d?|phtml|phar)$/i';


	/**
	 * @var array Loaded whitelist entries
	 */
	private $whitelist = array();

	/**
	 * @var array WordPress Core checksums
	 */
	private $core_checksums = array();

	/**
	 * @var array Plugin checksums from WordPress.org
	 */
	private $plugin_checksums = array();

	/**
	 * @var array<string, array<string, mixed>> Theme checksums from the provider, by theme folder.
	 */
	private $theme_checksums = array();

	/**
	 * @var array<string, array<string, mixed>|null> Decoded kept checksum files by path, read once per instance.
	 */
	private $kept_sets = array();

	/**
	 * @var array<string, string>|null Folder of each installed theme by slug, normalized with a trailing slash, longest first.
	 */
	private $theme_dirs = null;

	/**
	 * @var bool Whether the theme checksums are loaded.
	 */
	private $theme_checksums_loaded = false;

	/**
	 * @var ThemeChecksumsInterface|null Source of theme checksums; without one themes are checked for findings only.
	 */
	private $theme_provider = null;

	/**
	 * @var string Path to data directory (new structure)
	 */
	private $data_dir;

	/**
	 * @var string Path to persistent user whitelist file
	 */
	private $user_whitelist_file;

	/**
	 * @var string Path to checksums cache directory
	 */
	private $checksums_dir;

	/**
	 * @var bool Whether the whitelist and patterns are loaded.
	 */
	private $whitelist_loaded = false;

	/**
	 * @var bool Whether the core checksums are loaded.
	 */
	private $core_checksums_loaded = false;

	/**
	 * @var bool Whether the plugin checksums are loaded.
	 */
	private $plugin_checksums_loaded = false;

	/**
	 * @var bool Whether checksums may be fetched over HTTP.
	 *
	 * While the scanning chunks of the resumable scan run, fetching is disabled: cache hits still load, cache misses land in
	 * the pending list and are fetched in the verifying phase.
	 */
	private $checksum_fetch_enabled = true;

	/**
	 * @var array<string, bool> Queued checksum slugs (set), format
	 *                          'plugin:<slug>' | 'theme:<slug>' | 'core'
	 */
	private $pending_checksum_slugs = array();

	/**
	 * @var array<string, bool> Slug keys ('plugin:<slug>' | 'theme:<slug>' | 'core') whose wp.org checksum request failed
	 *                          without an answer (transport error or a status other than 200 and 404).
	 */
	private $checksum_outages = array();

	/**
	 * @var array<string, bool> Normalized paths that stayed unverified because the checksums of their slug were unavailable.
	 */
	private $unverifiable_files = array();

	/**
	 * @var string Reason of the latest checksum outage (error message or HTTP status), empty without one.
	 */
	private $checksum_outage_reason = '';

	/**
	 * @var WhitelistFeedInterface|null Feed whitelist source; null means no feed data.
	 */
	private $feed_client;

	/**
	 * @var GuardedArrayStore|null OPcache safe store of the user whitelist (created lazily).
	 */
	private $user_store = null;

	/**
	 * Local verdict store.
	 *
	 * @var VerdictProviderInterface|null
	 */
	private $verdict_cache = null;

	/**
	 * Constructor, path assignments only.
	 *
	 * The whitelist and the checksums load lazily through the ensure_*_loaded() methods; directories are created only in the
	 * write paths.
	 *
	 * @param WhitelistFeedInterface|null $feed     Feed whitelist source; without it no feed data is merged.
	 * @param string|null              $data_dir    Bundled data directory; a missing
	 *                                              whitelist subdirectory loads nothing.
	 *                                              Default: <package>/data.
	 */
	public function __construct( ?WhitelistFeedInterface $feed = null, ?string $data_dir = null ) {
		$this->data_dir            = rtrim( $data_dir ?? dirname( __DIR__, 2 ) . '/data', '/\\' );
		$this->user_whitelist_file = \ReportedIP\Scanner\Engine\Storage\StoragePaths::baseDir() . '/whitelist/user-file-whitelist.php';
		$this->checksums_dir       = \ReportedIP\Scanner\Engine\Storage\StoragePaths::baseDir() . '/checksums/';
		$this->feed_client         = $feed;
	}

	/**
	 * Checks whether a file hash is approved through the verdict feed.
	 *
	 * Additional hash whitelist source BEFORE the user whitelist: the feed file is replaced wholesale by the server and
	 * never clobbers operator entries.
	 *
	 * @param string $hash MD5 hash of the file.
	 * @return bool True when the hash is listed as approved in the feed.
	 */
	/**
	 * Local verdict store of this installation.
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
	 * Is the hash approved?
	 *
	 * @param string $hash MD5 hash of the file.
	 * @return bool
	 */
	public function is_feed_approved_hash( $hash ) {
		$hash = strtolower( (string) $hash );
		if ( $hash === '' ) {
			return false;
		}

		/**
		 * Since 6.5.30 the source is the local verdict store, no longer the approval list distributed by the server. It holds
		 * only verdicts for files of this installation that the scanner asked for itself.
		 */
		return $this->verdict_cache()->fileVerdict( $hash ) === 'approved';
	}

	/**
	 * Checks whether a file hash is listed as confirmed malware in the verdict feed (rejected means severity critical
	 * without a verification roundtrip).
	 *
	 * @param string $hash MD5 hash of the file.
	 * @return bool True when the hash is confirmed as malware.
	 */
	public function is_known_malware_hash( $hash ) {
		$hash = strtolower( (string) $hash );
		if ( $hash === '' ) {
			return false;
		}

		return $this->verdict_cache()->fileVerdict( $hash ) === 'rejected';
	}

	/**
	 * Returns the verdict info (reason/customer_note/source) of a confirmed malware hash from the verdict store, so the
	 * customer facing plain text written by the central service can be passed through to the scan report. 'reason' stays
	 * empty on purpose: the internal reasoning contains model names and baseline sources and never leaves the central
	 * service.
	 *
	 * @param string $hash MD5 hash of the file.
	 * @return array<string, string> {reason, customer_note, source} (empty when unknown).
	 */
	public function get_feed_malware_info( $hash ) {
		$hash = strtolower( (string) $hash );
		if ( $hash === '' ) {
			return array(
				'reason'        => '',
				'customer_note' => '',
				'source'        => '',
			);
		}

		$meta = $this->verdict_cache()->fileVerdictMeta( $hash );

		return array(
			'reason'        => '',
			'customer_note' => (string) ( $meta['customer_note'] ?? '' ),
			'source'        => (string) ( $meta['source'] ?? '' ),
		);
	}

	/**
	 * Loads whitelist and patterns when needed (idempotent).
	 */
	private function ensure_whitelist_loaded() {
		if ( ! $this->whitelist_loaded ) {
			$this->whitelist_loaded = true;
			$this->load_whitelist();
		}
	}

	/**
	 * Loads the core checksums when needed (idempotent).
	 */
	private function ensure_core_checksums_loaded() {
		if ( ! $this->core_checksums_loaded ) {
			$this->core_checksums_loaded = true;
			$this->load_core_checksums();
		}
	}

	/**
	 * Loads the plugin checksums when needed (idempotent, creates the cache directory).
	 */
	private function ensure_plugin_checksums_loaded() {
		if ( ! $this->plugin_checksums_loaded ) {
			$this->plugin_checksums_loaded = true;
			$this->ensure_checksums_directory();
			$this->load_plugin_checksums();
		}
	}

	/**
	 * How far the installed themes are covered by theme checksums, from the cache only (no request): whether a provider
	 * is set, the number of themes and how many of them have a cached set for their version; without a provider no theme
	 * is counted.
	 *
	 * @return array{provider: bool, themes: int, compared: int}
	 */
	public function theme_checksum_state(): array {
		$state = array(
			'provider' => null !== $this->theme_provider,
			'themes'   => 0,
			'compared' => 0,
		);
		if ( ! $state['provider'] ) {
			return $state;
		}
		foreach ( array_keys( wp_get_themes() ) as $slug ) {
			++$state['themes'];
			$version = $this->theme_release( (string) $slug );
			if ( null !== $version && file_exists( $this->package_cache_base( 'theme', (string) $slug, $version ) . '.json' ) ) {
				++$state['compared'];
			}
		}

		return $state;
	}

	/**
	 * Hands in the source of theme checksums. Without one, theme files are checked for findings only and never compared.
	 *
	 * @param ThemeChecksumsInterface|null $provider Source, null for none.
	 * @return void
	 */
	public function set_theme_checksums_provider( ?ThemeChecksumsInterface $provider ): void {
		$this->theme_provider         = $provider;
		$this->theme_checksums        = array();
		$this->theme_checksums_loaded = false;
	}

	/**
	 * Whether a source of theme checksums is set.
	 *
	 * @return bool
	 */
	public function has_theme_checksums_provider(): bool {
		return null !== $this->theme_provider;
	}

	/**
	 * Loads the cached theme checksums when a provider is set (idempotent). Misses are queued like plugin misses.
	 *
	 * @return void
	 */
	private function ensure_theme_checksums_loaded() {
		if ( $this->theme_checksums_loaded || null === $this->theme_provider ) {
			return;
		}
		$this->theme_checksums_loaded = true;
		foreach ( array_keys( wp_get_themes() ) as $slug ) {
			$version = $this->theme_release( (string) $slug );
			if ( null === $version ) {
				continue;
			}
			$set = $this->package_set( 'theme', (string) $slug, $version, $this->checksum_fetch_enabled );
			if ( is_array( $set ) && array() !== $set ) {
				$this->theme_checksums[ (string) $slug ] = $set;
			}
		}
	}

	/**
	 * Version of an installed theme a provider can have a set for: a parent theme with its folder on disk and a version in
	 * its style.css. A child
	 * theme carries only the files of its owner, so it has none and is never asked for.
	 *
	 * @param string $slug Theme folder.
	 * @return string|null
	 */
	private function theme_release( string $slug ): ?string {
		$themes = wp_get_themes();
		if ( ! isset( $themes[ $slug ] ) || false !== $themes[ $slug ]->parent() || '' === $this->theme_folder( $slug ) ) {
			return null;
		}

		return $this->resolve_installed_version( 'theme', $slug );
	}

	/**
	 * Why a theme has no checksums before any request: no provider, a child theme, no folder on disk or no version.
	 *
	 * @param string $slug Theme folder.
	 * @return string Empty when the provider can be asked.
	 */
	private function theme_skip_reason( string $slug ): string {
		if ( null === $this->theme_provider ) {
			return 'no_provider';
		}
		$themes = wp_get_themes();
		if ( isset( $themes[ $slug ] ) && false !== $themes[ $slug ]->parent() ) {
			return 'child_theme';
		}
		if ( '' === $this->theme_folder( $slug ) ) {
			return 'no_folder';
		}

		return null === $this->theme_release( $slug ) ? 'no_version' : '';
	}

	/**
	 * Folders of the installed themes from their stylesheet directory, so a theme in a folder registered with
	 * register_theme_directory() is found as well; a folder that does not exist is left out.
	 *
	 * @return array<string, string> Slug => normalized folder with a trailing slash, the longest first.
	 */
	private function theme_dirs(): array {
		if ( null === $this->theme_dirs ) {
			$this->theme_dirs = array();
			foreach ( wp_get_themes() as $slug => $theme ) {
				$dir = is_object( $theme ) && method_exists( $theme, 'get_stylesheet_directory' ) ? (string) $theme->get_stylesheet_directory() : '';
				if ( '' !== $dir && is_dir( $dir ) ) {
					$this->theme_dirs[ (string) $slug ] = rtrim( wp_normalize_path( $dir ), '/' ) . '/';
				}
			}
			uasort( $this->theme_dirs, static fn( string $a, string $b ): int => strlen( $b ) <=> strlen( $a ) );
		}

		return $this->theme_dirs;
	}

	/**
	 * Folder of an installed theme, empty when it is not installed or its folder is missing.
	 *
	 * @param string $slug Theme slug.
	 * @return string Normalized folder with a trailing slash.
	 */
	private function theme_folder( string $slug ): string {
		return $this->theme_dirs()[ $slug ] ?? '';
	}

	/**
	 * The installed theme a file belongs to and its path inside the theme folder.
	 *
	 * @param string $path Normalized absolute path.
	 * @return array{0: string, 1: string}|null Slug and inner path, null outside every theme folder.
	 */
	private function theme_of_path( string $path ): ?array {
		foreach ( $this->theme_dirs() as $slug => $dir ) {
			if ( 0 === strpos( $path, $dir ) && strlen( $path ) > strlen( $dir ) ) {
				return array( (string) $slug, substr( $path, strlen( $dir ) ) );
			}
		}

		return null;
	}

	/**
	 * The checksum set of one plugin or theme release from the cache or its source: within NO_SET_MARKER_TTL after a "no
	 * set" answer nothing is asked, an expired cache file (a week) is fetched again, and without fetching the slug is queued
	 * for the verifying phase.
	 *
	 * @param string $kind    'plugin' | 'theme'.
	 * @param string $slug    Folder name.
	 * @param string $version Installed version.
	 * @param bool   $fetch   Whether a cache miss may be fetched now.
	 * @return array<string, mixed>|false
	 */
	private function package_set( string $kind, string $slug, string $version, bool $fetch ) {
		$cache_base = $this->package_cache_base( $kind, $slug, $version );
		$cache_file = $cache_base . '.json';
		$fail_file  = $cache_base . '.fail';

		if ( file_exists( $fail_file ) ) {
			if ( time() - filemtime( $fail_file ) < self::NO_SET_MARKER_TTL ) {
				return false;
			}
			@unlink( $fail_file );
		}

		$checksums = false;
		if ( file_exists( $cache_file ) ) {
			if ( time() - filemtime( $cache_file ) < WEEK_IN_SECONDS ) {
				$checksums = json_decode( (string) @file_get_contents( $cache_file ), true );
			}
			/** Expired, or cut off while it was written: gone, so the slug is fetched again instead of staying unverified. */
			if ( ! is_array( $checksums ) ) {
				@unlink( $cache_file );
			}
		}

		if ( is_array( $checksums ) ) {
			return $checksums;
		}
		if ( ! $fetch ) {
			/** No HTTP in the scan hot path: queue the slug for the verifying phase. */
			$this->pending_checksum_slugs[ $kind . ':' . $slug ] = true;
			return false;
		}

		return 'theme' === $kind
			? $this->download_theme_checksums( $slug, $version, $cache_file, $fail_file )
			: $this->download_plugin_checksums( $slug, $version, $cache_file, $fail_file );
	}

	/**
	 * Asks the provider for the checksums of a theme release and caches them in the format of a plugin set. "none" writes
	 * the "no set" marker; an outage or a failing provider leaves the files unverified and caches nothing.
	 *
	 * @param string $slug       Theme folder.
	 * @param string $version    Theme version.
	 * @param string $cache_file Path of the cache file.
	 * @param string $fail_file  Path of the "no set" marker.
	 * @return array<string, mixed>|false
	 */
	private function download_theme_checksums( string $slug, string $version, string $cache_file, string $fail_file ) {
		if ( null === $this->theme_provider ) {
			return false;
		}
		try {
			$answer = $this->theme_provider->themeChecksums( $slug, $version );
		} catch ( \Throwable $error ) {
			$answer = array(
				'status' => ThemeChecksumsInterface::STATUS_UNAVAILABLE,
				'reason' => $error->getMessage(),
			);
		}
		$status = (string) ( $answer['status'] ?? '' );
		$files  = array();
		foreach ( (array) ( $answer['files'] ?? array() ) as $path => $entry ) {
			$path = (string) $path;
			if ( '' !== $path && '/' !== $path[0] && false === strpos( $path, chr( 92 ) ) && ! in_array( '..', explode( '/', $path ), true ) && array() !== self::expected_md5( $entry ) ) {
				$files[ $path ] = $entry;
			}
		}

		if ( ThemeChecksumsInterface::STATUS_OK === $status && array() !== $files ) {
			if ( is_dir( dirname( $cache_file ) ) || wp_mkdir_p( dirname( $cache_file ) ) ) {
				self::write_atomically( $cache_file, (string) wp_json_encode( $files ) );
			}
			\ReportedIP\Scanner\Engine\Runtime::host()->log( "Malware Scanner: Cached theme checksums for {$slug} v{$version} (" . count( $files ) . ' files)' );
			return $files;
		}
		if ( ThemeChecksumsInterface::STATUS_NONE === $status ) {
			if ( is_dir( dirname( $fail_file ) ) || wp_mkdir_p( dirname( $fail_file ) ) ) {
				@file_put_contents( $fail_file, time() );
			}
			\ReportedIP\Scanner\Engine\Runtime::host()->log( "Malware Scanner: No theme checksums for {$slug} v{$version}: " . (string) ( $answer['reason'] ?? '' ) );
			return false;
		}

		$this->checksum_outages[ 'theme:' . $slug ] = true;
		$this->checksum_outage_reason               = '' !== (string) ( $answer['reason'] ?? '' ) ? (string) $answer['reason'] : 'theme checksums unavailable';

		return false;
	}

	/**
	 * Ensure checksums directory exists with protection
	 */
	private function ensure_checksums_directory() {
		$base_dir = \ReportedIP\Scanner\Engine\Storage\StoragePaths::baseDir() . '/';

		if ( ! file_exists( $base_dir ) ) {
			wp_mkdir_p( $base_dir );
		}
		\ReportedIP\Scanner\Engine\Storage\DirectoryGuard::protect( $base_dir );

		if ( ! file_exists( $this->checksums_dir ) ) {
			wp_mkdir_p( $this->checksums_dir );

			wp_mkdir_p( $this->checksums_dir . 'plugins/' );
		}
		\ReportedIP\Scanner\Engine\Storage\DirectoryGuard::protect( $this->checksums_dir );
	}

	/**
	 * Ensure user whitelist directory exists with protection
	 */
	private function ensure_user_whitelist_directory() {
		$base_dir      = \ReportedIP\Scanner\Engine\Storage\StoragePaths::baseDir() . '/';
		$whitelist_dir = $base_dir . 'whitelist/';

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
	 * @var array Whitelist patterns
	 */
	private $patterns = array();

	/**
	 * Load whitelist from the bundled PHP array files, the feed and the user whitelist.
	 *
	 * Missing bundled files load nothing; feed and user whitelist load either way.
	 *
	 * @return bool Success status
	 */
	private function load_whitelist() {
		return $this->load_whitelist_from_php();
	}

	/**
	 * Load whitelist from new PHP array structure
	 *
	 * @return bool Success status
	 */
	private function load_whitelist_from_php() {
		$this->whitelist = array();
		$this->patterns  = array();

		$pattern_files = glob( $this->data_dir . '/whitelist/patterns/*.php' );
		if ( $pattern_files === false ) {
			$pattern_files = array();
		}

		foreach ( $pattern_files as $file ) {
			if ( ! file_exists( $file ) ) {
				continue;
			}
			$patterns = include $file;
			if ( is_array( $patterns ) ) {
				$this->patterns = array_merge( $this->patterns, $patterns );
			}
		}

		$subdir_pattern_files = glob( $this->data_dir . '/whitelist/patterns/*/*.php' );
		if ( $subdir_pattern_files === false ) {
			$subdir_pattern_files = array();
		}

		foreach ( $subdir_pattern_files as $file ) {
			if ( ! file_exists( $file ) ) {
				continue;
			}
			$patterns = include $file;
			if ( is_array( $patterns ) ) {
				$this->patterns = array_merge( $this->patterns, $patterns );
			}
		}

		$hash_files = glob( $this->data_dir . '/whitelist/hashes/*.php' );
		if ( $hash_files === false ) {
			$hash_files = array();
		}

		foreach ( $hash_files as $file ) {
			if ( ! file_exists( $file ) ) {
				\ReportedIP\Scanner\Engine\Runtime::host()->log( 'Malware Scanner: Hash file does not exist: ' . $file );
				continue;
			}
			$hashes = include $file;
			if ( is_array( $hashes ) ) {
				$this->whitelist = array_merge( $this->whitelist, $hashes );
			} else {
				\ReportedIP\Scanner\Engine\Runtime::host()->log( 'Malware Scanner: File did not return array: ' . $file );
			}
		}

		/**
		 * Feed supplied stores are layered on top of the bundled ones. They come AFTER the package data on purpose: for an
		 * identical pattern the centrally maintained version wins.
		 */
		$this->merge_feed_whitelists();

		$custom = $this->load_user_whitelist_from_file();
		if ( is_array( $custom ) ) {
			$this->whitelist = array_merge( $this->whitelist, $custom );
		}

		return ! empty( $this->patterns ) || ! empty( $this->whitelist );
	}

	/**
	 * Takes over whitelist patterns and hashes from the feed.
	 *
	 * If the feed store is missing (never synchronized, feed disabled), the package data stays in place: detection must not
	 * depend on it.
	 *
	 * @return void
	 */
	private function merge_feed_whitelists() {
		$feed_client = $this->feed_client;

		/**
		 * Patterns are indexed by type and pattern instead of appended: the feed carries the same entries as the package, so
		 * plain appending would double the data on every sync, and the scan loop checks this list for EVERY file. Indexing also
		 * makes the centrally maintained version win instead of the local one matching first.
		 */
		$indexed = array();
		foreach ( $this->patterns as $entry ) {
			if ( is_array( $entry ) && ! empty( $entry['pattern'] ) ) {
				$indexed[ $this->pattern_key( $entry ) ] = $entry;
			}
		}

		foreach ( $feed_client !== null ? $feed_client->whitelistPatterns() : array() as $entry ) {
			if ( is_array( $entry ) && ! empty( $entry['pattern'] ) ) {
				$indexed[ $this->pattern_key( $entry ) ] = $entry;
			}
		}

		$this->patterns = array_values( $indexed );

		/**
		 * The local data is indexed by hash while the feed delivers a list: the re-keying uses the hash field supplied by the
		 * server.
		 */
		foreach ( $feed_client !== null ? $feed_client->whitelistHashes() : array() as $entry ) {
			if ( ! is_array( $entry ) || empty( $entry['hash'] ) || ! is_string( $entry['hash'] ) ) {
				continue;
			}

			$this->whitelist[ strtolower( $entry['hash'] ) ] = $entry;
		}
	}

	/**
	 * Whether whitelist patterns (bundled or from the feed) are loaded.
	 *
	 * The CloudVerifier treats this as detection data: without patterns, and without an API key for the lookup, a scan would
	 * report every heuristic hit, so it waits for the first feed sync.
	 *
	 * @return bool
	 */
	public function hasWhitelistPatterns(): bool {
		$this->ensure_whitelist_loaded();

		return ! empty( $this->patterns );
	}

	/**
	 * Identity of a whitelist pattern (type plus pattern).
	 *
	 * @param array<string, mixed> $entry Pattern entry.
	 * @return string
	 */
	private function pattern_key( array $entry ) {
		$type = isset( $entry['type'] ) ? (string) $entry['type'] : 'contains';

		return $type . '|' . (string) $entry['pattern'];
	}

	/**
	 * Transient key of the core checksums of the installed release and locale.
	 *
	 * @param string $locale Locale of the set, the package locale when empty.
	 * @return string
	 */
	private function core_checksums_key( string $locale = '' ): string {
		global $wp_version;

		return \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'core_checksums' ) . '_' . preg_replace( '/[^A-Za-z0-9_.-]/', '_', $wp_version . '_' . ( '' !== $locale ? $locale : self::package_locale() ) );
	}

	/**
	 * Locale of the installed core package, as wp-includes/version.php names it: a site installed in English and switched
	 * to German still runs the English files, and a de_DE package switched to de_DE_formal the de_DE files.
	 *
	 * @return string
	 */
	private static function package_locale(): string {
		global $wp_local_package;

		return is_string( $wp_local_package ) && '' !== $wp_local_package ? $wp_local_package : 'en_US';
	}

	/**
	 * Load WordPress Core checksums
	 */
	private function load_core_checksums() {
		global $wp_version;
		$locale = self::package_locale();

		/** One transient per release: after a core update the set of the old release is never read. */
		$transient_key = $this->core_checksums_key();
		$checksums     = get_transient( $transient_key );

		if ( ! is_array( $checksums ) ) {
			$checksums = false;
			/** The release-less key of 6.5.84 would serve the old set after an update; it goes once the new key is missed. */
			delete_transient( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'core_checksums' ) );

			if ( ! $this->checksum_fetch_enabled ) {
				/** No HTTP in the scan hot path: queue the core checksums for the verifying phase. */
				$this->pending_checksum_slugs['core'] = true;
				return;
			}

			/** A locale without a set answers 200 with "checksums": false, so the en_US set is asked for then too. */
			$code     = 0;
			$response = null;
			foreach ( array_unique( array( $locale, 'en_US' ) ) as $try ) {
				$response = wp_remote_get( 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( (string) $wp_version ) . '&locale=' . rawurlencode( $try ), array( 'timeout' => 10 ) );
				$code     = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
				if ( 200 === $code ) {
					$data = json_decode( (string) wp_remote_retrieve_body( $response ), true );
					if ( isset( $data['checksums'] ) && is_array( $data['checksums'] ) ) {
						$checksums = $data['checksums'];
						set_transient( $transient_key, $checksums, DAY_IN_SECONDS );
						break;
					}
				}
			}

			/** 200 without a set: wordpress.org knows no checksums for this release, which is no outage. */
			if ( false === $checksums && 200 !== $code && ! self::refused_for_good( $code, (string) $wp_version ) ) {
				$this->checksum_outages['core'] = true;
				$this->note_outage( $response );
			}
		}

		if ( is_array( $checksums ) ) {
			$this->core_checksums = $checksums;
			$this->keep_core_set( (string) $wp_version, $locale, $checksums );
		}
	}

	/**
	 * Keeps a copy of a core set as a file, so is_known_package_path() still knows the core paths when wordpress.org is
	 * down after a core update or the transient expired. Written once per release and locale; a new file leaves only
	 * itself and the set used before it (the newest other file), so the folder does not grow with every update.
	 *
	 * @param string               $version   Core release.
	 * @param string               $locale    Package locale.
	 * @param array<string, mixed> $checksums Core set.
	 * @return void
	 */
	private function keep_core_set( string $version, string $locale, array $checksums ): void {
		$dir  = $this->checksums_dir . 'core/';
		$file = $dir . rawurlencode( $version ) . '-' . rawurlencode( $locale ) . '.json';
		if ( file_exists( $file ) || ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) ) {
			return;
		}
		if ( ! self::write_atomically( $file, (string) wp_json_encode( $checksums ) ) ) {
			return;
		}
		$others = array_values( array_diff( array_map( 'strval', (array) glob( $dir . '*.json' ) ), array( $file ) ) );
		usort( $others, static fn( string $a, string $b ): int => (int) @filemtime( $b ) <=> (int) @filemtime( $a ) );
		foreach ( array_slice( $others, 1 ) as $old ) {
			@unlink( $old );
		}
	}

	/**
	 * Load plugin checksums from filesystem cache or WordPress.org API
	 */
	private function load_plugin_checksums() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$plugins = get_plugins();

		foreach ( $plugins as $plugin_file => $data ) {
			$slug = dirname( $plugin_file );
			if ( $slug === '.' ) {
				continue;
			}

			$checksums = $this->package_set( 'plugin', (string) $slug, (string) $data['Version'], $this->checksum_fetch_enabled );

			if ( is_array( $checksums ) && ! empty( $checksums ) ) {
				$this->plugin_checksums[ $slug ] = $checksums;
			}
		}

		\ReportedIP\Scanner\Engine\Runtime::host()->log( 'Malware Scanner: Loaded checksums for ' . count( $this->plugin_checksums ) . ' plugins' );
	}

	/**
	 * Cache file of the checksums of one plugin or theme release, without its extension. Slug and version are encoded, so a folder
	 * name with spaces or a version header such as 1.0/../x stays one file name inside the cache folder.
	 *
	 * @param string $kind    'plugin' | 'theme'.
	 * @param string $slug    Folder name.
	 * @param string $version Version.
	 * @return string
	 */
	private function package_cache_base( string $kind, string $slug, string $version ): string {
		$name = rawurlencode( $slug ) . '-' . rawurlencode( $version );

		/** File systems end at 255 bytes per name; a longer one becomes its hash. */
		return $this->checksums_dir . ( 'theme' === $kind ? 'themes/' : 'plugins/' ) . ( strlen( $name ) > 200 ? md5( $name ) : $name );
	}

	/**
	 * Whether wordpress.org answered that it has no checksums, as opposed to an outage. 404 is such an answer. A 403 counts
	 * only when a name holds characters wordpress.org cannot route (outside A-Z, a-z, 0-9, dot, underscore, hyphen); for a
	 * plain name it is a block on the way (firewall, rate limit), so the files stay unverified instead of being cleared for
	 * two hours.
	 *
	 * @param int    $code     HTTP status, 0 for a transport error.
	 * @param string ...$names Slug and version of the request.
	 * @return bool
	 */
	private static function refused_for_good( int $code, string ...$names ): bool {
		return 404 === $code || ( 403 === $code && 1 === preg_match( '/[^A-Za-z0-9._-]/', implode( '', $names ) ) );
	}

	/**
	 * Keeps the reason of the latest checksum outage, for the scan result and the admin pages.
	 *
	 * @param mixed $response Response of wp_remote_get().
	 * @return void
	 */
	private function note_outage( $response ): void {
		$this->checksum_outage_reason = is_wp_error( $response ) ? $response->get_error_message() : 'HTTP ' . (int) wp_remote_retrieve_response_code( $response );
	}

	/**
	 * Whether wordpress.org could vouch for a file: a core path under wp-admin or wp-includes that the loaded core set or a
	 * kept core set of any release or locale lists, or a plugin path listed in the loaded set of its plugin or in a cached
	 * set of another version of exactly that plugin, the same for a theme while a theme provider is set. Without any core
	 * set no core path counts. A foreign file in a package folder, uploads, root and mu-plugins return false.
	 *
	 * @param string $file_path Absolute path of the file.
	 * @return bool
	 */
	public function is_known_package_path( string $file_path ): bool {
		$path        = wp_normalize_path( $file_path );
		$plugins_dir = wp_normalize_path( WP_PLUGIN_DIR ) . '/';

		if ( 0 === strpos( $path, $plugins_dir ) ) {
			$parts = explode( '/', substr( $path, strlen( $plugins_dir ) ), 2 );
			if ( 2 !== count( $parts ) ) {
				return false;
			}
			list( $slug, $inner ) = $parts;
			if ( isset( $this->plugin_checksums[ $slug ] ) ) {
				return isset( $this->plugin_checksums[ $slug ][ $inner ] );
			}
			$prefix = rawurlencode( $slug ) . '-';

			return $this->kept_sets_list( $this->checksums_dir . 'plugins/' . $prefix . '*.json', $inner, $prefix );
		}

		$theme = null === $this->theme_provider ? null : $this->theme_of_path( $path );
		if ( null !== $theme ) {
			list( $slug, $inner ) = $theme;
			if ( isset( $this->theme_checksums[ $slug ] ) ) {
				return isset( $this->theme_checksums[ $slug ][ $inner ] );
			}
			$prefix = rawurlencode( $slug ) . '-';

			return $this->kept_sets_list( $this->checksums_dir . 'themes/' . $prefix . '*.json', $inner, $prefix );
		}

		$abspath = wp_normalize_path( ABSPATH );
		if ( 0 !== strpos( $path, $abspath ) ) {
			return false;
		}
		$relative = substr( $path, strlen( $abspath ) );
		if ( 1 !== preg_match( '#^wp-(admin|includes)/#', $relative ) ) {
			return false;
		}

		if ( ! empty( $this->core_checksums ) ) {
			return isset( $this->core_checksums[ $relative ] );
		}

		return $this->kept_sets_list( $this->checksums_dir . 'core/*.json', $relative );
	}

	/**
	 * Whether one of the cached checksum files matching a pattern lists a path. With a prefix only files named
	 * prefix + version + .json count, so the sets of contact-form-7 never answer for a plugin named contact or contact-form.
	 *
	 * @param string $pattern Glob pattern of the cache files.
	 * @param string $inner   Path inside the package.
	 * @param string $prefix  Encoded slug plus hyphen, empty for core.
	 * @return bool
	 */
	private function kept_sets_list( string $pattern, string $inner, string $prefix = '' ): bool {
		foreach ( (array) glob( $pattern ) as $cache ) {
			$name = basename( (string) $cache, '.json' );
			if ( '' !== $prefix && 1 !== preg_match( '/^\d+(?:\.[0-9A-Za-z]+)*(?:-[A-Za-z][0-9A-Za-z.]*)?$/', substr( $name, strlen( $prefix ) ) ) ) {
				continue;
			}
			$cache = (string) $cache;
			if ( ! array_key_exists( $cache, $this->kept_sets ) ) {
				$set                       = json_decode( (string) @file_get_contents( $cache ), true );
				$this->kept_sets[ $cache ] = is_array( $set ) ? $set : null;
			}
			$set = $this->kept_sets[ $cache ];
			if ( is_array( $set ) && isset( $set[ $inner ] ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Reason of the latest checksum outage of this instance, empty without one.
	 *
	 * @return string
	 */
	public function get_checksum_outage_reason(): string {
		return $this->checksum_outage_reason;
	}

	/**
	 * Loads the plugin checksums of a slug from WordPress.org and caches them.
	 *
	 * @param string $slug       Plugin-Slug
	 * @param string $version    Plugin-Version
	 * @param string $cache_file Path of the cache file.
	 * @param string $fail_file  Path of the fail marker (404).
	 * @return array<string, mixed>|false Checksums or false.
	 */
	private function download_plugin_checksums( $slug, $version, $cache_file, $fail_file ) {
		$url      = 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( (string) $slug ) . '/' . rawurlencode( (string) $version ) . '.json';
		$response = wp_remote_get( $url, array( 'timeout' => 10 ) );

		if ( is_wp_error( $response ) ) {
			$this->checksum_outages[ 'plugin:' . $slug ] = true;
			$this->note_outage( $response );
			\ReportedIP\Scanner\Engine\Runtime::host()->log( "Malware Scanner: Failed to fetch checksums for {$slug} v{$version}: " . $response->get_error_message() );
			return false;
		}

		$code = wp_remote_retrieve_response_code( $response );

		if ( $code === 200 ) {
			$body      = wp_remote_retrieve_body( $response );
			$json_data = json_decode( $body, true );

			if ( isset( $json_data['files'] ) && is_array( $json_data['files'] ) ) {
				$checksums = $json_data['files'];

				/** A set for any version ends the wait of the plugin (see checksums_pending_for()). */
				@unlink( $this->no_set_since_file( (string) $slug ) );
				$saved = self::write_atomically( $cache_file, (string) wp_json_encode( $checksums ) );
				if ( $saved !== false ) {
					\ReportedIP\Scanner\Engine\Runtime::host()->log( "Malware Scanner: Downloaded and cached checksums for {$slug} v{$version} (" . count( $checksums ) . ' files)' );
				} else {
					\ReportedIP\Scanner\Engine\Runtime::host()->log( "Malware Scanner: Downloaded checksums for {$slug} v{$version} but failed to cache" );
				}

				return $checksums;
			}
		} elseif ( self::refused_for_good( (int) $code, (string) $slug, (string) $version ) ) {
			@file_put_contents( $fail_file, time() );
			$since_file = $this->no_set_since_file( (string) $slug );
			$since      = (int) @file_get_contents( $since_file );
			if ( $since <= 0 || $since > time() ) {
				@file_put_contents( $since_file, time() );
			}
			\ReportedIP\Scanner\Engine\Runtime::host()->log( "Malware Scanner: Checksums not available for {$slug} v{$version} - HTTP {$code}" );
		} else {
			$this->checksum_outages[ 'plugin:' . $slug ] = true;
			$this->note_outage( $response );
		}

		return false;
	}

	/**
	 * Enables or disables HTTP fetching of checksums.
	 *
	 * During the scanning chunks the ScanController disables fetching; cache misses land in the pending list and are fetched
	 * in the verifying phase through fetch_checksums_for_slug().
	 *
	 * @param bool $enabled True = HTTP allowed, false = cache lookups only.
	 * @return void
	 */
	public function set_checksum_fetching( $enabled ) {
		$this->checksum_fetch_enabled = (bool) $enabled;
	}

	/**
	 * List of the queued checksum slugs.
	 *
	 * @return array<int, string> Entries in the format 'plugin:<slug>', 'theme:<slug>', 'core'.
	 */
	public function get_pending_checksum_slugs() {
		return array_keys( $this->pending_checksum_slugs );
	}

	/**
	 * Fetches the checksums of exactly one slug over HTTP (verifying phase).
	 *
	 * Uses the same download and cache path as the loaders and removes the slug from the pending list regardless of the
	 * result (no endless retry). wordpress.org publishes no theme checksums, so a theme is asked of the provider the host
	 * set; without one, and for a child theme, nothing is requested and the result is false.
	 *
	 * @param string $kind 'plugin' | 'theme' | 'core'
	 * @param string $slug Slug (irrelevant for 'core').
	 * @return bool True when checksums were loaded.
	 */
	public function fetch_checksums_for_slug( $kind, $slug ) {
		if ( $kind === 'core' ) {
			unset( $this->pending_checksum_slugs['core'] );
			$previous                     = $this->checksum_fetch_enabled;
			$this->checksum_fetch_enabled = true;
			$this->load_core_checksums();
			$this->checksum_fetch_enabled = $previous;
			$this->core_checksums_loaded  = true;
			return ! empty( $this->core_checksums );
		}

		$pending_key = $kind . ':' . $slug;
		unset( $this->pending_checksum_slugs[ $pending_key ] );
		if ( 'plugin' !== $kind && ( 'theme' !== $kind || '' !== $this->theme_skip_reason( (string) $slug ) ) ) {
			return false;
		}

		$version = $this->resolve_installed_version( $kind, $slug );
		if ( $version === null ) {
			return false;
		}

		$this->ensure_checksums_directory();

		/** A known "no set" within two hours asks nothing; a cache written meanwhile (a parallel request) is used. */
		$checksums = $this->package_set( $kind, (string) $slug, (string) $version, true );

		if ( is_array( $checksums ) && ! empty( $checksums ) ) {
			if ( 'theme' === $kind ) {
				$this->theme_checksums[ $slug ] = $checksums;
			} else {
				$this->plugin_checksums[ $slug ] = $checksums;
			}
			return true;
		}

		return false;
	}

	/**
	 * Whether a flagged plugin waits for the checksum set of its release: wordpress.org answered that it has none yet (the
	 * marker of the installed version is fresh) and its first such answer for this plugin, of any version since the last set
	 * it delivered, came within PENDING_RELEASE_WINDOW; WordPress lists the plugin as one of wordpress.org (update data, id w.org/plugins/<slug>) with
	 * a version not older than the installed one; the main file is not dated in the future (5 minutes of clock and file
	 * system rounding allowed). A premium plugin, a version wordpress.org does not know (a forged header), an older install
	 * and an outage (checksums_unavailable) return false.
	 *
	 * @since 1.0.7
	 *
	 * @param string $slug_key 'plugin:<slug>'; any other key returns false.
	 * @return bool
	 */
	public function checksums_pending_for( string $slug_key ): bool {
		if ( 0 !== strpos( $slug_key, 'plugin:' ) || isset( $this->checksum_outages[ $slug_key ] ) ) {
			return false;
		}
		$slug    = substr( $slug_key, 7 );
		$version = $this->resolve_installed_version( 'plugin', $slug );
		$marker  = null === $version ? '' : $this->package_cache_base( 'plugin', $slug, $version ) . '.fail';
		if ( '' === $marker || ! file_exists( $marker ) || time() - (int) filemtime( $marker ) >= self::NO_SET_MARKER_TTL ) {
			return false;
		}
		$since = (int) @file_get_contents( $this->no_set_since_file( $slug ) );
		if ( $since <= 0 || $since > time() || time() - $since >= self::PENDING_RELEASE_WINDOW ) {
			return false;
		}

		$updates = get_site_transient( 'update_plugins' );
		foreach ( array( 'response', 'no_update' ) as $list ) {
			foreach ( is_object( $updates ) && is_array( $updates->$list ?? null ) ? $updates->$list : array() as $file => $item ) {
				$item = (array) $item;
				if ( dirname( (string) $file ) !== $slug || 'w.org/plugins/' . $slug !== ( $item['id'] ?? '' ) ) {
					continue;
				}
				$wporg = (string) ( $item['new_version'] ?? '' );
				$main  = WP_PLUGIN_DIR . '/' . $file;

				return '' !== $wporg && version_compare( (string) $version, $wporg, '<=' ) && is_file( $main ) && (int) filemtime( $main ) <= time() + 5 * MINUTE_IN_SECONDS;
			}
		}

		return false;
	}

	/**
	 * File with the time of the first "no set" answer of a plugin, kept per slug across versions and expired markers until a
	 * set of any version arrives.
	 *
	 * @param string $slug Plugin folder.
	 * @return string
	 */
	private function no_set_since_file( string $slug ): string {
		$name = rawurlencode( $slug );

		return $this->checksums_dir . 'plugins/' . ( strlen( $name ) > 200 ? md5( $name ) : $name ) . '.since';
	}

	/**
	 * Determines the installed version of a plugin or theme from its slug.
	 *
	 * @param string $kind 'plugin' | 'theme'
	 * @param string $slug Slug
	 * @return string|null Version, or null when not installed.
	 */
	private function resolve_installed_version( $kind, $slug ) {
		if ( $kind === 'plugin' ) {
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}

			foreach ( get_plugins() as $plugin_file => $data ) {
				if ( dirname( $plugin_file ) === $slug && ! empty( $data['Version'] ) ) {
					return (string) $data['Version'];
				}
			}

			return null;
		}

		if ( $kind === 'theme' ) {
			$themes = wp_get_themes();
			if ( isset( $themes[ $slug ] ) ) {
				$version = $themes[ $slug ]->get( 'Version' );
				return is_string( $version ) && $version !== '' ? $version : null;
			}
		}

		return null;
	}

	/**
	 * Check if file is whitelisted by hash or pattern
	 *
	 * @param string $file_path File path to check
	 * @return bool True if whitelisted (globally)
	 */
	public function is_whitelisted( $file_path ) {
		if ( ! file_exists( $file_path ) ) {
			return false;
		}

		$this->ensure_whitelist_loaded();

		if ( $this->is_feature_whitelisted( $file_path, 'all' ) ) {
			return true;
		}

		$hash = md5_file( $file_path );
		if ( ! $hash ) {
			return false;
		}

		$relative_path = str_replace( wp_normalize_path( ABSPATH ), '', wp_normalize_path( $file_path ) );
		if ( $this->is_core_file_clean( $file_path, $hash ) ) {
			return true;
		}

		if ( $this->get_hash_verification( $file_path, $hash )['verified'] ) {
			return true;
		}

		/** Feed tier: approved hashes from the verdict feed are consulted BEFORE the user whitelist. */
		if ( $this->is_feed_approved_hash( $hash ) ) {
			return true;
		}

		if ( isset( $this->whitelist[ $hash ] ) ) {
			return true;
		}

		return false;
	}

	/**
	 * Check if a specific feature/check is whitelisted for a file
	 *
	 * @param string $file_path File path
	 * @param string $feature Feature ID (e.g., 'long_line_obfuscation', 'php_in_uploads', 'all')
	 * @return bool True if feature is whitelisted
	 */
	public function is_feature_whitelisted( $file_path, $feature ) {
		$this->ensure_whitelist_loaded();

		if ( empty( $this->patterns ) ) {
			return false;
		}

		$normalized_path = wp_normalize_path( $file_path );
		foreach ( $this->patterns as $pattern_data ) {
			$pattern  = isset( $pattern_data['pattern'] ) ? $pattern_data['pattern'] : '';
			$type     = isset( $pattern_data['type'] ) ? $pattern_data['type'] : 'contains';
			$features = isset( $pattern_data['features'] ) ? $pattern_data['features'] : array( 'all' );
			if ( empty( $pattern ) ) {
				continue;
			}

			$match = false;
			if ( $type === 'regex' ) {
				if ( @preg_match( $pattern, $normalized_path ) ) {
					$match = true;
				}
			} elseif ( stripos( $normalized_path, $pattern ) !== false ) {
							$match = true;
			}

			if ( $match ) {
				if ( in_array( 'all', $features ) || in_array( $feature, $features ) ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * Check if file is WordPress Core file with correct checksum
	 *
	 * @param string $file_path File path
	 * @param string $hash MD5 hash of file
	 * @return bool True if Core file with correct hash
	 */
	private function is_core_file_clean( $file_path, $hash ) {
		$this->ensure_core_checksums_loaded();

		if ( empty( $this->core_checksums ) ) {
			return false;
		}

		$abspath   = wp_normalize_path( ABSPATH );
		$file_path = wp_normalize_path( $file_path );

		if ( strpos( $file_path, $abspath ) !== 0 ) {
			return false;
		}

		$relative_path = substr( $file_path, strlen( $abspath ) );

		return isset( $this->core_checksums[ $relative_path ] ) && self::checksum_matches( $this->core_checksums[ $relative_path ], $hash );
	}

	/**
	 * md5 values wordpress.org publishes for one file: a string, or a list when a release was rebuilt.
	 *
	 * @param mixed $entry Checksum entry, a string or an array with md5.
	 * @return array<int, string>
	 */
	private static function expected_md5( $entry ): array {
		return array_values( array_filter( (array) ( is_array( $entry ) ? ( $entry['md5'] ?? array() ) : $entry ), 'is_string' ) );
	}

	/**
	 * Whether a hash is one of the published md5 values of a checksum entry.
	 *
	 * @param mixed  $entry Checksum entry.
	 * @param string $hash  MD5 hash of the file.
	 * @return bool
	 */
	private static function checksum_matches( $entry, $hash ): bool {
		return in_array( $hash, self::expected_md5( $entry ), true );
	}

	/**
	 * Writes a cache file through a temporary file and a rename, so a reader never sees half of it.
	 *
	 * @param string $path File path.
	 * @param string $data Content.
	 * @return bool Whether the file is in place.
	 */
	private static function write_atomically( $path, $data ): bool {
		$tmp = $path . '.' . uniqid( '', true ) . '.tmp';
		if ( @file_put_contents( $tmp, $data ) === strlen( $data ) && ( @rename( $tmp, $path ) || ( @unlink( $path ) && @rename( $tmp, $path ) ) ) ) {
			return true;
		}
		@unlink( $tmp );

		return false;
	}

	/**
	 * Verifies a file hash against the loaded checksum sources.
	 *
	 * Replaces the former ReflectionClass access of the scanner engine to the private checksum arrays. Semantics are
	 * identical to the legacy verify_file_hash() for plugins and core: the order is plugin, core; as soon as a checksum entry
	 * exists for the path, its hash comparison is the result (source = 'wp_plugin' | 'wp_core'); without an entry the check
	 * falls through to the next source. Without a hit: verified = false, source = 'none'. A theme file is compared with the
	 * set of the theme provider when the host set one (source 'wp_theme'), then falls through to the core checksums, which
	 * hold the bundled themes; an outage of core does not count it as unverifiable, one of its theme set does.
	 *
	 * @param string $file_path Absolute path of the file.
	 * @param string $file_hash MD5 hash of the file.
	 * @return array{verified: bool, source: string} Source: 'wp_plugin', 'wp_theme', 'wp_core' or 'none'.
	 */
	public function get_hash_verification( $file_path, $file_hash ) {
		$file_path_normalized = wp_normalize_path( $file_path );
		$slug_key             = 'core';

		$plugins_dir = wp_normalize_path( WP_PLUGIN_DIR );
		if ( strpos( $file_path_normalized, $plugins_dir ) === 0 ) {
			$relative_path = substr( $file_path_normalized, strlen( $plugins_dir ) + 1 );
			$path_parts    = explode( '/', $relative_path );

			if ( ! empty( $path_parts[0] ) ) {
				$plugin_slug = $path_parts[0];
				$slug_key    = 'plugin:' . $plugin_slug;

				$this->ensure_plugin_checksums_loaded();

				if ( isset( $this->plugin_checksums[ $plugin_slug ] ) ) {
					$plugin_relative_path = substr( $relative_path, strlen( $plugin_slug ) + 1 );

					if ( isset( $this->plugin_checksums[ $plugin_slug ][ $plugin_relative_path ] ) ) {
						return array(
							'verified' => self::checksum_matches( $this->plugin_checksums[ $plugin_slug ][ $plugin_relative_path ], $file_hash ),
							'source'   => 'wp_plugin',
						);
					}
				}
			}
		}

		$theme = null === $this->theme_provider ? null : $this->theme_of_path( $file_path_normalized );
		if ( null !== $theme ) {
			$slug_key = 'theme:' . $theme[0];
			$this->ensure_theme_checksums_loaded();
			if ( isset( $this->theme_checksums[ $theme[0] ][ $theme[1] ] ) ) {
				return array(
					'verified' => self::checksum_matches( $this->theme_checksums[ $theme[0] ][ $theme[1] ], $file_hash ),
					'source'   => 'wp_theme',
				);
			}
		} elseif ( strpos( $file_path_normalized, wp_normalize_path( get_theme_root() ) . '/' ) === 0 ) {
			$slug_key = 'theme';
		}

		$abspath = wp_normalize_path( ABSPATH );
		if ( strpos( $file_path_normalized, $abspath ) === 0 ) {
			$relative_path = substr( $file_path_normalized, strlen( $abspath ) );

			$this->ensure_core_checksums_loaded();

			if ( isset( $this->core_checksums[ $relative_path ] ) ) {
				return array(
					'verified' => self::checksum_matches( $this->core_checksums[ $relative_path ], $file_hash ),
					'source'   => 'wp_core',
				);
			}
		}

		if ( isset( $this->checksum_outages[ $slug_key ] ) ) {
			$this->unverifiable_files[ $file_path_normalized ] = true;
		}

		return array(
			'verified' => false,
			'source'   => 'none',
		);
	}

	/**
	 * Compares the files of WordPress core, one plugin or one theme with the checksums of wordpress.org. wordpress.org has
	 * no theme checksum endpoint, so a theme is compared only with the set of the theme provider the host set; without one
	 * it returns no_checksums with the reason no_provider, a child theme with child_theme.
	 *
	 * Fetches the checksums when the cache has none, like the verifying phase of a scan. A file that is missing is not
	 * counted: bundled files such as hello.php or translations are removed on purpose, and the scanner looks for changed
	 * and added code, not for deleted files. The wp-content folder of the core checksums is skipped: plugins have their own
	 * checksum sets, and the default themes it holds are checked with the core set during a scan. For core, a PHP file in
	 * wp-admin or wp-includes that the release does not ship counts as added, the place a dropped backdoor hides; other
	 * files there (a log or .htaccess the host writes) are no code and stay out. For a theme every code file the set does
	 * not list counts as added.
	 *
	 * The wp-config-sample.php of an English core package on a site in another language is compared with the core set
	 * of the site language too, so the localized sample of an earlier install is no change; without that set it stays
	 * modified. A plugin folder that holds another package than the wordpress.org plugin of its name is no_checksums with
	 * the reason slug_mismatch (see is_slug_mismatch()); its PHP files that differ from the set are still listed as
	 * modified.
	 *
	 * @param string $kind 'core' | 'plugin' | 'theme'
	 * @param string $slug Slug of the plugin or theme, ignored for core.
	 * @return array{status: string, version: string, modified: array<int, string>, added: array<int, string>, reason: string}
	 *         Status is 'verified', 'modified' (changed or added files), 'no_checksums' (no set for this version) or
	 *         'unreachable' (the source did not answer). Modified and added list files relative to the package. Reason is
	 *         set for a theme without a set: no_provider, child_theme, no_folder, no_version or not_listed, for a plugin
	 *         checksums_pending or slug_mismatch.
	 */
	public function verify_package( string $kind, string $slug = '' ): array {
		global $wp_version;

		$key     = 'core' === $kind ? 'core' : $kind . ':' . $slug;
		$version = 'core' === $kind ? (string) $wp_version : (string) $this->resolve_installed_version( $kind, $slug );
		$reason  = 'theme' === $kind ? $this->theme_skip_reason( $slug ) : '';

		unset( $this->checksum_outages[ $key ] );
		$this->fetch_checksums_for_slug( $kind, $slug );

		if ( 'core' === $kind ) {
			$checksums = $this->core_checksums;
			$base      = ABSPATH;
		} elseif ( 'plugin' === $kind ) {
			$checksums = $this->plugin_checksums[ $slug ] ?? array();
			$base      = WP_PLUGIN_DIR . '/' . $slug . '/';
		} else {
			$checksums = $this->theme_checksums[ $slug ] ?? array();
			$base      = $this->theme_folder( $slug );
		}

		if ( empty( $checksums ) ) {
			$unreachable = isset( $this->checksum_outages[ $key ] );
			return array(
				'status'   => $unreachable ? 'unreachable' : 'no_checksums',
				'version'  => $version,
				'modified' => array(),
				'added'    => array(),
				'reason'   => 'plugin' === $kind && $this->checksums_pending_for( $key ) ? 'checksums_pending' : ( '' !== $reason || $unreachable || 'theme' !== $kind ? $reason : 'not_listed' ),
			);
		}

		$modified = array();
		foreach ( $checksums as $path => $entry ) {
			$path     = (string) $path;
			$expected = self::expected_md5( $entry );
			if ( 'core' === $kind && 0 === strpos( $path, 'wp-content/' ) ) {
				continue;
			}
			if ( array() === $expected || ! is_file( $base . $path ) ) {
				continue;
			}
			if ( ! in_array( md5_file( $base . $path ), $expected, true ) ) {
				$modified[] = $path;
			}
		}
		if ( 'core' === $kind && in_array( 'wp-config-sample.php', $modified, true ) && 'en_US' === self::package_locale() && 'en_US' !== get_locale() ) {
			$localized = $this->locale_core_set( (string) get_locale() );
			if ( isset( $localized['wp-config-sample.php'] ) && self::checksum_matches( $localized['wp-config-sample.php'], (string) md5_file( $base . 'wp-config-sample.php' ) ) ) {
				$modified = array_values( array_diff( $modified, array( 'wp-config-sample.php' ) ) );
			}
		}

		if ( 'plugin' === $kind && $this->is_slug_mismatch( $slug, $checksums ) ) {
			return array(
				'status'   => 'no_checksums',
				'version'  => $version,
				'modified' => array_values( preg_grep( self::CODE_FILE, $modified ) ),
				'added'    => array(),
				'reason'   => 'slug_mismatch',
			);
		}

		if ( 'core' === $kind ) {
			$added = $this->added_core_files( $checksums );
		} elseif ( 'theme' === $kind ) {
			$added = $this->added_code_files( $base, $checksums );
		} else {
			$added = array();
		}

		return array(
			'status'   => array() === $modified && array() === $added ? 'verified' : 'modified',
			'version'  => $version,
			'modified' => $modified,
			'added'    => $added,
			'reason'   => '',
		);
	}

	/**
	 * Whether a plugin folder holds another package than the wordpress.org plugin of the same name (a plugin from GitHub
	 * or a vendor that reuses a closed wordpress.org slug). All three must hold:
	 *
	 * - the update data of WordPress does not list the folder as w.org/plugins/<slug>;
	 * - no plugin header in the folder names wordpress.org (Plugin URI, Author URI, Update URI);
	 * - more than half of the PHP files the set lists are missing from the folder. Only PHP counts: deleting styles,
	 *   images or language files leaves the plugin running, removing most of its PHP files does not.
	 *
	 * Everything on disk can be forged, so the header alone never decides; a forged header on an intact package keeps
	 * the comparison. The scan keeps the set either way: a file the set does not list keeps its severity.
	 *
	 * @param string               $slug      Plugin folder.
	 * @param array<string, mixed> $checksums Set of the installed version.
	 * @return bool
	 */
	private function is_slug_mismatch( string $slug, array $checksums ): bool {
		return ! $this->vouched_by_wporg( $slug ) && $this->most_code_missing( $slug, $checksums );
	}

	/**
	 * Whether WordPress lists the folder as w.org/plugins/<slug> in its update data, or a plugin header in it names
	 * wordpress.org. Reads only data WordPress holds in memory, no file.
	 *
	 * @param string $slug Plugin folder.
	 * @return bool
	 */
	private function vouched_by_wporg( string $slug ): bool {
		$updates = get_site_transient( 'update_plugins' );
		foreach ( array( 'response', 'no_update' ) as $list ) {
			foreach ( is_object( $updates ) && is_array( $updates->$list ?? null ) ? $updates->$list : array() as $file => $item ) {
				if ( dirname( (string) $file ) === $slug && 'w.org/plugins/' . $slug === ( ( (array) $item )['id'] ?? '' ) ) {
					return true;
				}
			}
		}

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( get_plugins() as $file => $data ) {
			if ( dirname( (string) $file ) !== $slug ) {
				continue;
			}
			foreach ( array( 'PluginURI', 'AuthorURI', 'UpdateURI' ) as $field ) {
				if ( 1 === preg_match( '/\b(?:WordPress|w)\.org\b/i', (string) ( $data[ $field ] ?? '' ) ) ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * Whether more than half of the PHP files a set lists are missing from the plugin folder; stops as soon as the
	 * answer is clear. A set without PHP files is never a mismatch.
	 *
	 * @param string               $slug      Plugin folder.
	 * @param array<string, mixed> $checksums Set of the installed version.
	 * @return bool
	 */
	private function most_code_missing( string $slug, array $checksums ): bool {
		$code  = preg_grep( self::CODE_FILE, array_map( 'strval', array_keys( $checksums ) ) );
		$total = count( $code );
		$found = 0;
		$gone  = 0;
		foreach ( $code as $path ) {
			if ( is_file( WP_PLUGIN_DIR . '/' . $slug . '/' . $path ) ) {
				++$found;
			} else {
				++$gone;
			}
			if ( 2 * $found >= $total || 2 * $gone > $total ) {
				break;
			}
		}

		return $total > 0 && 2 * $gone > $total;
	}

	/**
	 * Plugins whose folder holds another package than the wordpress.org plugin of their name, from the cached sets only
	 * (no request), for the doctor. A plugin the update data or its header ties to wordpress.org is skipped before its
	 * set is read.
	 *
	 * @since 1.0.8
	 *
	 * @return array<int, string> Plugin folders, sorted.
	 */
	public function slug_mismatches(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$pending    = $this->pending_checksum_slugs;
		$mismatches = array();
		foreach ( get_plugins() as $file => $data ) {
			$slug = dirname( (string) $file );
			if ( '.' === $slug || in_array( $slug, $mismatches, true ) || empty( $data['Version'] ) || $this->vouched_by_wporg( $slug ) ) {
				continue;
			}
			$set = $this->package_set( 'plugin', $slug, (string) $data['Version'], false );
			if ( is_array( $set ) && array() !== $set && $this->most_code_missing( $slug, $set ) ) {
				$mismatches[] = $slug;
			}
		}
		$this->pending_checksum_slugs = $pending;
		sort( $mismatches );

		return $mismatches;
	}

	/**
	 * Core set of another locale for the same release, cached for a day like the set of the package locale; empty when
	 * wordpress.org has none or does not answer.
	 *
	 * @param string $locale Locale, for example de_DE.
	 * @return array<string, mixed>
	 */
	private function locale_core_set( string $locale ): array {
		global $wp_version;

		$key = $this->core_checksums_key( $locale );
		$set = get_transient( $key );
		if ( is_array( $set ) ) {
			return $set;
		}
		$response = wp_remote_get( 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( (string) $wp_version ) . '&locale=' . rawurlencode( $locale ), array( 'timeout' => 10 ) );
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return array();
		}
		$data = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $data['checksums'] ?? null ) ) {
			return array();
		}
		set_transient( $key, $data['checksums'], DAY_IN_SECONDS );

		return $data['checksums'];
	}

	/**
	 * Code files in a package folder that its checksum set does not list, the place a dropped backdoor hides.
	 *
	 * @param string               $base      Package folder with a trailing slash.
	 * @param array<string, mixed> $checksums Checksums keyed by path relative to the folder.
	 * @return array<int, string> Paths relative to the folder, sorted.
	 */
	private function added_code_files( string $base, array $checksums ): array {
		$added = array();
		if ( ! is_dir( $base ) ) {
			return $added;
		}
		$root  = wp_normalize_path( $base );
		$files = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $base, \FilesystemIterator::SKIP_DOTS ), \RecursiveIteratorIterator::LEAVES_ONLY, \RecursiveIteratorIterator::CATCH_GET_CHILD );
		foreach ( $files as $file ) {
			$path = substr( wp_normalize_path( (string) $file->getPathname() ), strlen( $root ) );
			if ( $file->isFile() && 1 === preg_match( '/\.(php\d?|phtml|phar)$/i', $path ) && ! isset( $checksums[ $path ] ) ) {
				$added[] = $path;
			}
		}
		sort( $added );

		return $added;
	}

	/**
	 * PHP files in wp-admin and wp-includes that the core checksums do not list.
	 *
	 * @param array<string, mixed> $checksums Core checksums keyed by path relative to ABSPATH.
	 * @return array<int, string> Paths relative to ABSPATH, sorted.
	 */
	private function added_core_files( array $checksums ): array {
		$added    = array();
		$abspath  = wp_normalize_path( ABSPATH );
		$lang_dir = defined( 'WP_LANG_DIR' ) ? rtrim( wp_normalize_path( (string) WP_LANG_DIR ), '/' ) . '/' : '';
		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			if ( ! is_dir( ABSPATH . $dir ) ) {
				continue;
			}
			$files = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( ABSPATH . $dir, \FilesystemIterator::SKIP_DOTS ), \RecursiveIteratorIterator::LEAVES_ONLY, \RecursiveIteratorIterator::CATCH_GET_CHILD );
			foreach ( $files as $file ) {
				$full = wp_normalize_path( (string) $file->getPathname() );
				$path = substr( $full, strlen( $abspath ) );
				/** Language packs (.l10n.php) are updated apart from the release in wp-includes/languages or WP_LANG_DIR; other PHP there counts. */
				if ( '.l10n.php' === substr( $path, -9 ) && ( 0 === strpos( $path, 'wp-includes/languages/' ) || ( '' !== $lang_dir && 0 === strpos( $full, $lang_dir ) ) ) ) {
					continue;
				}
				if ( $file->isFile() && 1 === preg_match( '/\.(php\d?|phtml|phar)$/i', $path ) && ! isset( $checksums[ $path ] ) ) {
					$added[] = $path;
				}
			}
		}
		sort( $added );

		return $added;
	}

	/**
	 * Number of files that stayed unverified because wp.org did not answer the checksum request of their plugin, theme or
	 * core, counted once per path for the lifetime of this instance.
	 *
	 * @return int
	 */
	public function get_unverifiable_file_count(): int {
		return count( $this->unverifiable_files );
	}

	/**
	 * Whether wordpress.org left the checksum request of a slug unanswered in this instance.
	 *
	 * @param string $slug_key 'core', 'plugin:<slug>' or 'theme:<slug>'.
	 * @return bool
	 */
	public function has_checksum_outage( string $slug_key ): bool {
		return isset( $this->checksum_outages[ $slug_key ] );
	}

	/**
	 * Checks whether a non-empty checksum set exists for the plugin or theme of a file path; a theme only with a provider.
	 *
	 * Cache only: HTTP fetching is disabled for the duration of the check, so only checksums that are already loaded or sit
	 * in the file system cache count. Files outside plugin and theme directories return false.
	 *
	 * @param string $file_path Absolute path of the file.
	 * @return bool True when the slug has a loaded, non-empty checksum set.
	 */
	public function has_checksums_for_path( $file_path ) {
		$file_path_normalized = wp_normalize_path( $file_path );

		$previous_fetch               = $this->checksum_fetch_enabled;
		$this->checksum_fetch_enabled = false;

		try {
			$plugins_dir = wp_normalize_path( WP_PLUGIN_DIR );
			if ( strpos( $file_path_normalized, $plugins_dir ) === 0 ) {
				$relative_path = (string) substr( $file_path_normalized, strlen( $plugins_dir ) + 1 );
				$path_parts    = explode( '/', $relative_path );
				if ( empty( $path_parts[0] ) ) {
					return false;
				}

				$this->ensure_plugin_checksums_loaded();

				return ! empty( $this->plugin_checksums[ $path_parts[0] ] );
			}

			$theme = null === $this->theme_provider ? null : $this->theme_of_path( $file_path_normalized );
			if ( null !== $theme ) {
				$this->ensure_theme_checksums_loaded();

				return ! empty( $this->theme_checksums[ $theme[0] ] );
			}

			return false;
		} finally {
			$this->checksum_fetch_enabled = $previous_fetch;
		}
	}

	/**
	 * Clear plugin checksums cache (filesystem-based)
	 */
	public function clear_plugin_checksums_cache() {
		$plugins_dir = $this->checksums_dir . 'plugins/';
		if ( file_exists( $plugins_dir ) ) {
			$files = glob( $plugins_dir . '*' );
			foreach ( $files as $file ) {
				if ( is_file( $file ) ) {
					@unlink( $file );
				}
			}
		}

		$this->plugin_checksums = array();
		$this->ensure_checksums_directory();
		$this->plugin_checksums_loaded = true;
		$this->load_plugin_checksums();
	}

	/**
	 * Removes the cached theme checksum sets and "no set" markers. A host calls it when the right to its theme provider ends.
	 */
	public function clear_theme_checksums_cache() {
		$themes_dir = $this->checksums_dir . 'themes/';
		if ( file_exists( $themes_dir ) ) {
			$files = glob( $themes_dir . '*' );
			foreach ( (array) $files as $file ) {
				if ( is_file( (string) $file ) ) {
					@unlink( (string) $file );
				}
			}
		}
		$this->theme_checksums        = array();
		$this->theme_checksums_loaded = false;
	}

	/**
	 * Clear all checksums cache (Core, Plugins, Themes)
	 */
	public function clear_all_checksums_cache() {
		$this->clear_core_checksums_cache();
		$this->clear_plugin_checksums_cache();
		$this->clear_theme_checksums_cache();
	}

	/**
	 * Add file to user whitelist
	 *
	 * @param string $file_path File path
	 * @param string $reason Reason for whitelisting
	 * @param string $hash Optional pre-calculated hash
	 * @return bool Success status
	 */
	public function add_to_whitelist( $file_path, $reason = '', $hash = null ) {
		$result = $this->add_batch_to_whitelist(
			array(
				array(
					'path'   => $file_path,
					'hash'   => $hash,
					'reason' => $reason,
				),
			)
		);

		return ! empty( $result['added'] );
	}

	/**
	 * Adds several files to the user whitelist in ONE read-modify-write.
	 *
	 * Prevents the lost update of the former per-file saving and rejects hashes that the verdict feed lists as confirmed
	 * malware: the scanner would bypass the whitelist for such files anyway, so a reported success would be a false
	 * statement.
	 *
	 * @param array<int, array{path: string, hash?: string|null, reason?: string|null}|string> $items
	 * Files: absolute path as string, or array with path/hash/reason.
	 * @param string $default_reason Reason for items without their own reason.
	 * @return array{added: array<string, string>, failed: array<string, string>}
	 *         added: absolute path => hash;
	 *         failed: absolute path => reason code
	 *         (not_found|hash_failed|known_malware|save_failed).
	 */
	public function add_batch_to_whitelist( array $items, $default_reason = '' ) {
		$added   = array();
		$failed  = array();
		$entries = array();

		$abspath = wp_normalize_path( ABSPATH );

		foreach ( $items as $item ) {
			if ( is_string( $item ) ) {
				$item = array( 'path' => $item );
			}
			if ( ! is_array( $item ) || ! isset( $item['path'] ) || $item['path'] === '' ) {
				continue;
			}

			$file_path = (string) $item['path'];

			if ( ! file_exists( $file_path ) ) {
				$failed[ $file_path ] = 'not_found';
				continue;
			}

			$hash = isset( $item['hash'] ) && is_string( $item['hash'] ) && $item['hash'] !== ''
				? strtolower( $item['hash'] )
				: md5_file( $file_path );

			if ( ! $hash ) {
				$failed[ $file_path ] = 'hash_failed';
				continue;
			}

			if ( $this->is_known_malware_hash( $hash ) ) {
				$failed[ $file_path ] = 'known_malware';
				continue;
			}

			$reason = isset( $item['reason'] ) && is_string( $item['reason'] ) && $item['reason'] !== ''
				? $item['reason']
				: $default_reason;

			$normalized = wp_normalize_path( $file_path );

			$entries[ $hash ]    = array(
				'path'   => substr( $normalized, strlen( $abspath ) ),
				'reason' => sanitize_text_field( $reason ),
				'added'  => current_time( 'mysql' ),
				'source' => 'user',
			);
			$added[ $file_path ] = $hash;
		}

		if ( empty( $entries ) ) {
			return array(
				'added'  => $added,
				'failed' => $failed,
			);
		}

		$saved = $this->user_store()->mutate(
			function ( array $user_whitelist ) use ( $entries ) {
				foreach ( $entries as $hash => $entry ) {
					$user_whitelist[ $hash ] = $entry;
				}

				return $user_whitelist;
			}
		);

		if ( ! $saved ) {
			foreach ( $added as $file_path => $hash ) {
				$failed[ $file_path ] = 'save_failed';
			}

			return array(
				'added'  => array(),
				'failed' => $failed,
			);
		}

		/**
		 * Sync the in-memory state only when it is already loaded: otherwise the next ensure_whitelist_loaded() reloads fresh
		 * anyway.
		 */
		if ( $this->whitelist_loaded ) {
			foreach ( $entries as $hash => $entry ) {
				$this->whitelist[ $hash ] = $entry;
			}
		}

		return array(
			'added'  => $added,
			'failed' => $failed,
		);
	}

	/**
	 * Adds a file hash to the user whitelist without a file, for a hash taken from a report or another site.
	 *
	 * Rejects hashes that the verdict store lists as confirmed malware, like add_batch_to_whitelist().
	 *
	 * @param string $hash   MD5 hash of the file content.
	 * @param string $reason Reason for the approval.
	 * @param string $path   Optional path relative to ABSPATH, shown in the whitelist.
	 * @return string Empty on success, otherwise invalid_hash, known_malware or save_failed.
	 */
	public function add_hash_to_whitelist( $hash, $reason = '', $path = '' ) {
		$hash = strtolower( (string) $hash );
		if ( preg_match( '/^[a-f0-9]{32}\z/', $hash ) !== 1 ) {
			return 'invalid_hash';
		}

		if ( $this->is_known_malware_hash( $hash ) ) {
			return 'known_malware';
		}

		$entry = array(
			'path'   => ltrim( wp_normalize_path( (string) $path ), '/' ),
			'reason' => sanitize_text_field( $reason ),
			'added'  => current_time( 'mysql' ),
			'source' => 'user',
		);

		$saved = $this->user_store()->mutate(
			function ( array $user_whitelist ) use ( $hash, $entry ) {
				$user_whitelist[ $hash ] = $entry;

				return $user_whitelist;
			}
		);

		if ( ! $saved ) {
			return 'save_failed';
		}

		if ( $this->whitelist_loaded ) {
			$this->whitelist[ $hash ] = $entry;
		}

		return '';
	}

	/**
	 * Checks a hash against the user whitelist and the feed approvals, without file access (for report filtering).
	 *
	 * @param string $hash MD5-Hash.
	 * @return bool True when the hash is approved.
	 */
	public function is_hash_whitelisted( $hash ) {
		$hash = strtolower( (string) $hash );
		if ( $hash === '' ) {
			return false;
		}

		$this->ensure_whitelist_loaded();

		return isset( $this->whitelist[ $hash ] ) || $this->is_feed_approved_hash( $hash );
	}

	/**
	 * Returns the paths approved through the user whitelist together with their hashes, the basis of the hash drift hint in
	 * the report.
	 *
	 * @return array<string, array<int, string>> Normalized relative path => hashes.
	 */
	public function get_user_whitelisted_paths() {
		$paths = array();

		foreach ( $this->load_user_whitelist_from_file() as $hash => $entry ) {
			if ( ! is_array( $entry ) || ! isset( $entry['path'] ) || $entry['path'] === '' ) {
				continue;
			}

			$path             = ltrim( wp_normalize_path( (string) $entry['path'] ), '/' );
			$paths[ $path ][] = strtolower( (string) $hash );
		}

		return $paths;
	}

	/**
	 * Gets the OPcache safe user whitelist store lazily.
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
	 * Load user whitelist from persistent file
	 *
	 * @return array User whitelist
	 */
	private function load_user_whitelist_from_file() {
		return $this->user_store()->load();
	}

	/**
	 * Add multiple files to whitelist
	 *
	 * @param array $files Array of file paths
	 * @param string $reason Reason for whitelisting
	 * @return array Results with success/failure per file
	 */
	public function add_multiple_to_whitelist( $files, $reason = '' ) {
		$batch = $this->add_batch_to_whitelist( $files, $reason );

		$results = array();
		foreach ( $files as $file_path ) {
			$results[ $file_path ] = isset( $batch['added'][ $file_path ] );
		}

		return $results;
	}

	/**
	 * Remove file from user whitelist
	 *
	 * @param string $hash MD5 hash to remove
	 * @return bool Success status
	 */
	public function remove_from_whitelist( $hash ) {
		$this->ensure_whitelist_loaded();

		$found = false;
		$saved = $this->user_store()->mutate(
			function ( array $user_whitelist ) use ( $hash, &$found ) {
				if ( isset( $user_whitelist[ $hash ] ) ) {
					$found = true;
					unset( $user_whitelist[ $hash ] );
				}

				return $user_whitelist;
			}
		);

		if ( ! $found ) {
			return false;
		}

		unset( $this->whitelist[ $hash ] );

		return $saved;
	}

	/**
	 * The operator entries, like get_user_whitelist().
	 *
	 * Until 1.0.0 this returned the merged whitelist the scan reads, with the package and feed hashes, and a host exported
	 * the feed with it. Feed entries never leave the engine: the scan reads them through is_hash_whitelisted() and
	 * is_whitelisted(), lists and exports carry only what the operator approved.
	 *
	 * @deprecated 1.0.1 Use get_user_whitelist().
	 *
	 * @return array Operator entries by hash.
	 */
	public function get_all_whitelist() {
		if ( function_exists( '_deprecated_function' ) ) {
			_deprecated_function( __METHOD__, '1.0.1', 'get_user_whitelist()' );
		}

		return $this->get_user_whitelist();
	}

	/**
	 * Get user whitelist entries only
	 *
	 * @return array User whitelist entries
	 */
	public function get_user_whitelist() {
		return $this->load_user_whitelist_from_file();
	}

	/**
	 * Get whitelist statistics
	 *
	 * @param bool $with_checksums Also load the checksums for core and plugins (may need network access); theme_checksums stays
	 *                             0, wordpress.org publishes none.
	 * @return array Statistics
	 */
	public function get_whitelist_stats( bool $with_checksums = true ) {
		$this->ensure_whitelist_loaded();
		if ( ! $with_checksums ) {
			/**
			 * Only the whitelist counts; the checksums cost one request per plugin to wordpress.org and are the biggest time sink on
			 * cold sites.
			 */
			return array(
				'total' => count( $this->whitelist ),
				'user'  => count( $this->get_user_whitelist() ),
			);
		}
		$this->ensure_core_checksums_loaded();
		$this->ensure_plugin_checksums_loaded();

		return array(
			'total'              => count( $this->whitelist ),
			'user'               => count( $this->get_user_whitelist() ),
			'core_checksums'     => count( $this->core_checksums ),
			'plugin_checksums'   => count( $this->plugin_checksums ),
			'theme_checksums'    => 0,
			'has_core_checksums' => ! empty( $this->core_checksums ),
		);
	}

	/**
	 * Clear WordPress Core checksums cache
	 */
	public function clear_core_checksums_cache() {
		delete_transient( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'core_checksums' ) );
		delete_transient( $this->core_checksums_key() );
		$this->core_checksums        = array();
		$this->core_checksums_loaded = false;
	}

	/**
	 * Export whitelist in JSON format
	 *
	 * @return string JSON string
	 */
	public function export_whitelist_json() {
		$user_whitelist = $this->get_user_whitelist();

		$hashes = array();
		foreach ( $user_whitelist as $hash => $entry ) {
			$hashes[] = array(
				'hash'   => $hash,
				'path'   => isset( $entry['path'] ) ? $entry['path'] : '',
				'reason' => isset( $entry['reason'] ) ? $entry['reason'] : '',
				'added'  => isset( $entry['added'] ) ? $entry['added'] : current_time( 'mysql' ),
			);
		}

		$export = array(
			'type'     => 'file_whitelist',
			'version'  => '1.0',
			'site'     => get_site_url(),
			'exported' => current_time( 'mysql' ),
			'hashes'   => $hashes,
		);

		return wp_json_encode( $export, JSON_PRETTY_PRINT );
	}

	/**
	 * Import whitelist from JSON format
	 *
	 * Each entry passes the checks of a single approval: an MD5 hash, a path of at most MAX_PATH_LENGTH characters, no
	 * content the verdict store confirms as malware. The path is normalised like add_hash_to_whitelist() does, the reason
	 * sanitised and cut to MAX_REASON_LENGTH. Entries that fail are skipped.
	 *
	 * @param string $json JSON string
	 * @return array Import results
	 */
	public function import_whitelist_json( $json ) {
		$data = json_decode( $json, true );

		if ( json_last_error() !== JSON_ERROR_NONE ) {
			return array(
				'success'  => false,
				'imported' => 0,
				'skipped'  => 0,
				'errors'   => array( 'Invalid JSON format: ' . json_last_error_msg() ),
			);
		}

		if ( ! isset( $data['type'] ) || $data['type'] !== 'file_whitelist' ) {
			return array(
				'success'  => false,
				'imported' => 0,
				'skipped'  => 0,
				'errors'   => array( 'Invalid whitelist type. Expected "file_whitelist"' ),
			);
		}

		if ( ! isset( $data['hashes'] ) || ! is_array( $data['hashes'] ) ) {
			return array(
				'success'  => false,
				'imported' => 0,
				'skipped'  => 0,
				'errors'   => array( 'Missing or invalid hashes array' ),
			);
		}

		$imported = 0;
		$skipped  = 0;
		$errors   = array();

		/**
		 * Dedup and counting INSIDE the lock: the data is read only there, otherwise the import would be a source of lost
		 * updates again.
		 */
		$import_entries = $data['hashes'];
		$manager        = $this;
		$saved          = $this->user_store()->mutate(
			function ( array $user_whitelist ) use ( $import_entries, $manager, &$imported, &$skipped ) {
				foreach ( $import_entries as $entry ) {
					$hash = is_array( $entry ) && isset( $entry['hash'] ) && is_string( $entry['hash'] ) ? strtolower( $entry['hash'] ) : '';
					if (
						preg_match( '/^[a-f0-9]{32}\z/', $hash ) !== 1
						|| ! isset( $entry['path'] ) || ! is_string( $entry['path'] ) || mb_strlen( $entry['path'] ) > self::MAX_PATH_LENGTH
						|| $manager->is_known_malware_hash( $hash )
					) {
						$skipped++;
						continue;
					}

					if ( isset( $user_whitelist[ $hash ] ) ) {
						$skipped++;
						continue;
					}

					$reason                  = isset( $entry['reason'] ) && is_string( $entry['reason'] ) ? $entry['reason'] : 'Imported from JSON';
					$user_whitelist[ $hash ] = array(
						'path'   => ltrim( wp_normalize_path( $entry['path'] ), '/' ),
						'reason' => mb_substr( sanitize_text_field( $reason ), 0, self::MAX_REASON_LENGTH ),
						'added'  => current_time( 'mysql' ),
						'source' => 'import',
					);

					$imported++;
				}

				return $user_whitelist;
			}
		);

		if ( $imported > 0 ) {
			if ( ! $saved ) {
				$errors[] = 'Failed to save imported whitelist';
			} else {
				$this->load_whitelist();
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
