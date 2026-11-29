<?php
/**
 * Ordered PHP file queue for chunk scanning.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Scanner
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Scanner;

use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\Storage\StoragePaths;

/**
 * Returns the complete, ordered list of PHP files to scan.
 *
 * Excluded directory trees are cut off during the iteration through a RecursiveCallbackFilterIterator instead of testing
 * every file with strpos.
 *
 * Exclusion semantics: the default patterns (such as '/vendor/') match the path below the parent of the scan root, so the
 * location of the installation itself never counts; vendor, backup and backups cut a tree only outside uploads, and
 * vendor only next to a composer.json or with an autoload.php inside. The own plugin folder and the storage folder are
 * excluded by their real location. User entries match the whole path as substrings and, resolved with realpath, as
 * prefixes. All of them cut off whole subtrees.
 */
class FileEnumerator {

	/**
	 * Default exclusion patterns.
	 *
	 * @var array<int, string>
	 */
	private $default_excluded_patterns = array(
		'/node_modules/',
		'/vendor/',
		'/.git/',
		'/.svn/',
		'/backup/',
		'/backups/',
	);

	/**
	 * Default patterns that cut a tree only inside a package: never in uploads, and vendor only as a Composer tree.
	 *
	 * @var array<int, string>
	 */
	private const PACKAGE_ONLY_PATTERNS = array( '/vendor/', '/backup/', '/backups/' );

	/**
	 * Composer verdict per vendor parent folder of this run.
	 *
	 * @var array<string, bool>
	 */
	private $composer_trees = array();

	/**
	 * Extensions under which PHP can be executed. Webshells like to disguise themselves as .phtml or .php7 because many
	 * scanners only look at .php.
	 *
	 * @var array<int, string>
	 */
	public const PHP_EXTENSIONS = array( 'php', 'phtml', 'pht', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar' );

	/**
	 * Exclusion patterns including the own plugin directory. Also excludes the host storage directory.
	 *
	 * The directory name is determined at runtime: after a rename (for example by the hoster) a fixed name would lose the
	 * self exclusion and the scanner would fall over its own signature database.
	 *
	 * @return array<int, string>
	 */
	private function defaultExcludedPatterns(): array {
		$patterns   = $this->default_excluded_patterns;
		$patterns[] = '/' . Runtime::host()->selfSlug() . '/';
		$patterns[] = '/' . basename( StoragePaths::baseDir() ) . '/';

		return $patterns;
	}

	/**
	 * Default scan paths.
	 *
	 * @return array<int, string>
	 */
	public function get_default_scan_paths(): array {
		return array(
			ABSPATH,
			ABSPATH . 'wp-admin',
			ABSPATH . 'wp-includes',
			WP_CONTENT_DIR,
			WP_CONTENT_DIR . '/themes',
			WP_CONTENT_DIR . '/plugins',
			defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins',
		);
	}

	/**
	 * Enumerates the PHP files in the given paths.
	 *
	 * The WordPress root (ABSPATH) is searched at the top level only (not
	 * recursively), all other directories recursively; single files are taken as they are.
	 *
	 * @param array<int, string>   $paths   Paths to scan (files or directories).
	 * @param array<string, mixed> $options Options; 'excluded_paths' = additional user exclusions (paths or patterns).
	 * @return array{files: array<int, string>, scan_paths: array<int, string>, excluded_paths: array<int, string>}
	 */
	public function enumerate( array $paths, array $options = array() ): array {
		$user_excluded = array();
		if ( ! empty( $options['excluded_paths'] ) && is_array( $options['excluded_paths'] ) ) {
			$user_excluded = array_values( array_filter( array_map( 'strval', $options['excluded_paths'] ) ) );
		}

		/**
		 * The frozen contract field 'excluded_paths' has the same composition as in the single pass (default patterns plus user
		 * paths).
		 */
		$excluded_paths = array_merge( $this->defaultExcludedPatterns(), $user_excluded );

		/**
		 * User paths are additionally resolved as normalized realpath prefixes, so relative or unnormalized entries exclude
		 * whole trees too.
		 */
		$excluded_prefixes = array(
			rtrim( $this->normalize( WP_PLUGIN_DIR ), '/' ) . '/' . Runtime::host()->selfSlug() . '/',
			rtrim( $this->normalize( StoragePaths::baseDir() ), '/' ) . '/',
		);
		foreach ( $user_excluded as $excluded ) {
			$real = realpath( $excluded );
			if ( $real !== false ) {
				$excluded_prefixes[] = rtrim( $this->normalize( $real ), '/' ) . '/';
			}
		}
		$patterns = array(
			'default' => $this->default_excluded_patterns,
			'user'    => $user_excluded,
		);

		$files           = array();
		$scan_paths_used = array();

		foreach ( $paths as $path ) {
			if ( ! is_string( $path ) || $path === '' || ! file_exists( $path ) || ! is_readable( $path ) ) {
				continue;
			}

			$scan_paths_used[] = $path;

			if ( is_file( $path ) ) {
				$files[] = $path;
				continue;
			}

			/**
			 * ABSPATH and wp-content only at the top level: camouflage files such as page-template-<ts>.php live there, the
			 * subfolders come one by one.
			 */
			$normalized   = rtrim( $this->normalize( $path ), '/' );
			$is_root_path = in_array(
				$normalized,
				array(
					rtrim( $this->normalize( ABSPATH ), '/' ),
					rtrim( $this->normalize( WP_CONTENT_DIR ), '/' ),
				),
				true
			);
			if ( $is_root_path ) {
				$files = array_merge( $files, $this->list_top_level_php_files( $path ) );
				continue;
			}

			$files = array_merge(
				$files,
				$this->list_php_files_recursive( $path, $patterns, $excluded_prefixes )
			);
		}

		return array(
			'files'          => array_values( $files ),
			'scan_paths'     => $scan_paths_used,
			'excluded_paths' => $excluded_paths,
		);
	}

	/**
	 * PHP files at the top level of a directory only (root path case).
	 *
	 * @param string $dir Directory.
	 * @return array<int, string>
	 */
	private function list_top_level_php_files( string $dir ): array {
		$files = array();

		$items = @scandir( $dir );
		if ( ! is_array( $items ) ) {
			return $files;
		}

		foreach ( $items as $item ) {
			if ( $item === '.' || $item === '..' ) {
				continue;
			}
			$file_path = $dir . DIRECTORY_SEPARATOR . $item;
			if ( is_file( $file_path ) && self::isPhpExtension( pathinfo( $file_path, PATHINFO_EXTENSION ) ) ) {
				$files[] = $file_path;
			}
		}

		return $files;
	}

	/**
	 * Collects PHP files recursively; excluded subtrees are already cut off by the RecursiveCallbackFilterIterator while
	 * iterating.
	 *
	 * @param string                                             $dir               Start directory.
	 * @param array{default: array<int, string>, user: array<int, string>} $excluded_patterns Substring patterns.
	 * @param array<int, string>                                 $excluded_prefixes Normalized prefixes (with a trailing slash).
	 * @return array<int, string>
	 */
	private function list_php_files_recursive( string $dir, array $excluded_patterns, array $excluded_prefixes ): array {
		$files = array();
		$root  = rtrim( $this->normalize( $dir ), '/' );
		$base  = dirname( $root );

		try {
			$directory_iterator = new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS );

			$filter = new \RecursiveCallbackFilterIterator(
				$directory_iterator,
				function ( \SplFileInfo $current ) use ( $excluded_patterns, $excluded_prefixes, $base ): bool {
					$path = $this->normalize( $current->getPathname() );

					if ( $current->isDir() ) {
						/**
						 * Directories are tested with a trailing slash, so the substring patterns ('/vendor/') already prune the tree.
						 */
						return ! $this->is_excluded( $path . '/', $base, $excluded_patterns, $excluded_prefixes );
					}

					if ( ! self::isPhpExtension( $current->getExtension() ) ) {
						return false;
					}

					return ! $this->is_excluded( $path, $base, $excluded_patterns, $excluded_prefixes );
				}
			);

			/**
			 * CATCH_GET_CHILD: an unreadable subfolder must not abort the whole tree, otherwise everything after it stays unscanned.
			 */
			$iterator = new \RecursiveIteratorIterator(
				$filter,
				\RecursiveIteratorIterator::LEAVES_ONLY,
				\RecursiveIteratorIterator::CATCH_GET_CHILD
			);

			foreach ( $iterator as $file ) {
				if ( $file instanceof \SplFileInfo && $file->isFile() ) {
					$files[] = $file->getPathname();
				}
			}
		} catch ( \Exception $e ) {
			\ReportedIP\Scanner\Engine\Runtime::host()->log( 'Malware Scanner: Error reading directory ' . $dir . ': ' . $e->getMessage() );
		}

		return $files;
	}

	/**
	 * Checks a normalized path against the prefixes and the substring patterns.
	 *
	 * @param string                                                 $normalized_path   Normalized path.
	 * @param string                                                 $base              Parent folder of the scan root.
	 * @param array{default: array<int, string>, user: array<int, string>} $excluded_patterns Substring patterns.
	 * @param array<int, string>                                     $excluded_prefixes Prefixes (with a trailing slash).
	 * @return bool True when excluded.
	 */
	private function is_excluded( string $normalized_path, string $base, array $excluded_patterns, array $excluded_prefixes ): bool {
		foreach ( $excluded_prefixes as $prefix ) {
			if ( strpos( $normalized_path, $prefix ) === 0 || $normalized_path . '/' === $prefix ) {
				return true;
			}
		}

		foreach ( $excluded_patterns['user'] as $pattern ) {
			if ( $pattern !== '' && strpos( $normalized_path, $this->normalize( $pattern ) ) !== false ) {
				return true;
			}
		}

		$relative   = (string) substr( $normalized_path, strlen( $base ) );
		$in_uploads = strpos( $relative, '/uploads/' ) !== false;
		foreach ( $excluded_patterns['default'] as $pattern ) {
			$at = strpos( $relative, $pattern );
			if ( $at === false ) {
				continue;
			}
			if ( in_array( $pattern, self::PACKAGE_ONLY_PATTERNS, true ) && ( $in_uploads || ( $pattern === '/vendor/' && ! $this->is_composer_tree( $base . substr( $relative, 0, $at ) ) ) ) ) {
				continue;
			}

			return true;
		}

		return false;
	}

	/**
	 * Whether the vendor folder below a package folder is a Composer tree.
	 *
	 * @param string $package Folder that holds the vendor folder.
	 * @return bool
	 */
	private function is_composer_tree( string $package ): bool {
		if ( ! isset( $this->composer_trees[ $package ] ) ) {
			$this->composer_trees[ $package ] = is_file( $package . '/composer.json' ) || is_file( $package . '/vendor/autoload.php' );
		}

		return $this->composer_trees[ $package ];
	}

	/**
	 * @param string $extension File extension without a dot.
	 * @return bool
	 */
	public static function isPhpExtension( string $extension ): bool {
		return in_array( strtolower( $extension ), self::PHP_EXTENSIONS, true );
	}

	/**
	 * Path normalization (backslashes to slashes) without a hard WordPress dependency, so the class stays usable in unit
	 * tests without a stub.
	 *
	 * @param string $path Path.
	 * @return string Normalized path.
	 */
	private function normalize( string $path ): string {
		return str_replace( '\\', '/', $path );
	}
}
