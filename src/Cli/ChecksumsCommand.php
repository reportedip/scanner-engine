<?php
/**
 * WP-CLI command group checksums.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Cli
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Cli;

/**
 * Compares core, plugins and themes with the checksums of wordpress.org. wordpress.org publishes no theme checksums; a
 * theme is compared only with the set of the theme provider the host set.
 */
final class ChecksumsCommand {

	/**
	 * Columns of the result table.
	 */
	private const FIELDS = array( 'package', 'version', 'status', 'modified_files', 'added_files', 'reason' );

	/**
	 * Modified files named in the warning of one package.
	 */
	private const LISTED_FILES = 10;

	/**
	 * Paths of modified and added files per package in the JSON output; the columns modified_files and added_files keep
	 * the full count.
	 */
	private const JSON_PATHS = 50;

	/**
	 * Filter of the line printed when themes are checked for findings only, so a host can add where the comparison comes from.
	 */
	public const THEME_NOTE_FILTER = 'reportedip_scanner_theme_checksums_note';

	/**
	 * Verifies the files of WordPress core and plugins against the checksums of wordpress.org.
	 *
	 * Without a flag it checks core, every installed plugin in a folder and every theme. wordpress.org publishes no theme
	 * checksums: with a theme provider of the host a theme is compared with the set of its version, a code file the set does
	 * not list counts as added; without one every theme shows as no_checksums and a line says that themes are checked for
	 * findings only. A child theme, a theme the provider has no set for and a plugin that is not on wordpress.org (premium
	 * and custom code) show as no_checksums. A package whose source did not answer shows as unreachable, and a warning says
	 * so. Removed files are not counted as modified. A PHP file in wp-admin or wp-includes that the core release does not
	 * ship counts as added and makes core modified. The wp-config-sample.php of an English package on a site in another
	 * language is also compared with the core set of the site language. A plugin folder that holds another package than
	 * the wordpress.org plugin of its name shows as no_checksums with the reason slug_mismatch, its PHP files that differ
	 * from the set are named and fail the command like a modified package; its files are still scanned. With
	 * --format=json each package also names up to 50 modified and 50 added paths (modified_paths, added_paths).
	 *
	 * Exit codes: 0 nothing modified, 1 at least one package has modified files (also a slug_mismatch with differing PHP
	 * files), 2 the plugin or theme is not installed, 3
	 * nothing modified but at least one package unreachable.
	 *
	 * ## OPTIONS
	 *
	 * [--core]
	 * : Verify WordPress core.
	 *
	 * [--plugin=<slug>]
	 * : Verify one plugin, by the name of its folder.
	 *
	 * [--theme=<slug>]
	 * : Verify one theme, by the name of its folder. Without a theme provider it shows as no_checksums.
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - yaml
	 *   - csv
	 *   - summary
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner checksums verify
	 *     wp reportedip-scanner checksums verify --plugin=akismet --format=json
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function verify( array $args, array $assoc_args ): void {
		unset( $args );

		$packages = $this->packages( $assoc_args );
		if ( is_string( $packages ) ) {
			Output::refuse( $packages );
			return;
		}

		$manager = Context::whitelist();
		$json    = 'json' === (string) ( $assoc_args['format'] ?? 'table' );
		$local   = false;
		$changed = false;
		$rows    = array();
		$counts  = array(
			'verified'     => 0,
			'modified'     => 0,
			'no_checksums' => 0,
			'unreachable'  => 0,
		);
		foreach ( $packages as list( $kind, $slug ) ) {
			$name   = 'core' === $kind ? 'core' : $kind . ':' . $slug;
			$result = $manager->verify_package( $kind, $slug );
			$row    = array(
				'package'        => $name,
				'version'        => $result['version'],
				'status'         => $result['status'],
				'modified_files' => count( $result['modified'] ),
				'added_files'    => count( $result['added'] ),
				'reason'         => (string) ( $result['reason'] ?? '' ),
			);
			if ( $json ) {
				$row['modified_paths'] = array_slice( $result['modified'], 0, self::JSON_PATHS );
				$row['added_paths']    = array_slice( $result['added'], 0, self::JSON_PATHS );
			}
			$rows[] = $row;
			++$counts[ $result['status'] ];
			$local = $local || 'no_provider' === ( $result['reason'] ?? '' );

			if ( 'slug_mismatch' === $result['reason'] ) {
				Output::warning( sprintf( '%s: the folder holds another package than the wordpress.org plugin of this name, it was not compared; its files are scanned as usual.', $name ) );
			}
			if ( 'unreachable' === $result['status'] ) {
				Output::warning( sprintf( 'theme' === $kind ? '%s: the theme checksum service did not answer, the theme was not checked.' : '%s: wordpress.org did not answer, the package was not checked.', $name ) );
			}
			if ( array() !== $result['modified'] ) {
				$changed = true;
				$more = count( $result['modified'] ) - self::LISTED_FILES;
				Output::warning( sprintf( '%s: modified %s%s', $name, implode( ', ', array_slice( $result['modified'], 0, self::LISTED_FILES ) ), $more > 0 ? sprintf( ' (+%d more)', $more ) : '' ) );
			}
			if ( array() !== $result['added'] ) {
				$more = count( $result['added'] ) - self::LISTED_FILES;
				Output::warning( sprintf( '%s: not in the release %s%s', $name, implode( ', ', array_slice( $result['added'], 0, self::LISTED_FILES ) ), $more > 0 ? sprintf( ' (+%d more)', $more ) : '' ) );
			}
		}

		$format = (string) ( $assoc_args['format'] ?? 'table' );
		Output::items( $format, $rows, $json ? array_merge( self::FIELDS, array( 'modified_paths', 'added_paths' ) ) : self::FIELDS, array_merge( array( 'packages' => count( $rows ) ), $counts ) );
		if ( 'table' === $format ) {
			Output::line( sprintf( 'Checked %d packages: %d verified, %d modified, %d without checksums, %d unreachable.', count( $rows ), $counts['verified'], $counts['modified'], $counts['no_checksums'], $counts['unreachable'] ) );
		}
		if ( $local && 'table' === $format ) {
			Output::line( (string) apply_filters( 'reportedip_scanner_theme_checksums_note', 'Themes are checked for findings only; theme checksums need the Business plan.', 'cli' ) );
		}

		if ( $changed || $counts['modified'] > 0 ) {
			Output::halt( ExitCode::FINDINGS );
		} elseif ( $counts['unreachable'] > 0 ) {
			Output::halt( ExitCode::UNREACHABLE );
		}
	}

	/**
	 * The packages to verify as kind and slug pairs.
	 *
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return array<int, array{0: string, 1: string}>|string The packages, or the reason when a named package is not installed.
	 */
	private function packages( array $assoc_args ) {
		$plugin = (string) ( $assoc_args['plugin'] ?? '' );
		$theme  = (string) ( $assoc_args['theme'] ?? '' );
		$all    = empty( $assoc_args['core'] ) && '' === $plugin && '' === $theme;

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$plugins = array();
		foreach ( array_keys( get_plugins() ) as $file ) {
			if ( '.' !== dirname( (string) $file ) ) {
				$plugins[] = dirname( (string) $file );
			}
		}
		$themes = array_map( 'strval', array_keys( wp_get_themes() ) );

		if ( '' !== $plugin && ! in_array( $plugin, $plugins, true ) ) {
			return sprintf( 'The plugin %s is not installed. Name the folder of the plugin, `wp plugin list` shows them.', $plugin );
		}
		if ( '' !== $theme && ! in_array( $theme, $themes, true ) ) {
			return sprintf( 'The theme %s is not installed. Name the folder of the theme, `wp theme list` shows them.', $theme );
		}

		$packages = array();
		if ( $all || ! empty( $assoc_args['core'] ) ) {
			$packages[] = array( 'core', '' );
		}
		if ( $all || '' !== $plugin ) {
			foreach ( '' !== $plugin ? array( $plugin ) : $plugins as $slug ) {
				$packages[] = array( 'plugin', $slug );
			}
		}
		if ( $all || '' !== $theme ) {
			foreach ( '' !== $theme ? array( $theme ) : $themes as $slug ) {
				$packages[] = array( 'theme', $slug );
			}
		}

		return $packages;
	}
}
