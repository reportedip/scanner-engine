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
 * Compares core and plugins with the checksums of wordpress.org. Themes have no checksums there.
 */
final class ChecksumsCommand {

	/**
	 * Columns of the result table.
	 */
	private const FIELDS = array( 'package', 'version', 'status', 'modified_files' );

	/**
	 * Modified files named in the warning of one package.
	 */
	private const LISTED_FILES = 10;

	/**
	 * Verifies the files of WordPress core and plugins against the checksums of wordpress.org.
	 *
	 * Without a flag it checks core and every installed plugin in a folder and lists every theme. wordpress.org publishes no
	 * theme checksums, so a theme always shows as no_checksums, as does a plugin that is not on wordpress.org (premium and
	 * custom code). A package that wordpress.org did not answer for shows as unreachable, and a warning says so. Removed
	 * files are not counted as modified.
	 *
	 * Exit codes: 0 nothing modified, 1 at least one package has modified files, 2 the plugin or theme is not installed.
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
	 * : List one theme, by the name of its folder. It shows as no_checksums, because wordpress.org has no theme checksums.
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
			$rows[] = array(
				'package'        => $name,
				'version'        => $result['version'],
				'status'         => $result['status'],
				'modified_files' => count( $result['modified'] ),
			);
			++$counts[ $result['status'] ];

			if ( 'unreachable' === $result['status'] ) {
				Output::warning( sprintf( '%s: wordpress.org did not answer, the package was not checked.', $name ) );
			}
			if ( array() !== $result['modified'] ) {
				$more = count( $result['modified'] ) - self::LISTED_FILES;
				Output::warning( sprintf( '%s: modified %s%s', $name, implode( ', ', array_slice( $result['modified'], 0, self::LISTED_FILES ) ), $more > 0 ? sprintf( ' (+%d more)', $more ) : '' ) );
			}
		}

		$format = (string) ( $assoc_args['format'] ?? 'table' );
		Output::items( $format, $rows, self::FIELDS, array_merge( array( 'packages' => count( $rows ) ), $counts ) );
		if ( 'table' === $format ) {
			Output::line( sprintf( 'Checked %d packages: %d verified, %d modified, %d without checksums, %d unreachable.', count( $rows ), $counts['verified'], $counts['modified'], $counts['no_checksums'], $counts['unreachable'] ) );
		}

		if ( $counts['modified'] > 0 ) {
			Output::halt( ExitCode::FINDINGS );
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
