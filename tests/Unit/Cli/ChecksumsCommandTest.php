<?php
/**
 * Tests for the checksums command group.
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

namespace ReportedIP\Scanner\Engine\Tests\Unit\Cli;

use Brain\Monkey\Functions;
use ReportedIP\Scanner\Engine\Cli\ChecksumsCommand;
use ReportedIP\Scanner\Engine\Cli\ExitCode;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;
use ReportedIP\Scanner\Engine\Tests\Support\FindingsCliTestCase;

/**
 * Covers the status of a package without wordpress.org data, a verified and a modified plugin and the exit codes.
 */
final class ChecksumsCommandTest extends FindingsCliTestCase {

	/**
	 * Installed plugins handed to get_plugins().
	 *
	 * @var array<string, array<string, string>>
	 */
	private array $plugins = array();

	/**
	 * Answers of wordpress.org by URL fragment: code and body. Anything else is a 404.
	 *
	 * @var array<string, array{0: int, 1: string}>
	 */
	private array $answers = array();

	/**
	 * Stubs the plugin list, the theme list and the HTTP calls.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		$GLOBALS['wp_version'] = '6.8';
		$this->plugins         = array();
		$this->answers         = array();

		Functions\when( 'get_locale' )->justReturn( 'en_US' );
		Functions\when( 'get_theme_root' )->justReturn( WP_CONTENT_DIR . '/themes' );
		Functions\when( 'get_plugins' )->alias( fn(): array => $this->plugins );
		Functions\when( 'wp_get_themes' )->justReturn( array() );
		Functions\when( 'wp_remote_get' )->alias(
			function ( string $url ): array {
				foreach ( $this->answers as $fragment => $answer ) {
					if ( false !== strpos( $url, $fragment ) ) {
						return array(
							'code' => $answer[0],
							'body' => $answer[1],
						);
					}
				}

				return array(
					'code' => 404,
					'body' => '',
				);
			}
		);
		Functions\when( 'wp_remote_retrieve_response_code' )->alias( static fn( array $response ): int => $response['code'] );
		Functions\when( 'wp_remote_retrieve_body' )->alias( static fn( array $response ): string => $response['body'] );
	}

	/**
	 * Runs verify and returns the exit code.
	 *
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return int
	 */
	private function verify( array $assoc_args = array() ): int {
		$this->register();

		return $this->exitCode(
			static function () use ( $assoc_args ): void {
				( new ChecksumsCommand() )->verify( array(), $assoc_args );
			}
		);
	}

	/**
	 * The result table rows by package.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	private function rows(): array {
		return array_column( FakeWpCli::$tables[0]['items'], null, 'package' );
	}

	/**
	 * Wordpress.org checksums of a plugin in the shape of its API.
	 *
	 * @param array<string, string> $md5s MD5 hash by file path of the plugin.
	 * @return array{0: int, 1: string}
	 */
	private function pluginChecksums( array $md5s ): array {
		$files = array();
		foreach ( $md5s as $path => $md5 ) {
			$files[ $path ] = array(
				'md5'    => $md5,
				'sha256' => hash( 'sha256', $path ),
			);
		}

		return array( 200, (string) json_encode( array( 'files' => $files ) ) );
	}

	/**
	 * Without a flag core and every folder plugin are listed: a 404 is no_checksums, a server error is unreachable with a
	 * warning, a single file plugin is left out, and neither alone fails the command.
	 *
	 * @return void
	 */
	public function test_checksums_names_packages_without_wporg_data(): void {
		$this->plugins = array(
			'demo/demo.php' => array( 'Version' => '1.0' ),
			'hello.php'     => array( 'Version' => '1.7' ),
		);
		$this->answers = array( 'api.wordpress.org/core' => array( 500, '' ) );

		self::assertSame( ExitCode::UNREACHABLE, $this->verify(), 'nothing modified, but core was not checked' );

		self::assertSame( array( 'package', 'version', 'status', 'modified_files', 'added_files', 'reason' ), FakeWpCli::$tables[0]['fields'] );
		self::assertSame(
			array(
				'core'        => array( '6.8', 'unreachable', 0 ),
				'plugin:demo' => array( '1.0', 'no_checksums', 0 ),
			),
			array_map(
				static fn( array $row ): array => array( $row['version'], $row['status'], $row['modified_files'] ),
				$this->rows()
			)
		);
		self::assertStringContainsString( 'core: wordpress.org did not answer', $this->output() );
		self::assertStringContainsString( 'Checked 2 packages: 0 verified, 0 modified, 1 without checksums, 1 unreachable.', $this->output() );
	}

	/**
	 * A plugin whose files all match is verified with exit 0, a removed file does not count.
	 *
	 * @return void
	 */
	public function test_checksums_verified_plugin_exits_zero(): void {
		$this->plugins = array( 'demo-checks/demo.php' => array( 'Version' => '2.1' ) );
		$this->createFile( 'wp-content/plugins/demo-checks/demo.php', 'good' );
		$this->answers = array(
			'plugin-checksums/demo-checks/2.1' => $this->pluginChecksums(
				array(
					'demo.php'    => md5( 'good' ),
					'removed.php' => md5( 'deleted on purpose' ),
				)
			),
		);

		self::assertSame( ExitCode::CLEAN, $this->verify( array( 'plugin' => 'demo-checks' ) ) );

		self::assertSame( array( 'plugin:demo-checks' ), array_keys( $this->rows() ) );
		self::assertSame( 'verified', $this->rows()['plugin:demo-checks']['status'] );
	}

	/**
	 * A changed plugin file makes the package modified, names the file and exits 1; --format=json keeps STDOUT clean.
	 *
	 * @return void
	 */
	public function test_checksums_modified_plugin_exits_one(): void {
		$this->plugins = array( 'demo-tamper/demo.php' => array( 'Version' => '3.0' ) );
		$this->createFile( 'wp-content/plugins/demo-tamper/demo.php', 'good' );
		$this->createFile( 'wp-content/plugins/demo-tamper/inc/changed.php', '<?php evil();' );
		$this->answers = array(
			'plugin-checksums/demo-tamper/3.0' => $this->pluginChecksums(
				array(
					'demo.php'        => md5( 'good' ),
					'inc/changed.php' => md5( '<?php original();' ),
				)
			),
		);

		self::assertSame( ExitCode::FINDINGS, $this->verify( array( 'plugin' => 'demo-tamper', 'format' => 'json' ) ) );

		self::assertSame( 'modified', $this->rows()['plugin:demo-tamper']['status'] );
		self::assertSame( 1, $this->rows()['plugin:demo-tamper']['modified_files'] );
		self::assertStringContainsString( 'plugin:demo-tamper: modified inc/changed.php', $this->output() );
		self::assertStringNotContainsString( 'Checked', $this->output() );
		self::assertSame( array( 'inc/changed.php' ), $this->rows()['plugin:demo-tamper']['modified_paths'] );
		self::assertSame( array(), $this->rows()['plugin:demo-tamper']['added_paths'] );
		self::assertSame( array( 'package', 'version', 'status', 'modified_files', 'added_files', 'reason', 'modified_paths', 'added_paths' ), FakeWpCli::$tables[0]['fields'] );
	}

	/**
	 * The JSON output names at most 50 modified paths per package, the column keeps the full count; the table has no paths.
	 *
	 * @return void
	 */
	public function test_checksums_json_names_paths_up_to_fifty(): void {
		$this->plugins = array( 'demo-many/demo.php' => array( 'Version' => '1.0' ) );
		$md5s          = array();
		for ( $i = 0; $i < 60; $i++ ) {
			$this->createFile( sprintf( 'wp-content/plugins/demo-many/f%02d.php', $i ), 'changed' );
			$md5s[ sprintf( 'f%02d.php', $i ) ] = md5( 'original' );
		}
		$this->answers = array( 'plugin-checksums/demo-many/1.0' => $this->pluginChecksums( $md5s ) );

		self::assertSame( ExitCode::FINDINGS, $this->verify( array( 'plugin' => 'demo-many', 'format' => 'json' ) ) );
		$row = $this->rows()['plugin:demo-many'];
		self::assertSame( 60, $row['modified_files'] );
		self::assertCount( 50, $row['modified_paths'] );
		self::assertSame( 'f00.php', $row['modified_paths'][0] );

		FakeWpCli::reset();
		$this->verify( array( 'plugin' => 'demo-many' ) );
		self::assertArrayNotHasKey( 'modified_paths', $this->rows()['plugin:demo-many'] );
	}

	/**
	 * A folder with another package than the wordpress.org plugin of its name is no_checksums with slug_mismatch, named in
	 * a warning together with its PHP files that differ from the set; a differing PHP file fails the command like a modified
	 * package, without one it exits clean.
	 *
	 * @return void
	 */
	public function test_checksums_names_a_slug_mismatch(): void {
		$this->plugins = array( 'facet-example/facet-example.php' => array( 'Version' => '1.0.1' ) );
		$this->createFile( 'wp-content/plugins/facet-example/facet-example.php', '<?php // vendor build' );
		$this->answers = array(
			'plugin-checksums/facet-example/1.0.1' => $this->pluginChecksums(
				array(
					'facet-example.php' => md5( 'wporg main' ),
					'strings.php'       => md5( 'wporg strings' ),
					'admin.php'         => md5( 'wporg admin' ),
					'readme.txt'        => md5( 'wporg readme' ),
				)
			),
		);

		self::assertSame( ExitCode::FINDINGS, $this->verify( array( 'plugin' => 'facet-example' ) ) );
		self::assertSame( array( 'no_checksums', 'slug_mismatch' ), array( $this->rows()['plugin:facet-example']['status'], $this->rows()['plugin:facet-example']['reason'] ) );
		self::assertStringContainsString( 'plugin:facet-example: the folder holds another package than the wordpress.org plugin of this name', $this->output() );
		self::assertStringContainsString( 'plugin:facet-example: modified facet-example.php', $this->output(), 'its PHP files that differ from the set are named' );

		FakeWpCli::reset();
		$this->createFile( 'wp-content/plugins/facet-example/facet-example.php', 'wporg main' );
		self::assertSame( ExitCode::CLEAN, $this->verify( array( 'plugin' => 'facet-example' ) ), 'no differing PHP file, nothing to fail on' );
		self::assertSame( 'slug_mismatch', $this->rows()['plugin:facet-example']['reason'] );
	}

	/**
	 * Core is verified with the wordpress.org set, the wp-content entries are skipped.
	 *
	 * @return void
	 */
	public function test_checksums_core_flags_a_changed_file(): void {
		$this->createFile( 'wp-includes/checked-core.php', 'changed' );
		$this->createFile( 'wp-content/plugins/hello-core.php', 'changed too' );
		$this->answers = array(
			'api.wordpress.org/core' => array(
				200,
				(string) json_encode(
					array(
						'checksums' => array(
							'wp-includes/checked-core.php'   => md5( 'original' ),
							'wp-content/plugins/hello-core.php' => md5( 'original' ),
						),
					)
				),
			),
		);

		self::assertSame( ExitCode::FINDINGS, $this->verify( array( 'core' => true ) ) );

		self::assertSame( array( 'core' ), array_keys( $this->rows() ) );
		self::assertSame( 1, $this->rows()['core']['modified_files'] );
		self::assertStringContainsString( 'core: modified wp-includes/checked-core.php', $this->output() );
	}

	/**
	 * A PHP file in wp-admin or wp-includes that the release does not ship is named as added and makes core modified; a log
	 * file there is no code and stays out.
	 *
	 * @return void
	 */
	public function test_checksums_core_names_an_added_php_file(): void {
		$this->createFile( 'wp-includes/shipped-core.php', 'original' );
		$this->createFile( 'wp-admin/dropped-shell.php', '<?php // not in the release' );
		$this->createFile( 'wp-admin/error_log', 'PHP Warning: written by the host' );
		$this->answers = array(
			'api.wordpress.org/core' => array( 200, (string) json_encode( array( 'checksums' => array( 'wp-includes/shipped-core.php' => md5( 'original' ) ) ) ) ),
		);

		self::assertSame( ExitCode::FINDINGS, $this->verify( array( 'core' => true ) ) );

		self::assertSame( 'modified', $this->rows()['core']['status'] );
		self::assertSame( 0, $this->rows()['core']['modified_files'] );
		self::assertStringContainsString( 'core: not in the release ', $this->output() );
		self::assertStringContainsString( 'wp-admin/dropped-shell.php', $this->output() );
		self::assertStringNotContainsString( 'error_log', $this->output() );
	}

	/**
	 * Every file PHP runs counts as added (.phtml, .phar, a .l10n.php outside the language folders, a symlink to PHP, any
	 * other PHP inside them); only the .l10n.php language packs in wp-includes/languages and WP_LANG_DIR stay out. Runs in
	 * its own process, so WP_LANG_DIR stays undefined for the other tests.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 *
	 * @return void
	 */
	public function test_checksums_core_added_files_skip_language_packs(): void {
		define( 'WP_LANG_DIR', ABSPATH . 'wp-admin/lang-pack-test' );
		$this->createFile( 'wp-includes/shipped-core.php', 'original' );
		$this->createFile( 'wp-includes/drop.phtml', '<?php // phtml' );
		$this->createFile( 'wp-admin/drop.phar', 'phar' );
		$this->createFile( 'wp-includes/drop.l10n.php', '<?php return array();' );
		$this->createFile( 'wp-includes/languages/de_DE.l10n.php', '<?php return array();' );
		$this->createFile( 'wp-includes/languages/shell.php', '<?php // dropped' );
		$this->createFile( 'wp-admin/lang-pack-test/admin-de_DE.l10n.php', '<?php return array();' );
		$this->createFile( 'wp-admin/lang-pack-test/drop.php', '<?php // dropped' );
		$this->createFile( 'link-target.php', '<?php // outside' );
		$link   = ABSPATH . 'wp-includes/linked.php';
		$linked = @symlink( ABSPATH . 'link-target.php', $link );
		$this->answers = array(
			'api.wordpress.org/core' => array( 200, (string) json_encode( array( 'checksums' => array( 'wp-includes/shipped-core.php' => md5( 'original' ) ) ) ) ),
		);

		self::assertSame( ExitCode::FINDINGS, $this->verify( array( 'core' => true ) ) );
		if ( $linked ) {
			@unlink( $link );
		}

		$output = $this->output();
		foreach ( array( 'wp-includes/drop.phtml', 'wp-admin/drop.phar', 'wp-includes/drop.l10n.php', 'wp-includes/languages/shell.php', 'wp-admin/lang-pack-test/drop.php' ) as $added ) {
			self::assertStringContainsString( $added, $output );
		}
		if ( $linked ) {
			self::assertStringContainsString( 'wp-includes/linked.php', $output, 'a symlink to a PHP file counts' );
		}
		self::assertStringNotContainsString( 'languages/de_DE.l10n.php', $output );
		self::assertStringNotContainsString( 'admin-de_DE.l10n.php', $output );
	}

	/**
	 * Nothing modified and one package unreachable exits with 3, so a monitoring script can tell it from a clean run.
	 *
	 * @return void
	 */
	public function test_checksums_unreachable_plugin_exits_three(): void {
		$this->plugins = array( 'demo-down/demo.php' => array( 'Version' => '1.0' ) );
		$this->answers = array( 'plugin-checksums/demo-down/1.0' => array( 503, '' ) );

		self::assertSame( ExitCode::UNREACHABLE, $this->verify( array( 'plugin' => 'demo-down' ) ) );
		self::assertSame( 'unreachable', $this->rows()['plugin:demo-down']['status'] );
	}

	/**
	 * A plugin that is not installed exits with 2 before any request goes out.
	 *
	 * @return void
	 */
	public function test_checksums_refuses_a_plugin_that_is_not_installed(): void {
		$this->plugins = array( 'demo/demo.php' => array( 'Version' => '1.0' ) );

		self::assertSame( ExitCode::NOT_STARTED, $this->verify( array( 'plugin' => 'ghost' ) ) );
		self::assertStringContainsString( 'The plugin ghost is not installed', $this->output() );
		self::assertSame( array(), FakeWpCli::$tables );
	}
	/**
	 * Without a theme provider a theme is no_checksums with the reason no_provider, nothing is requested for it and one
	 * line says that themes are checked for findings only; the host can extend that line.
	 *
	 * @return void
	 */
	public function test_theme_without_provider_is_checked_for_findings_only(): void {
		$theme = new class() {

			/**
			 * Header value.
			 *
			 * @param string $key Header.
			 * @return string
			 */
			public function get( string $key ): string {
				return 'Version' === $key ? '1.2' : '';
			}

			/**
			 * No parent.
			 *
			 * @return false
			 */
			public function parent() {
				return false;
			}
		};
		Functions\when( 'wp_get_themes' )->justReturn( array( 'twentytwentyfour' => $theme ) );
		\Brain\Monkey\Filters\expectApplied( ChecksumsCommand::THEME_NOTE_FILTER )->once()->andReturn( 'Themes only for findings, see the plans.' );

		self::assertSame( 0, $this->verify( array( 'theme' => 'twentytwentyfour' ) ) );
		$row = $this->rows()['theme:twentytwentyfour'];
		self::assertSame( array( 'no_checksums', 'no_provider' ), array( $row['status'], $row['reason'] ) );
		self::assertStringContainsString( 'Themes only for findings, see the plans.', $this->output() );
	}
}
