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

		self::assertSame( ExitCode::CLEAN, $this->verify() );

		self::assertSame( array( 'package', 'version', 'status', 'modified_files' ), FakeWpCli::$tables[0]['fields'] );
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
}
