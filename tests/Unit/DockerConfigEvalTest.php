<?php
/**
 * Tests for the built-in exemption of the WordPress Docker image config.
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

namespace ReportedIP\Scanner\Engine\Tests\Unit;

use Brain\Monkey\Functions;
use ReportedIP\Scanner\Engine\Scanner\ScannerEngine;
use ReportedIP\Scanner\Engine\Signatures\SignatureDatabase;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * The official WordPress Docker image evaluates WORDPRESS_CONFIG_EXTRA in wp-config.php and wp-config-docker.php. With
 * the shipped signatures exactly that statement is no finding in the WordPress root; any other origin of the variable,
 * any other place and any other file name stays a finding.
 *
 * The fixture is wp-config-docker.php copied out of the wordpress image (/usr/src/wordpress); the image writes
 * wp-config.php from it with the same text.
 */
final class DockerConfigEvalTest extends TestCase {

	/**
	 * Files written below ABSPATH.
	 *
	 * @var array<int, string>
	 */
	private array $written = array();

	/**
	 * Stubs the WordPress functions the file inspection touches.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		Functions\when( 'wp_normalize_path' )->alias( static fn( string $path ): string => str_replace( '\\', '/', $path ) );
		Functions\when( 'wp_upload_dir' )->justReturn( array( 'basedir' => WP_CONTENT_DIR . '/uploads' ) );
		Functions\when( 'get_option' )->justReturn( array() );
	}

	/**
	 * Removes the written files.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		foreach ( $this->written as $file ) {
			@unlink( $file );
			if ( dirname( $file ) !== rtrim( ABSPATH, '/' ) ) {
				@rmdir( dirname( $file ) );
			}
		}
		parent::tearDown();
	}

	/**
	 * Signature types the shipped database reports for a text at a path below ABSPATH.
	 *
	 * @param string $relative Path below ABSPATH.
	 * @param string $text     File content.
	 * @return array<int, string>
	 */
	private function types( string $relative, string $text ): array {
		$file = ABSPATH . $relative;
		if ( ! is_dir( dirname( $file ) ) ) {
			mkdir( dirname( $file ), 0777, true );
		}
		file_put_contents( $file, $text );
		$this->written[] = $file;

		return array_column( ( new ScannerEngine( new SignatureDatabase() ) )->scan_single_file( $file )['matches'], 'type' );
	}

	/**
	 * The original image text.
	 *
	 * @return string
	 */
	private function image(): string {
		return (string) file_get_contents( dirname( __DIR__ ) . '/fixtures/docker-wp-config.txt' );
	}

	/**
	 * The image config is clean in the root under both names, and the same eval is found anywhere else.
	 *
	 * @return void
	 */
	public function test_image_config_eval_is_no_finding_in_the_root_only(): void {
		self::assertStringContainsString( 'eval($configExtra);', $this->image() );

		self::assertSame( array(), $this->types( 'wp-config.php', $this->image() ) );
		self::assertSame( array(), $this->types( 'wp-config-docker.php', $this->image() ) );
		self::assertContains( 'php_obfuscate_eval_in_block', $this->types( 'sub/wp-config.php', $this->image() ) );
		self::assertContains( 'php_obfuscate_eval_in_block', $this->types( 'wp-settings-extra.php', $this->image() ) );
	}

	/**
	 * The assignment through rtrim() and getenv(), used by other versions of the image, is accepted as well.
	 *
	 * @return void
	 */
	public function test_rtrim_getenv_assignment_is_accepted(): void {
		$text  = "<?php\n\$configExtra = rtrim((string) getenv(\"WORDPRESS_CONFIG_EXTRA\"), \"\\n\");\neval(\$configExtra);\n";
		$blank = new \ReflectionMethod( ScannerEngine::class, 'without_docker_config_eval' );

		$result = (string) $blank->invoke( null, ABSPATH . 'wp-config.php', $text );

		self::assertStringNotContainsString( 'eval(', $result );
		self::assertSame( strlen( $text ), strlen( $result ) );
		self::assertSame( $text, $blank->invoke( null, ABSPATH . 'wp-load.php', $text ) );
	}

	/**
	 * A $configExtra that comes from the request, or carries more than the variable, stays a finding.
	 *
	 * @return void
	 */
	public function test_config_extra_from_elsewhere_stays_a_finding(): void {
		$from_post = str_replace( "getenv_docker('WORDPRESS_CONFIG_EXTRA', '')", "\$_POST['x']", $this->image() );
		$appended  = str_replace( "getenv_docker('WORDPRESS_CONFIG_EXTRA', '')", "getenv_docker('WORDPRESS_CONFIG_EXTRA', '') . \$_POST['x']", $this->image() );

		$putenv    = str_replace( 'if ($configExtra = ', "putenv('WORDPRESS_CONFIG_EXTRA=' . \$_POST['x']);\nif (\$configExtra = ", $this->image() );

		self::assertNotSame( $this->image(), $from_post );
		self::assertNotSame( $this->image(), $appended );
		self::assertNotSame( $this->image(), $putenv );
		self::assertContains( 'php_obfuscate_eval_in_block', $this->types( 'wp-config.php', $from_post ) );
		self::assertContains( 'php_obfuscate_eval_in_block', $this->types( 'wp-config.php', $appended ) );
		self::assertContains( 'php_obfuscate_eval_in_block', $this->types( 'wp-config.php', $putenv ), 'putenv() can feed the variable' );

		$setters = array(
			"putenv/**/('WORDPRESS_CONFIG_EXTRA=' . \$_POST['x']);",
			"call_user_func('putenv', 'WORDPRESS_CONFIG_EXTRA=' . \$_POST['x']);",
			"apache_setenv('WORDPRESS_CONFIG_EXTRA', \$_POST['x']);",
		);
		foreach ( $setters as $setter ) {
			$text = str_replace( 'if ($configExtra = ', $setter . "\nif (\$configExtra = ", $this->image() );
			self::assertNotSame( $this->image(), $text );
			self::assertContains( 'php_obfuscate_eval_in_block', $this->types( 'wp-config.php', $text ), $setter );
		}
	}
}
