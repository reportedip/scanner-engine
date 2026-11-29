<?php
/**
 * Tests for the exclusions of the file enumeration.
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

use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\Scanner\FileEnumerator;
use ReportedIP\Scanner\Engine\Tests\Support\FakeHost;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * A folder name alone hides nothing: vendor, backup and backups cut a tree only inside a package, vendor only next to
 * Composer files, and the own plugin and data folders are excluded by their real location.
 */
final class FileEnumeratorTest extends TestCase {

	/**
	 * Temporary root of the test.
	 *
	 * @var string
	 */
	private string $root = '';

	/**
	 * Creates the temporary root.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();
		$this->root = str_replace( '\\', '/', sys_get_temp_dir() ) . '/rip-enum-' . uniqid( '', true );
	}

	/**
	 * Removes the temporary root.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		if ( is_dir( $this->root ) ) {
			$items = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $this->root, \FilesystemIterator::SKIP_DOTS ), \RecursiveIteratorIterator::CHILD_FIRST );
			foreach ( $items as $item ) {
				$item->isDir() ? rmdir( $item->getPathname() ) : unlink( $item->getPathname() );
			}
			rmdir( $this->root );
		}
		parent::tearDown();
	}

	/**
	 * Creates files below the root.
	 *
	 * @param array<int, string> $files Relative paths.
	 * @return void
	 */
	private function files( array $files ): void {
		foreach ( $files as $file ) {
			$path = $this->root . '/' . $file;
			if ( ! is_dir( dirname( $path ) ) ) {
				mkdir( dirname( $path ), 0777, true );
			}
			file_put_contents( $path, "<?php\n" );
		}
	}

	/**
	 * Enumerates one directory and returns the found files relative to the root.
	 *
	 * @param string $dir Directory below the root.
	 * @return array<int, string>
	 */
	private function enumerate( string $dir ): array {
		$found = array();
		foreach ( ( new FileEnumerator() )->enumerate( array( $this->root . '/' . $dir ) )['files'] as $file ) {
			$found[] = substr( str_replace( '\\', '/', $file ), strlen( $this->root ) + 1 );
		}
		sort( $found );

		return $found;
	}

	/**
	 * A webshell in an uploads folder named vendor, backup, backups or like the own plugin or data folder is found; the
	 * real data folder stays out.
	 *
	 * @return void
	 */
	public function test_folder_names_hide_nothing_in_uploads(): void {
		Runtime::setHost( new FakeHost( array(), $this->root . '/site/wp-content/uploads/scanner-test-storage' ) );
		$this->files(
			array(
				'site/wp-content/uploads/2026/11/vendor/x.php',
				'site/wp-content/uploads/backup/y.php',
				'site/wp-content/uploads/backups/z.php',
				'site/wp-content/uploads/2026/scanner-test-storage/w.php',
				'site/wp-content/uploads/scanner-test-host/v.php',
				'site/wp-content/uploads/scanner-test-storage/state/own.php',
			)
		);

		self::assertSame(
			array(
				'site/wp-content/uploads/2026/11/vendor/x.php',
				'site/wp-content/uploads/2026/scanner-test-storage/w.php',
				'site/wp-content/uploads/backup/y.php',
				'site/wp-content/uploads/backups/z.php',
				'site/wp-content/uploads/scanner-test-host/v.php',
			),
			$this->enumerate( 'site/wp-content/uploads' )
		);
	}

	/**
	 * The own plugin folder below WP_PLUGIN_DIR is skipped, a neighbour plugin is not.
	 *
	 * @return void
	 */
	public function test_own_plugin_folder_is_skipped_by_its_location(): void {
		$own   = WP_PLUGIN_DIR . '/scanner-test-host/rip-enum-own.php';
		$other = WP_PLUGIN_DIR . '/rip-enum-neighbour/rip-enum-other.php';
		foreach ( array( $own, $other ) as $file ) {
			if ( ! is_dir( dirname( $file ) ) ) {
				mkdir( dirname( $file ), 0777, true );
			}
			file_put_contents( $file, "<?php\n" );
		}

		$found = array_map( static fn( string $file ): string => basename( $file ), ( new FileEnumerator() )->enumerate( array( WP_PLUGIN_DIR ) )['files'] );

		foreach ( array( $own, $other ) as $file ) {
			unlink( $file );
			rmdir( dirname( $file ) );
		}
		self::assertSame( array( 'rip-enum-other.php' ), array_values( array_intersect( $found, array( 'rip-enum-own.php', 'rip-enum-other.php' ) ) ) );
	}

	/**
	 * In a plugin, vendor is skipped next to Composer files only, and an installation below a backup folder is scanned.
	 *
	 * @return void
	 */
	public function test_vendor_needs_composer_files_and_the_install_path_counts_not(): void {
		$this->files(
			array(
				'backup/kunde/wp-content/plugins/akismet/akismet.php',
				'backup/kunde/wp-content/plugins/akismet/vendor/shell.php',
				'backup/kunde/wp-content/plugins/lib/composer.json',
				'backup/kunde/wp-content/plugins/lib/vendor/pkg/a.php',
				'backup/kunde/wp-content/plugins/built/vendor/autoload.php',
				'backup/kunde/wp-content/plugins/built/vendor/pkg/b.php',
				'backup/kunde/wp-content/plugins/old/backup/c.php',
			)
		);

		self::assertSame(
			array(
				'backup/kunde/wp-content/plugins/akismet/akismet.php',
				'backup/kunde/wp-content/plugins/akismet/vendor/shell.php',
			),
			$this->enumerate( 'backup/kunde/wp-content/plugins' )
		);
	}
}
