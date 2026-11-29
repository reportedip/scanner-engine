<?php
/**
 * Tests for the LegacyJsonMigrator.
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

use ReportedIP\Scanner\Engine\Storage\GuardedJson;
use ReportedIP\Scanner\Engine\Storage\LegacyJsonMigrator;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Tests for the LegacyJsonMigrator.
 *
 * The guard in the new storage format only protects newly written files. Existing installations, however, hold years old
 * scan reports on disk that would stay retrievable by URL on nginx hosts. The migration upgrades this legacy data once.
 */
final class LegacyJsonMigratorTest extends TestCase {

	/** @var string */
	private $tmpDir;

	protected function setUp(): void {
		parent::setUp();
		$this->tmpDir = sys_get_temp_dir() . '/cmsadmins-migrator-' . uniqid( '', true );
		mkdir( $this->tmpDir, 0777, true );
	}

	protected function tearDown(): void {
		foreach ( (array) glob( $this->tmpDir . '/*' ) as $f ) {
			@unlink( (string) $f );
		}
		@rmdir( $this->tmpDir );
		parent::tearDown();
	}

	/**
	 * Legacy data is migrated to the guarded format.
	 *
	 * @return void
	 */
	public function test_legacy_data_is_migrated_to_the_guarded_format(): void {
		file_put_contents( $this->tmpDir . '/scan_2026_01_01_120000_abc.json', '{"status":"infected","scanned_files":12}' );
		file_put_contents( $this->tmpDir . '/latest_scan.json', '{"scan_id":"scan_2026_01_01_120000_abc"}' );

		$amount = LegacyJsonMigrator::migrateDirectory( $this->tmpDir );

		self::assertSame( 2, $amount );
		self::assertFileDoesNotExist( $this->tmpDir . '/scan_2026_01_01_120000_abc.json' );
		self::assertFileExists( $this->tmpDir . '/scan_2026_01_01_120000_abc.php' );
		self::assertFileDoesNotExist( $this->tmpDir . '/latest_scan.json' );
		self::assertFileExists( $this->tmpDir . '/latest_scan.php' );
	}

	/**
	 * Content is preserved and gets the guard.
	 *
	 * @return void
	 */
	public function test_content_is_preserved_and_gets_the_guard(): void {
		file_put_contents( $this->tmpDir . '/bericht.json', '{"status":"infected","scanned_files":12}' );

		LegacyJsonMigrator::migrateDirectory( $this->tmpDir );

		$raw = (string) file_get_contents( $this->tmpDir . '/bericht.php' );
		self::assertStringStartsWith( '<?php', $raw );

		$data = GuardedJson::decode( $raw );
		self::assertIsArray( $data );
		self::assertSame( 'infected', $data['status'] );
		self::assertSame( 12, $data['scanned_files'] );
	}

	/**
	 * An unreadable or broken legacy file must not abort the migration, but it must still disappear because it would stay
	 * retrievable otherwise.
	 */
	public function test_broken_legacy_file_is_removed_instead_of_adopted(): void {
		file_put_contents( $this->tmpDir . '/kaputt.json', 'das ist kein json' );
		file_put_contents( $this->tmpDir . '/heil.json', '{"ok":true}' );

		LegacyJsonMigrator::migrateDirectory( $this->tmpDir );

		self::assertFileDoesNotExist( $this->tmpDir . '/kaputt.json' );
		self::assertFileExists( $this->tmpDir . '/heil.php' );
	}

	/**
	 * The retention of the last ten reports sorts by modification date. If the migration assigned new timestamps, the
	 * cleanup logic would delete arbitrarily afterwards, including the newest report.
	 */
	public function test_modification_date_is_preserved(): void {
		$old = $this->tmpDir . '/scan_2026_01_01_120000_abc.json';
		file_put_contents( $old, '{"status":"clean"}' );

		$then = time() - ( 30 * 86400 );
		touch( $old, $then );

		LegacyJsonMigrator::migrateDirectory( $this->tmpDir );

		$fresh = $this->tmpDir . '/scan_2026_01_01_120000_abc.php';
		self::assertFileExists( $fresh );

		/**
		 * Tolerance for the timestamp granularity of some file systems; what matters is that the date was NOT reset to "now".
		 */
		self::assertEqualsWithDelta( $then, filemtime( $fresh ), 5, 'The timestamp must be preserved' );
		self::assertLessThan( time() - 86400, filemtime( $fresh ), 'The timestamp must not jump to now' );
	}

	/**
	 * Foreign files stay untouched.
	 *
	 * @return void
	 */
	public function test_foreign_files_stay_untouched(): void {
		file_put_contents( $this->tmpDir . '/index.php', "<?php\n// Silence is golden\n" );
		file_put_contents( $this->tmpDir . '/.htaccess', "Require all denied\n" );

		LegacyJsonMigrator::migrateDirectory( $this->tmpDir );

		self::assertSame( "<?php\n// Silence is golden\n", file_get_contents( $this->tmpDir . '/index.php' ) );
		self::assertFileExists( $this->tmpDir . '/.htaccess' );
	}

	/**
	 * Missing directory is not an error.
	 *
	 * @return void
	 */
	public function test_missing_directory_is_not_an_error(): void {
		self::assertSame( 0, LegacyJsonMigrator::migrateDirectory( $this->tmpDir . '/gibtesnicht' ) );
	}

	/**
	 * A store with an outdated guard (from an earlier version) must be raised to the current state, otherwise it keeps
	 * answering with an empty 200 instead of a 404.
	 */
	public function test_outdated_guard_is_renewed(): void {
		file_put_contents( $this->tmpDir . '/bericht.php', '<?php exit; ?>' . "\n" . '{"status":"infected"}' );

		self::assertSame( 1, LegacyJsonMigrator::migrateDirectory( $this->tmpDir ) );

		$raw = (string) file_get_contents( $this->tmpDir . '/bericht.php' );
		self::assertStringStartsWith( GuardedJson::GUARD, $raw );

		$data = GuardedJson::decode( $raw );
		self::assertSame( 'infected', $data['status'], 'The content must not be lost in the process' );
	}

	/**
	 * The protective file index.php contains no JSON: it must neither be rewritten nor removed when renewing.
	 */
	public function test_index_file_stays_untouched(): void {
		$index = "<?php\n// Silence is golden\n";
		file_put_contents( $this->tmpDir . '/index.php', $index );

		LegacyJsonMigrator::migrateDirectory( $this->tmpDir );

		self::assertFileExists( $this->tmpDir . '/index.php' );
		self::assertSame( $index, file_get_contents( $this->tmpDir . '/index.php' ) );
	}

	/**
	 * An already migrated store must not be guarded twice on a repeated run (guard inside guard).
	 */
	public function test_second_run_changes_nothing(): void {
		file_put_contents( $this->tmpDir . '/bericht.json', '{"ok":true}' );

		LegacyJsonMigrator::migrateDirectory( $this->tmpDir );
		$afterFirst = (string) file_get_contents( $this->tmpDir . '/bericht.php' );

		self::assertSame( 0, LegacyJsonMigrator::migrateDirectory( $this->tmpDir ) );
		self::assertSame( $afterFirst, file_get_contents( $this->tmpDir . '/bericht.php' ) );
	}

	/**
	 * Core of the antivirus fix: a plaintext guarded v2 store (guard plus plaintext JSON with a signature pattern) must be
	 * raised to the encoded v3 format, otherwise the hoster scanner keeps flagging it.
	 */
	public function test_plaintext_guarded_store_is_encoded(): void {
		file_put_contents(
			$this->tmpDir . '/feed-signatures.php',
			GuardedJson::GUARD . '{"signatures":[{"id":"x","pattern":"eval\\\\s*\\\\(\\\\s*base64_decode\\\\("}]}'
		);

		self::assertSame( 1, LegacyJsonMigrator::migrateDirectory( $this->tmpDir ) );

		$raw = (string) file_get_contents( $this->tmpDir . '/feed-signatures.php' );
		self::assertTrue( GuardedJson::isEncoded( $raw ), 'The file must be in the v3 format afterwards' );
		self::assertStringNotContainsString( 'base64_decode(', $raw, 'No signature token in plaintext' );

		$data = GuardedJson::decode( $raw );
		self::assertSame( 'x', $data['signatures'][0]['id'], 'The content stays lossless' );
	}

	/**
	 * An already encoded v3 store is skipped on the run (the base64 payload would otherwise be treated as plaintext and
	 * destroyed).
	 */
	public function test_v3_store_is_not_touched_again(): void {
		$raw = (string) GuardedJson::encode(
			array(
				'signatures' => array(
					array(
						'id'      => 'x',
						'pattern' => 'c99shell',
					),
				),
			)
		);
		file_put_contents( $this->tmpDir . '/feed-signatures.php', $raw );

		self::assertSame( 0, LegacyJsonMigrator::migrateDirectory( $this->tmpDir ) );
		self::assertSame( $raw, file_get_contents( $this->tmpDir . '/feed-signatures.php' ) );
	}
}
