<?php
/**
 * Tests for the OPcache safe storage of the DB scanner whitelists (6.5.16).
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
use ReportedIP\Scanner\Engine\Database\DbWhitelistManager;
use ReportedIP\Scanner\Engine\Storage\GuardedArrayStore;
use ReportedIP\Scanner\Engine\Storage\GuardedJson;
use ReportedIP\Scanner\Engine\Tests\TestCase;
use ReflectionClass;

/**
 * Tests for the OPcache safe storage of the DB scanner whitelists (6.5.16).
 *
 * The DbWhitelistManager had the same include pattern as the file whitelist: on hosts with opcache.validate_timestamps=0
 * approvals (user DB whitelist and local content fingerprints from the batch verification) stayed invisible to following
 * scans.
 */
final class DbWhitelistStoreTest extends TestCase {

	/** @var string */
	private $dir;

	/** @var string */
	private $userFile;

	/** @var string */
	private $contentFile;

	protected function setUp(): void {
		parent::setUp();

		$this->dir = sys_get_temp_dir() . '/cl-dbwl-' . uniqid( '', true );
		mkdir( $this->dir, 0777, true );
		$this->userFile    = $this->dir . '/user-db-whitelist.php';
		$this->contentFile = $this->dir . '/feed-content-whitelist-local.php';

		Functions\when( 'get_option' )->justReturn( array() );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'current_time' )->justReturn( '2026-07-30 12:00:00' );
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
	}

	protected function tearDown(): void {
		foreach ( (array) glob( $this->dir . '/*' ) as $file ) {
			@unlink( (string) $file );
		}
		@rmdir( $this->dir );
		parent::tearDown();
	}

	private function manager(): DbWhitelistManager {
		$ref = new ReflectionClass( DbWhitelistManager::class );
		/** @var DbWhitelistManager $manager */
		$manager = $ref->newInstanceWithoutConstructor();

		foreach (
			array(
				'user_whitelist_file'          => $this->userFile,
				'local_content_whitelist_file' => $this->contentFile,
				'user_store'                   => new GuardedArrayStore( $this->userFile ),
				'local_content_store'          => new GuardedArrayStore( $this->contentFile ),
				/** Point the default whitelist paths to empty targets: the test only checks the user stores. */
				'data_dir'                     => $this->dir,
				'whitelist_option'             => 'test_db_whitelist',
			) as $prop => $value
		) {
			$p = $ref->getProperty( $prop );
			$p->setValue( $manager, $value );
		}

		return $manager;
	}

	/**
	 * Add and remove round trip.
	 *
	 * @return void
	 */
	public function test_add_and_remove_round_trip(): void {
		$manager = $this->manager();

		self::assertTrue( $manager->add_to_whitelist( 'option_evil_option', 'Fehlalarm' ) );

		$raw    = (string) file_get_contents( $this->userFile );
		$stored = (array) GuardedJson::decode( $raw );
		self::assertArrayHasKey( 'option_evil_option', $stored );
		self::assertSame( 'Fehlalarm', $stored['option_evil_option']['reason'] );

		self::assertTrue( $manager->remove_from_whitelist( 'option_evil_option' ) );
		self::assertFalse( $manager->remove_from_whitelist( 'option_evil_option' ) );
	}

	/**
	 * Migration: a legacy var_export user DB whitelist (state of 6.5.15) must be preserved when adding and end up in the new
	 * format.
	 */
	public function test_legacy_user_whitelist_survives_the_format_change(): void {
		$legacy = "<?php\nif (!defined('ABSPATH')) {\n\texit;\n}\n\nreturn " . var_export(
			array(
				'alt_key' => array(
					'added_at' => '2025-11-19 22:00:00',
					'added_by' => 1,
					'reason'   => 'Alt',
				),
			),
			true
		) . ";\n";
		file_put_contents( $this->userFile, $legacy );

		$manager = $this->manager();
		self::assertTrue( $manager->add_to_whitelist( 'neu_key', 'Neu' ) );

		$stored = (array) GuardedJson::decode( (string) file_get_contents( $this->userFile ) );
		self::assertArrayHasKey( 'alt_key', $stored, 'Legacy data must not be lost' );
		self::assertArrayHasKey( 'neu_key', $stored );

		self::assertTrue( $manager->is_whitelisted( 'alt_key' ) );
		self::assertTrue( $manager->is_whitelisted( 'neu_key' ) );
	}

	/**
	 * Content fingerprint round trip and dedup.
	 *
	 * @return void
	 */
	public function test_content_fingerprint_round_trip_and_dedup(): void {
		$manager     = $this->manager();
		$fingerprint = 'aabbccddeeff00112233445566778899';

		self::assertTrue( $manager->addApprovedContentFingerprint( $fingerprint ) );
		self::assertTrue( $manager->addApprovedContentFingerprint( strtoupper( $fingerprint ) ), 'Dedup must be case insensitive' );
		self::assertFalse( $manager->addApprovedContentFingerprint( 'kein-hex' ) );

		$stored = (array) GuardedJson::decode( (string) file_get_contents( $this->contentFile ) );
		self::assertSame( array( $fingerprint ), $stored );
	}

	/**
	 * Migration of the local fingerprint store: the legacy list must be taken over completely on first access.
	 */
	public function test_legacy_content_fingerprints_are_preserved(): void {
		$legacy = "<?php\nif (!defined('ABSPATH')) {\n\texit;\n}\n\nreturn " . var_export(
			array(
				'ffeeddccbbaa99887766554433221100',
			),
			true
		) . ";\n";
		file_put_contents( $this->contentFile, $legacy );

		$manager = $this->manager();
		$manager->addApprovedContentFingerprint( 'aabbccddeeff00112233445566778899' );

		$stored = (array) GuardedJson::decode( (string) file_get_contents( $this->contentFile ) );
		self::assertContains( 'ffeeddccbbaa99887766554433221100', $stored );
		self::assertContains( 'aabbccddeeff00112233445566778899', $stored );
	}
}
