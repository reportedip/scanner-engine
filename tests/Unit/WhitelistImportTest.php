<?php
/**
 * Tests for the entry checks of the whitelist imports.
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
use ReportedIP\Scanner\Engine\Tests\Support\FakeVerdictProvider;
use ReportedIP\Scanner\Engine\Tests\Support\FindingsCliTestCase;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * An import is as strict as adding one entry: confirmed malware is refused, paths and keys have a length limit, reasons
 * are sanitised and capped. The CLI and an admin page share these imports.
 */
final class WhitelistImportTest extends FindingsCliTestCase {

	/**
	 * sanitize_text_field() strips tags like WordPress does.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();
		Functions\when( 'sanitize_text_field' )->alias( static fn( $value ): string => trim( strip_tags( (string) $value ) ) );
	}

	/**
	 * A known malware hash and an oversized path are skipped; a long reason with markup is stored sanitised and capped.
	 *
	 * @return void
	 */
	public function test_file_import_checks_every_entry(): void {
		$malware   = str_repeat( 'b', 32 );
		$whitelist = new WhitelistManager();
		$whitelist->set_verdict_cache( new FakeVerdictProvider( array( $malware => 'rejected' ) ) );

		$result = $whitelist->import_whitelist_json(
			(string) json_encode(
				array(
					'type'   => 'file_whitelist',
					'hashes' => array(
						array(
							'hash'   => str_repeat( 'a', 32 ),
							'path'   => '/wp-content/plugins/demo/vendor.php',
							'reason' => '<b>vendor code</b> ' . str_repeat( 'x', 300 ),
						),
						array(
							'hash'   => $malware,
							'path'   => 'wp-content/uploads/cache.php',
							'reason' => 'looks fine',
						),
						array(
							'hash'   => str_repeat( 'c', 32 ),
							'path'   => str_repeat( 'd/', WhitelistManager::MAX_PATH_LENGTH ),
							'reason' => 'too long',
						),
					),
				)
			)
		);

		self::assertTrue( $result['success'] );
		self::assertSame( 1, $result['imported'] );
		self::assertSame( 2, $result['skipped'] );

		$stored = ( new WhitelistManager() )->get_user_whitelist();
		self::assertSame( array( str_repeat( 'a', 32 ) ), array_keys( $stored ) );
		self::assertSame( 'wp-content/plugins/demo/vendor.php', $stored[ str_repeat( 'a', 32 ) ]['path'] );
		self::assertSame( WhitelistManager::MAX_REASON_LENGTH, mb_strlen( $stored[ str_repeat( 'a', 32 ) ]['reason'] ) );
		self::assertStringStartsWith( 'vendor code x', $stored[ str_repeat( 'a', 32 ) ]['reason'] );
	}

	/**
	 * Only keys the database scanner builds pass, within the length limit, with a sanitised reason.
	 *
	 * @return void
	 */
	public function test_db_import_checks_every_entry(): void {
		$result = ( new DbWhitelistManager() )->import_json(
			(string) json_encode(
				array(
					'type'     => 'db_whitelist',
					'findings' => array(
						array(
							'type'       => 'option',
							'identifier' => '42_script_tag',
							'reason'     => '<i>theme widget</i>',
						),
						array(
							'type'       => 'evil',
							'identifier' => '1',
							'reason'     => 'unknown kind',
						),
						array(
							'type'       => 'post',
							'identifier' => str_repeat( '9', DbWhitelistManager::MAX_KEY_LENGTH ),
							'reason'     => 'too long',
						),
						array(
							'type'       => 'post',
							'identifier' => 'with space',
							'reason'     => 'no key the scanner builds',
						),
					),
				)
			)
		);

		self::assertTrue( $result['success'] );
		self::assertSame( 1, $result['imported'] );
		self::assertSame( 3, $result['skipped'] );
		$stored = ( new DbWhitelistManager() )->get_whitelist();
		self::assertSame( array( 'option_42_script_tag' ), array_keys( $stored ) );
		self::assertSame( 'theme widget', $stored['option_42_script_tag']['reason'] );
	}
}
