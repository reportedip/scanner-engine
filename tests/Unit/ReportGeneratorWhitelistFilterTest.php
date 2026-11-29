<?php
/**
 * Tests for the whitelist filter of the HTML report (6.5.16).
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
use ReportedIP\Scanner\Engine\Reporting\ReportGenerator;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;
use ReportedIP\Scanner\Engine\Tests\Support\Translations;
use ReportedIP\Scanner\Engine\Tests\TestCase;
use Mockery;

/**
 * Tests for the whitelist filter of the HTML report (6.5.16).
 *
 * The report is regenerated from the STORED scan result: without the filter, freshly whitelisted findings would show up
 * again when the report is reopened, until the next scan ran. In addition the hash drift hint when a previously approved
 * file was modified.
 */
final class ReportGeneratorWhitelistFilterTest extends TestCase {

	protected function setUp(): void {
		parent::setUp();
		$this->useGermanCatalog();

		Functions\when( 'wp_normalize_path' )->alias(
			static fn( string $path ): string => str_replace( '\\', '/', $path )
		);
		Functions\when( 'esc_html' )->returnArg();
		Functions\when( 'esc_attr' )->returnArg();
		Functions\when( 'wp_json_encode' )->alias( 'json_encode' );
		Functions\when( 'size_format' )->alias( static fn( $bytes ): string => $bytes . ' B' );
	}

	/**
	 * @param array<string, bool>                       $hashVerdicts  Hash => approved?
	 * @param array<string, array<int, string>>         $whitelistedPaths
	 */
	private function generator( array $hashVerdicts, array $whitelistedPaths = array() ): ReportGenerator {
		$manager = Mockery::mock( WhitelistManager::class );
		$manager->shouldReceive( 'is_hash_whitelisted' )
			->andReturnUsing(
				static function ( string $hash ) use ( $hashVerdicts ): bool {
					return ! empty( $hashVerdicts[ $hash ] );
				}
			);
		$manager->shouldReceive( 'get_user_whitelisted_paths' )->andReturn( $whitelistedPaths );

		return new ReportGenerator( $manager );
	}

	/**
	 * @param array<int, array<string, mixed>> $files
	 * @return array<string, mixed>
	 */
	private function scanResult( array $files ): array {
		return array(
			'status'           => 'infected',
			'scanned_files'    => 100,
			'timestamp'        => '2026-07-30 12:00:00',
			'suspicious_files' => $files,
		);
	}

	/**
	 * Whitelisted finding disappears from report and counter.
	 *
	 * @return void
	 */
	public function test_whitelisted_finding_disappears_from_report_and_counter(): void {
		$html = $this->generator( array( 'aaaa1111' => true ) )->generate_html_report(
			$this->scanResult(
				array(
					array(
						'file'    => 'wp-content/uploads/frei.php',
						'hash'    => 'aaaa1111',
						'matches' => array(
							array(
								'type'     => 'sig',
								'severity' => 'high',
								'line'     => 1,
							),
						),
					),
					array(
						'file'    => 'wp-content/uploads/verdaechtig.php',
						'hash'    => 'bbbb2222',
						'matches' => array(
							array(
								'type'     => 'sig',
								'severity' => 'high',
								'line'     => 1,
							),
						),
					),
				)
			)
		);

		self::assertStringNotContainsString( 'frei.php', $html );
		self::assertStringContainsString( 'verdaechtig.php', $html );
		self::assertStringContainsString( '<td>1</td>', $html, 'The threat counter must respect the filter' );
	}

	/**
	 * Fully approved scan shows no threat section.
	 *
	 * @return void
	 */
	public function test_fully_approved_scan_shows_no_threat_section(): void {
		$html = $this->generator( array( 'aaaa1111' => true ) )->generate_html_report(
			$this->scanResult(
				array(
					array(
						'file'    => 'wp-content/uploads/frei.php',
						'hash'    => 'aaaa1111',
						'matches' => array(
							array(
								'type'     => 'sig',
								'severity' => 'high',
								'line'     => 1,
							),
						),
					),
				)
			)
		);

		self::assertStringNotContainsString( 'Erkannte Bedrohungen', $html );
		self::assertStringContainsString( '<td>0</td>', $html );
	}

	/**
	 * Hash drift produces a hint.
	 *
	 * @return void
	 */
	public function test_hash_drift_produces_a_hint(): void {
		$html = $this->generator(
			array(),
			array( 'wp-content/plugins/tool/geaendert.php' => array( 'alterhash' ) )
		)->generate_html_report(
			$this->scanResult(
				array(
					array(
						'file'    => 'wp-content/plugins/tool/geaendert.php',
						'hash'    => 'neuerhash',
						'matches' => array(
							array(
								'type'     => 'sig',
								'severity' => 'medium',
								'line'     => 3,
							),
						),
					),
				)
			)
		);

		self::assertStringContainsString( 'geaendert.php', $html );
		self::assertStringContainsString( 'stand schon auf der Whitelist', $html );
		self::assertStringContainsString( 'Prüfsumme weicht ab', $html );
	}

	/**
	 * Without catalog the drift note is english.
	 *
	 * @return void
	 */
	public function test_without_catalog_the_drift_note_is_english(): void {
		Translations::reset();

		$html = $this->generator(
			array(),
			array( 'wp-content/plugins/tool/geaendert.php' => array( 'alterhash' ) )
		)->generate_html_report(
			$this->scanResult(
				array(
					array(
						'file'    => 'wp-content/plugins/tool/geaendert.php',
						'hash'    => 'neuerhash',
						'matches' => array(
							array(
								'type'     => 'sig',
								'severity' => 'medium',
								'line'     => 3,
							),
						),
					),
				)
			)
		);

		self::assertStringContainsString( 'was already on the whitelist', $html );
		self::assertStringContainsString( 'checksum differs', $html );
		self::assertStringContainsString( 'Detected threats', $html );
	}

	/**
	 * Finding without whitelist reference stays unchanged.
	 *
	 * @return void
	 */
	public function test_finding_without_whitelist_reference_stays_unchanged(): void {
		$html = $this->generator( array() )->generate_html_report(
			$this->scanResult(
				array(
					array(
						'file'    => 'wp-content/uploads/normal.php',
						'hash'    => 'cccc3333',
						'matches' => array(
							array(
								'type'     => 'sig',
								'severity' => 'high',
								'line'     => 1,
							),
						),
					),
				)
			)
		);

		self::assertStringContainsString( 'normal.php', $html );
		self::assertStringNotContainsString( 'stand schon auf der Whitelist', $html );
	}
}
