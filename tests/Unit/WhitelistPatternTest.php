<?php
/**
 * Characterization tests for the pattern matching core of the whitelist manager.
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
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;
use ReportedIP\Scanner\Engine\Tests\TestCase;
use ReflectionClass;

/**
 * Characterization tests for the pattern matching core of the whitelist manager.
 *
 * They guard the constructor diet: the logic must not change during the refactoring.
 */
final class WhitelistPatternTest extends TestCase {

	protected function setUp(): void {
		parent::setUp();
		Functions\when( 'wp_normalize_path' )->alias(
			static fn( string $path ): string => str_replace( '\\', '/', $path )
		);
	}

	/**
	 * @param array<int, array<string, mixed>> $patterns
	 */
	private function managerWithPatterns( array $patterns ): WhitelistManager {
		$ref     = new ReflectionClass( WhitelistManager::class );
		$manager = $ref->newInstanceWithoutConstructor();
		$prop    = $ref->getProperty( 'patterns' );
		$prop->setValue( $manager, $patterns );
		/**
		 * Disable lazy loading: the test injects the patterns itself, ensure_whitelist_loaded() must not load real data.
		 */
		$flag = $ref->getProperty( 'whitelist_loaded' );
		$flag->setValue( $manager, true );
		return $manager;
	}

	/**
	 * Contains pattern matches case insensitively.
	 *
	 * @return void
	 */
	public function test_contains_pattern_matches_case_insensitively(): void {
		$manager = $this->managerWithPatterns(
			array(
				array(
					'pattern'  => '/Vendor/Autoload.php',
					'type'     => 'contains',
					'features' => array( 'all' ),
				),
			)
		);

		self::assertTrue( $manager->is_feature_whitelisted( '/var/www/vendor/autoload.php', 'all' ) );
		self::assertFalse( $manager->is_feature_whitelisted( '/var/www/wp-load.php', 'all' ) );
	}

	/**
	 * Regex pattern matches.
	 *
	 * @return void
	 */
	public function test_regex_pattern_matches(): void {
		$manager = $this->managerWithPatterns(
			array(
				array(
					'pattern'  => '#/cache/[a-f0-9]+\.php$#',
					'type'     => 'regex',
					'features' => array( 'all' ),
				),
			)
		);

		self::assertTrue( $manager->is_feature_whitelisted( '/site/cache/deadbeef.php', 'long_line_obfuscation' ) );
		self::assertFalse( $manager->is_feature_whitelisted( '/site/cache/readme.txt', 'long_line_obfuscation' ) );
	}

	/**
	 * Feature filter only applies to declared features.
	 *
	 * @return void
	 */
	public function test_feature_filter_only_applies_to_declared_features(): void {
		$manager = $this->managerWithPatterns(
			array(
				array(
					'pattern'  => '/uploads/legit.php',
					'type'     => 'contains',
					'features' => array( 'php_in_uploads' ),
				),
			)
		);

		self::assertTrue( $manager->is_feature_whitelisted( '/w/uploads/legit.php', 'php_in_uploads' ) );
		/** Another feature is NOT approved. */
		self::assertFalse( $manager->is_feature_whitelisted( '/w/uploads/legit.php', 'long_line_obfuscation' ) );
	}

	/**
	 * Features all allows everything.
	 *
	 * @return void
	 */
	public function test_features_all_allows_everything(): void {
		$manager = $this->managerWithPatterns(
			array(
				array(
					'pattern'  => '/plugins/known/',
					'type'     => 'contains',
					'features' => array( 'all' ),
				),
			)
		);

		self::assertTrue( $manager->is_feature_whitelisted( '/w/plugins/known/x.php', 'beliebiges_feature' ) );
	}

	/**
	 * Empty patterns and empty entry yield false.
	 *
	 * @return void
	 */
	public function test_empty_patterns_and_empty_entry_yield_false(): void {
		self::assertFalse(
			$this->managerWithPatterns( array() )->is_feature_whitelisted( '/w/x.php', 'all' )
		);
		self::assertFalse(
			$this->managerWithPatterns(
				array(
					array(
						'pattern'  => '',
						'type'     => 'contains',
						'features' => array( 'all' ),
					),
				)
			)
				->is_feature_whitelisted( '/w/x.php', 'all' )
		);
	}
}
