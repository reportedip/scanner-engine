<?php
/**
 * Tests for the FindingNormalizer.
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
use ReportedIP\Scanner\Engine\Database\FindingNormalizer;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Tests for the FindingNormalizer.
 *
 * Covers the whitespace collapse, host variants, lowercasing after the host replacement and the 2000 character cap.
 */
final class FindingNormalizerTest extends TestCase {

	/** @var FindingNormalizer */
	private $normalizer;

	protected function setUp(): void {
		parent::setUp();

		Functions\when( 'home_url' )->justReturn( 'https://www.example.com' );
		Functions\when( 'wp_parse_url' )->alias( 'parse_url' );

		$this->normalizer = new FindingNormalizer();
	}

	/**
	 * Whitespace runs collapse into single spaces.
	 *
	 * @return void
	 */
	public function test_whitespace_runs_collapse_into_single_spaces(): void {
		self::assertSame(
			'hello world foo',
			$this->normalizer->normalize( "  Hello   World\n\t\r\n foo  " )
		);
	}

	/**
	 * Host variants yield an identical fingerprint.
	 *
	 * @return void
	 */
	public function test_host_variants_yield_an_identical_fingerprint(): void {
		$https            = '<script src="https://www.example.com/wp-content/x.js"></script>';
		$http             = '<script src="http://example.com/wp-content/x.js"></script>';
		$protocolRelative = '<script src="//www.example.com/wp-content/x.js"></script>';

		$expected = $this->normalizer->fingerprint( $https );

		self::assertSame( $expected, $this->normalizer->fingerprint( $http ) );
		self::assertSame( $expected, $this->normalizer->fingerprint( $protocolRelative ) );
	}

	/**
	 * Bare host without scheme is replaced.
	 *
	 * @return void
	 */
	public function test_bare_host_without_scheme_is_replaced(): void {
		self::assertSame(
			'besuche {site_url} und {site_url} jetzt',
			$this->normalizer->normalize( 'Besuche EXAMPLE.COM und www.Example.com jetzt' )
		);
	}

	/**
	 * Lowercasing happens after the host replacement.
	 *
	 * @return void
	 */
	public function test_lowercasing_happens_after_the_host_replacement(): void {
		/**
		 * The host replacement matches case insensitively BEFORE strtolower; the placeholder itself is lowercased afterwards.
		 */
		self::assertSame(
			'abc {site_url}/path',
			$this->normalizer->normalize( 'ABC HTTPS://EXAMPLE.COM/Path' )
		);
	}

	/**
	 * Fingerprint is a bare 32 hex md5.
	 *
	 * @return void
	 */
	public function test_fingerprint_is_a_bare_32_hex_md5(): void {
		$fingerprint = $this->normalizer->fingerprint( 'foo bar' );

		self::assertSame( 1, preg_match( '/^[a-f0-9]{32}$/', $fingerprint ) );
		self::assertSame( md5( $this->normalizer->normalize( 'foo bar' ) ), $fingerprint );
		self::assertStringNotContainsString( 'dbv2:', $fingerprint );
	}

	/**
	 * Input is capped at 2000 characters before normalization.
	 *
	 * @return void
	 */
	public function test_input_is_capped_at_2000_characters_before_normalization(): void {
		$base = str_repeat( 'a', 2000 );

		/** Differences beyond the cap must not change the fingerprint. */
		self::assertSame(
			$this->normalizer->fingerprint( $base . 'UNTERSCHIED-EINS' ),
			$this->normalizer->fingerprint( $base . 'unterschied-zwei' )
		);

		/** Differences within the cap do. */
		self::assertNotSame(
			$this->normalizer->fingerprint( $base ),
			$this->normalizer->fingerprint( 'b' . substr( $base, 1 ) )
		);
	}
}
