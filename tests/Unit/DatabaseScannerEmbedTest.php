<?php
/**
 * Tests for the known embed hosts of the database scan.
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
use ReflectionProperty;
use ReportedIP\Scanner\Engine\Database\DatabaseScanner;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * A video or map from a well known embed host stays a finding, but a low one marked known_embed; any other iframe in
 * the same post keeps the pattern severity.
 */
final class DatabaseScannerEmbedTest extends TestCase {

	/**
	 * Stubs the WordPress functions the post inspection touches.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		Functions\when( 'wp_generate_password' )->justReturn( 'abcd1234' );
		Functions\when( 'get_site_url' )->justReturn( 'https://kunde.example' );
		Functions\when( 'home_url' )->justReturn( 'https://kunde.example' );
		Functions\when( 'wp_parse_url' )->alias( 'parse_url' );
	}

	/**
	 * Severity and known_embed flag per post content.
	 *
	 * @return void
	 */
	public function test_known_embed_hosts_lower_an_iframe_to_low(): void {
		$cases = array(
			'<iframe src="https://www.youtube-nocookie.com/embed/abc"></iframe>' => array( 'low', true ),
			'<iframe src="https://player.vimeo.com/video/1"></iframe><iframe src="https://www.openstreetmap.org/export/embed.html"></iframe>' => array( 'low', true ),
			'<iframe src="https://www.google.com/maps/embed?pb=1"></iframe>' => array( 'low', true ),
			'<iframe src="https://www.google.com/search?q=x"></iframe>'     => array( 'medium', false ),
			'<iframe src="https://youtube.com.evil.example/x"></iframe>'    => array( 'medium', false ),
			'<iframe src="https://youtube.com/embed/a"></iframe><iframe src="https://evil.example/x"></iframe>' => array( 'medium', false ),
			'<iframe data-src="https://www.youtube.com/embed/x" src="https://evil.example/phish"></iframe>' => array( 'medium', false ),
			'<iframe src="https://youtube.com/embed/x" srcdoc="<p>login</p>"></iframe>' => array( 'medium', false ),
			'<iframe src="https://youtube.com/embed/x" onload="fetch(1)"></iframe>' => array( 'medium', false ),
			'<iframe title=\'src="https://www.youtube.com/embed/x"\' src="https://evil.example/phish"></iframe>' => array( 'medium', false ),
			'<iframe src=https://evil.example/phish title="src=\'https://www.youtube.com/embed/x\'"></iframe>' => array( 'medium', false ),
			'<iframe src="https://www.youtube.com/embed/x" data-lazy-src="https://evil.example/phish"></iframe>' => array( 'medium', false ),
			'<iframe src="about:blank" data-src="https://www.youtube.com/embed/x"></iframe>' => array( 'medium', false ),
			'<iframe data-src="https://www.youtube.com/embed/x"></iframe>' => array( 'medium', false ),
			'<iframe data-src="https://www.youtube.com/embed/x" title="</iframe>" src="https://evil.example/phish"></iframe>' => array( 'medium', false ),
			'<iframe src="https://www.youtube.com/embed/x></iframe><p class=" onload="fetch(1)" x="y">' => array( 'medium', false ),
			'<iframe src="https://www.youtube.com/embed/x" title="</iframe>" onload="fetch(1)">' => array( 'medium', false ),
			'<iframe src="https://evil.example\@www.youtube.com/embed/x"></iframe>' => array( 'medium', false ),
			'<iframe src="https://user@www.youtube.com/embed/x"></iframe>' => array( 'medium', false ),
			'<iframe src="https://www.youtube.com:8443/embed/x"></iframe>' => array( 'medium', false ),
			'<iframe src="https://www.youtube.com:443/embed/x"></iframe>' => array( 'low', true ),
			'<iframe src="https://www.google.com/maps/../url?q=https://evil.example"></iframe>' => array( 'medium', false ),
			'<iframe src="https://www.google.com/maps/%2E%2e/url?q=https://evil.example"></iframe>' => array( 'medium', false ),
			'<iframe src="https://www.youtube.com/embed/x" data-src="javascript:fetch(1)"></iframe>' => array( 'medium', false ),
			'<iframe src="https&#58;//www.youtube.com/embed/x"></iframe>' => array( 'low', true ),
			'<iframe src="https://www.youtube.com/embed/x" data-src="&#1;javascript:fetch(1)"></iframe>' => array( 'medium', false ),
		);

		foreach ( $cases as $content => $expected ) {
			$finding = $this->inspect( $content );
			self::assertSame( $expected, array( $finding['severity'], ! empty( $finding['known_embed'] ) ), $content );
		}
	}

	/**
	 * A script that loads from a foreign host through any *src attribute stays a finding, also with an empty src.
	 *
	 * @return void
	 */
	public function test_foreign_data_src_keeps_a_script_finding(): void {
		foreach ( array( '<script data-src="https://evil.example/x.js"></script>', '<script data-src="https://evil.example/x.js" src=""></script>' ) as $content ) {
			$finding = $this->inspect( $content, false, 'script_tag' );
			self::assertSame( 'post_injection', $finding['type'], $content );
			self::assertSame( 'External script source detected', $finding['description'], $content );
		}
	}

	/**
	 * A src a browser reads as a foreign host or as code after decoding character references, dropping white space and
	 * reading backslashes as slashes is a finding; relative, own host and about:blank sources stay harmless.
	 *
	 * @return void
	 */
	public function test_obscured_sources_stay_findings(): void {
		$findings = array(
			'script_tag' => array(
				'<script src="https&#58;//evil.example/x.js"></script>',
				'<script src="https&#58//evil.example/x.js"></script>',
				'<script src="https&#x3a;//evil.example/x.js"></script>',
				'<script src="ht&Tab;tps://evil.example/x.js"></script>',
				'<script src="ht&#13;tps://evil.example/x.js"></script>',
				'<script src="ht&#x0D;tps://evil.example/x.js"></script>',
				'<script src="&#1;//evil.example/x.js"></script>',
				'<script src="&#x1f;//evil.example/x.js"></script>',
				'<script src="https:\evil.example/x.js"></script>',
				'<script src="/\evil.example/x.js"></script>',
				'<script src="https:///evil.example/x.js"></script>',
				'<script src="///evil.example/x.js"></script>',
				'<script src="https:evil.example/x.js"></script>',
				'<script src="data:,eval(atob(1))"></script>',
				'<script src="javascript:fetch(1)"></script>',
				'<script src="vbscript:x"></script>',
				'<script src="blob:https://kunde.example/1"></script>',
				'<script src="/a.js" data-src="data:,fetch(1)"></script>',
			),
			'iframe_tag' => array(
				'<iframe src="javascript:fetch(1)"></iframe>',
				'<iframe src="JaVaScRiPt&colon;fetch(1)"></iframe>',
				'<iframe src="java&#13;script:fetch(1)"></iframe>',
				'<iframe src="data:text/html;base64,PHA+"></iframe>',
			),
		);
		foreach ( $findings as $pattern => $contents ) {
			foreach ( $contents as $content ) {
				self::assertSame( 'post_injection', $this->inspect( $content, false, $pattern )['type'], $content );
			}
		}

		$harmless = array(
			'<script src="/wp-includes/js/x.js"></script>'     => 'script_tag',
			'<script src="x.js?a=1&amp;b=2"></script>'         => 'script_tag',
			'<script src="https://kunde.example/x.js"></script>' => 'script_tag',
			'<script src="https&#58;//kunde.example/x.js"></script>' => 'script_tag',
			'<iframe src="about:blank"></iframe>'              => 'iframe_tag',
			'<iframe src="/embed/x"></iframe>'                 => 'iframe_tag',
		);
		foreach ( $harmless as $content => $pattern ) {
			self::assertNull( $this->row( $content, false, $pattern ), $content );
		}
	}

	/**
	 * A real src without a host (lazy loading placeholder) leaves the description to the first hosted *src; an opaque
	 * real src names itself.
	 *
	 * @return void
	 */
	public function test_hostless_src_leaves_the_description_to_the_hosted_source(): void {
		$cases = array(
			'<iframe src="about:blank" data-lazy-src="https://www.youtube.com/embed/x"></iframe>' => 'Iframe embedding: https://www.youtube.com/embed/x',
			'<iframe src="javascript:fetch(1)" data-src="https://www.youtube.com/embed/x"></iframe>' => 'Iframe embedding: javascript:fetch(1)',
		);
		foreach ( $cases as $content => $description ) {
			$finding = $this->inspect( $content );
			self::assertSame( array( 'medium', $description ), array( $finding['severity'], $finding['description'] ), $content );
		}
	}

	/**
	 * A tag whose match ends inside its opening part is read on to the > that really ends it, at most 500 bytes beyond
	 * the match: the excerpt shows the foreign host and the description names it; the hashed match stays the raw match.
	 *
	 * @return void
	 */
	public function test_truncated_tag_is_read_on_to_its_real_end(): void {
		$content = '<iframe data-src="https://www.youtube.com/embed/x" title="</iframe>" alt="a>b" src="https://evil.example/phish"></iframe>';
		$finding = $this->inspect( $content );

		self::assertSame( 'medium', $finding['severity'] );
		self::assertSame( 'Truncated tag (attributes may continue beyond the match): https://evil.example/phish', $finding['description'] );
		self::assertSame( 'Zeile 1: ' . substr( $content, 0, -9 ), $finding['fingerprint_source'] );
		self::assertStringContainsString( 'src="https://evil.example/phish">', $finding['context'] );
		self::assertSame( '<iframe data-src="https://www.youtube.com/embed/x" title="</iframe>', $finding['matched_content'] );

		$long    = '<script title="</script>' . str_repeat( 'a', 600 ) . '" src="https://evil.example/x.js"></script>';
		$finding = $this->inspect( $long, false, 'script_tag' );

		self::assertSame( 'Truncated tag (attributes may continue beyond the match)', $finding['description'] );
		self::assertSame( 'Zeile 1: ' . substr( $long, 0, 24 + 500 ), $finding['fingerprint_source'] );
	}

	/**
	 * A malware verdict of the feed on the content beats the embed heuristic: critical and no known_embed flag.
	 *
	 * @return void
	 */
	public function test_feed_malware_verdict_beats_a_known_embed(): void {
		$finding = $this->inspect( '<iframe src="https://www.youtube.com/embed/abc"></iframe>', true );

		self::assertSame( 'critical', $finding['severity'] );
		self::assertTrue( $finding['feed_confirmed_malware'] );
		self::assertArrayNotHasKey( 'known_embed', $finding );
	}

	/**
	 * The UTF-8 encoder of the URL normalisation gives the bytes of mb_chr() at every boundary and U+FFFD where mb_chr()
	 * fails, so a host without the mbstring extension decodes numeric references the same way.
	 *
	 * @return void
	 */
	public function test_code_point_encoder_matches_mb_chr(): void {
		$encode = new \ReflectionMethod( DatabaseScanner::class, 'utf8_char' );
		$encode->setAccessible( true );
		foreach ( array( 0x21, 0x7e, 0x80, 0xe9, 0x7ff, 0x800, 0x2f, 0xd7ff, 0xe000, 0xfffd, 0xffff, 0x10000, 0x1f600, 0x10ffff ) as $code ) {
			self::assertSame( mb_chr( $code, 'UTF-8' ), $encode->invoke( null, $code ), dechex( $code ) );
		}
		foreach ( array( 0xd800, 0xdfff, 0x110000, -1 ) as $code ) {
			self::assertSame( "\u{FFFD}", $encode->invoke( null, $code ), dechex( $code ) );
		}
	}

	/**
	 * Finding of the per-row post inspection, which has to report one.
	 *
	 * @param string $content Post content.
	 * @param bool   $malware Whether the feed knows the content as malware.
	 * @param string $pattern Post pattern key.
	 * @return array<string, mixed>
	 */
	private function inspect( string $content, bool $malware = false, string $pattern = 'iframe_tag' ): array {
		$finding = $this->row( $content, $malware, $pattern );
		self::assertIsArray( $finding, $content );

		return $finding;
	}

	/**
	 * Runs the per-row post inspection of a tag pattern on a scanner that trusts nothing.
	 *
	 * @param string $content Post content.
	 * @param bool   $malware Whether the feed knows the content as malware.
	 * @param string $pattern Post pattern key.
	 * @return array<string, mixed>|null
	 */
	private function row( string $content, bool $malware, string $pattern ): ?array {
		$scanner  = new DatabaseScanner();
		$property = new ReflectionProperty( DatabaseScanner::class, 'whitelist_manager' );
		$property->setValue(
			$scanner,
			new class( $malware ) {
				/**
				 * Whether the feed knows the content as malware.
				 *
				 * @var bool
				 */
				private bool $malware;

				/**
				 * Builds the double.
				 *
				 * @param bool $malware Feed malware verdict.
				 */
				public function __construct( bool $malware ) {
					$this->malware = $malware;
				}

				/**
				 * Trusts and approves nothing; knows the content as malware when told so.
				 *
				 * @param string       $name Method name.
				 * @param array<mixed> $args Arguments.
				 * @return bool
				 */
				public function __call( string $name, array $args ): bool {
					return $this->malware && $name === 'isKnownMalwareContentFingerprint';
				}
			}
		);

		$patterns = $scanner->get_post_patterns();
		$finding  = $scanner->inspect_post_row(
			(object) array(
				'ID'            => 7,
				'post_title'    => 'Contact',
				'post_type'     => 'page',
				'post_status'   => 'publish',
				'post_modified' => '2026-11-28 10:00:00',
				'post_content'  => $content,
			),
			$pattern,
			$patterns[ $pattern ]
		);

		return $finding;
	}
}
