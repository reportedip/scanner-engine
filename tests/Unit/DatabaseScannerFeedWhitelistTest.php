<?php
/**
 * Tests that a whitelist of the feed approves a tag only by what it loads.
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
use ReportedIP\Scanner\Engine\Contracts\WhitelistFeedInterface;
use ReportedIP\Scanner\Engine\Database\DatabaseScanner;
use ReportedIP\Scanner\Engine\Tests\Support\CliTestCase;

/**
 * A feed pattern for YouTube iframes also matched data-src="https://www.youtube.com/..." and any other attribute text, so
 * an iframe with that data-src and a foreign src left no finding. The whitelist now sees only the URLs the tag loads:
 * every attribute ending in src that carries a host has to be approved on its own, a script without one by its inline
 * code, and srcdoc, event handlers and opaque URLs are never approved.
 */
final class DatabaseScannerFeedWhitelistTest extends CliTestCase {

	/**
	 * Feed pattern for YouTube iframes in the shape the central service distributes.
	 */
	private const YOUTUBE_PATTERN = '/src=["\']https?:\/\/[^"\']*youtube\.com\/embed/i';

	/**
	 * Stubs the URL parser and the own host.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();
		Functions\when( 'wp_parse_url' )->alias( 'parse_url' );
		Functions\when( 'get_site_url' )->justReturn( 'https://kunde.example' );
		Functions\when( 'home_url' )->justReturn( 'https://kunde.example' );
	}

	/**
	 * Feed with the given database whitelist entries.
	 *
	 * @param array<int, array<string, string>> $entries Entries with bucket, pattern and type.
	 * @return WhitelistFeedInterface
	 */
	private static function feed( array $entries ): WhitelistFeedInterface {
		return new class( $entries ) implements WhitelistFeedInterface {

			/**
			 * Builds the feed.
			 *
			 * @param array<int, array<string, string>> $entries Database whitelist entries.
			 */
			public function __construct( private array $entries ) {
			}

			/**
			 * No patterns.
			 *
			 * @return array<int, array<string, mixed>>
			 */
			public function whitelistPatterns(): array {
				return array();
			}

			/**
			 * No hashes.
			 *
			 * @return array<int, array<string, mixed>>
			 */
			public function whitelistHashes(): array {
				return array();
			}

			/**
			 * The entries.
			 *
			 * @return array<int, array<string, mixed>>
			 */
			public function dbWhitelist(): array {
				return $this->entries;
			}
		};
	}

	/**
	 * The feeds the tests run with: the YouTube regex, the exact domain entry, both, and none.
	 *
	 * @return array<string, WhitelistFeedInterface|null>
	 */
	private static function feeds(): array {
		$pattern = array(
			'id'      => 'iframe-patterns:1',
			'bucket'  => 'iframe-patterns',
			'pattern' => self::YOUTUBE_PATTERN,
			'type'    => 'regex',
			'reason'  => 'YouTube iframe src pattern',
		);
		$domain  = array(
			'id'      => 'iframe-domains:1',
			'bucket'  => 'iframe-domains',
			'pattern' => 'youtube.com/embed',
			'type'    => 'exact',
			'reason'  => 'YouTube',
		);

		return array(
			'feed pattern' => self::feed( array( $pattern ) ),
			'feed domain'  => self::feed( array( $domain ) ),
			'feed both'    => self::feed( array( $pattern, $domain ) ),
			'no feed'      => null,
		);
	}

	/**
	 * Feed for scripts: a script domain and an inline code pattern.
	 *
	 * @return WhitelistFeedInterface
	 */
	private static function scriptFeed(): WhitelistFeedInterface {
		return self::feed(
			array(
				array(
					'id'      => 'script-domains:1',
					'bucket'  => 'script-domains',
					'pattern' => 'googletagmanager.com',
					'type'    => 'exact',
				),
				array(
					'id'      => 'script-patterns:1',
					'bucket'  => 'script-patterns',
					'pattern' => '/gtag\(/i',
					'type'    => 'regex',
				),
			)
		);
	}

	/**
	 * Per-row post inspection with the given feed.
	 *
	 * @param string                      $content Post content.
	 * @param WhitelistFeedInterface|null $feed    Feed of the database whitelist.
	 * @param string                      $pattern Post pattern key.
	 * @return array<string, mixed>|null
	 */
	private static function inspect( string $content, ?WhitelistFeedInterface $feed, string $pattern = 'iframe_tag' ): ?array {
		$scanner = new DatabaseScanner( $feed );

		return $scanner->inspect_post_row(
			(object) array(
				'ID'            => 7,
				'post_title'    => 'Contact',
				'post_type'     => 'page',
				'post_status'   => 'publish',
				'post_modified' => '2026-11-29 10:00:00',
				'post_content'  => $content,
			),
			$pattern,
			$scanner->get_post_patterns()[ $pattern ]
		);
	}

	/**
	 * An iframe that loads a foreign page stays a finding with its pattern severity, whatever YouTube URL it carries in
	 * data-src or in other attribute text, with every feed and without one; also with upper case, other quotes, white
	 * space around the equals sign and character references.
	 *
	 * @return void
	 */
	public function test_youtube_data_src_with_a_foreign_src_stays_a_finding(): void {
		$contents = array(
			'<iframe data-src="https://www.youtube.com/embed/x" src="https://evil.example/phish"></iframe>',
			'<iframe src="https://evil.example/phish" data-src="https://www.youtube.com/embed/x"></iframe>',
			'<IFRAME DATA-SRC="https://WWW.YOUTUBE.COM/embed/x" SRC="https://evil.example/phish"></IFRAME>',
			"<iframe data-src='https://www.youtube.com/embed/x' src='https://evil.example/phish'></iframe>",
			'<iframe data-src=https://www.youtube.com/embed/x src=https://evil.example/phish></iframe>',
			"<iframe\n\tdata-src = \"https://www.youtube.com/embed/x\"\n  src =\t\"https://evil.example/phish\"></iframe>",
			'<iframe data-src="https&#58;//www.youtube.com/embed/x" src="&#104;ttps://evil.example/phish"></iframe>',
			'<iframe data-src="https://www.youtube.com/embed/x" src="https://evil&#46;example/phish"></iframe>',
			'<iframe src="https://www.youtube.com/embed/x" data-lazy-src="https://evil.example/phish"></iframe>',
			'<iframe title="src=&quot;https://www.youtube.com/embed/x&quot;" src="https://evil.example/phish"></iframe>',
			'<iframe class="src=\'https://www.youtube.com/embed/x\'" src="https://evil.example/phish"></iframe>',
			'<iframe src="https://www.youtube.com/embed/x" onload="fetch(1)"></iframe>',
			'<iframe src="https://www.youtube.com/embed/x" srcdoc="<p>login</p>"></iframe>',
			'<iframe src="https://www.youtube.com/embed/x" data-src="javascript:fetch(1)"></iframe>',
			'<iframe data-src="https://www.youtube.com/embed/x" title="</iframe>" src="https://evil.example/phish"></iframe>',
		);
		foreach ( self::feeds() as $label => $feed ) {
			foreach ( $contents as $content ) {
				$finding = self::inspect( $content, $feed );
				self::assertIsArray( $finding, $label . ': ' . $content );
				self::assertSame( 'medium', $finding['severity'], $label . ': ' . $content );
				self::assertArrayNotHasKey( 'known_embed', $finding, $label . ': ' . $content );
			}
		}
	}

	/**
	 * An exact domain entry names a host and a path: a foreign host that carries it in its path or as a prefix of its
	 * own name, userinfo and other ports are not that host.
	 *
	 * @return void
	 */
	public function test_exact_domain_entry_needs_the_host_itself(): void {
		$feed = self::feeds()['feed domain'];
		foreach ( array(
			'<iframe src="https://evil.example/youtube.com/embed/x"></iframe>',
			'<iframe src="https://evil.example/?u=youtube.com/embed"></iframe>',
			'<iframe src="https://youtube.com.evil.example/embed/x"></iframe>',
			'<iframe src="https://user@www.youtube.com/embed/x"></iframe>',
			'<iframe src="https://www.youtube.com:8443/embed/x"></iframe>',
			'<iframe src="https://www.youtube.com/embedded/x"></iframe>',
			'<iframe src="https://www.youtube.com/embed/../redirect?q=https://evil.example"></iframe>',
		) as $content ) {
			self::assertIsArray( self::inspect( $content, $feed ), $content );
		}
	}

	/**
	 * A real YouTube iframe is approved by the feed (pattern or domain), also in upper case, with single quotes and
	 * behind a lazy loading placeholder; without a feed it stays the low known embed finding.
	 *
	 * @return void
	 */
	public function test_real_youtube_iframe_is_approved_by_the_feed(): void {
		$contents = array(
			'<iframe width="560" height="315" src="https://www.youtube.com/embed/abc" title="YouTube video player" allowfullscreen></iframe>',
			'<IFRAME SRC="https://WWW.YOUTUBE.COM/embed/abc"></IFRAME>',
			"<iframe src='https://youtube.com/embed/abc'></iframe>",
			'<iframe src="about:blank" data-src="https://www.youtube.com/embed/abc"></iframe>',
			'<iframe src="https://www.youtube.com/embed/abc" data-src="https://www.youtube.com/embed/abc"></iframe>',
		);
		foreach ( self::feeds() as $label => $feed ) {
			foreach ( $contents as $content ) {
				$finding = self::inspect( $content, $feed );
				if ( $feed !== null ) {
					self::assertNull( $finding, $label . ': ' . $content );
				} elseif ( strpos( $content, 'about:blank' ) === false ) {
					self::assertSame( array( 'low', true ), array( $finding['severity'] ?? '', ! empty( $finding['known_embed'] ) ), $label . ': ' . $content );
				}
			}
		}
	}

	/**
	 * Scripts: a script domain approves only scripts whose every source loads from it, a code pattern only the inline
	 * code of a script without a source, never a URL or another attribute.
	 *
	 * @return void
	 */
	public function test_script_whitelist_reads_only_sources_and_inline_code(): void {
		$feed = self::scriptFeed();
		foreach ( array(
			'<script data-src="https://evil.example/x.js" src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>',
			'<script src="https://www.googletagmanager.com/gtag/js?id=G-1" data-lazy-src="https://evil.example/x.js"></script>',
			'<script src="https://evil.example/x.js?gtag("></script>',
			'<script src="https://evil.example/x.js" data-cfg="gtag("></script>',
			'<script src="https://evil.example/googletagmanager.com/x.js"></script>',
			'<SCRIPT DATA-CFG="gtag(">eval(atob("ZmV0Y2goMSk="))</SCRIPT>',
		) as $content ) {
			self::assertIsArray( self::inspect( $content, $feed, 'script_tag' ), $content );
		}

		foreach ( array(
			'<script async src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>',
			'<script src="https://www.googletagmanager.com/gtm.js" data-src="https://www.googletagmanager.com/gtm.js"></script>',
			'<script>gtag("js", new Date()); var config = atob("e30=");</script>',
		) as $content ) {
			self::assertNull( self::inspect( $content, $feed, 'script_tag' ), $content );
		}
	}
}
