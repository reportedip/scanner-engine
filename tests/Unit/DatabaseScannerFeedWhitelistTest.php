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
	 * The feeds the tests run with: the YouTube regex, the exact domain entries (YouTube, YouTube-nocookie, the Vimeo
	 * player), both, and none. Every feed lists cdn.jsdelivr.net as safe CDN.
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
		$domains = array();
		foreach ( array( 'youtube.com/embed', 'youtube-nocookie.com/embed', 'player.vimeo.com' ) as $number => $entry ) {
			$domains[] = array(
				'id'      => 'iframe-domains:' . $number,
				'bucket'  => 'iframe-domains',
				'pattern' => $entry,
				'type'    => 'exact',
				'reason'  => 'Video embed',
			);
		}
		$cdn = array(
			'id'     => 'safe-cdn-domains:1',
			'bucket' => 'safe-cdn-domains',
			'value'  => 'cdn.jsdelivr.net',
		);

		return array(
			'feed pattern' => self::feed( array( $pattern, $cdn ) ),
			'feed domain'  => self::feed( array_merge( $domains, array( $cdn ) ) ),
			'feed both'    => self::feed( array_merge( array( $pattern ), $domains, array( $cdn ) ) ),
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
				array(
					'id'      => 'script-patterns:2',
					'bucket'  => 'script-patterns',
					'pattern' => '/<script[^>]*type=["\']text\/javascript["\'][^>]*>\s*<\/script>/i',
					'type'    => 'regex',
					'reason'  => 'Empty email obfuscation script placeholder',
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
			'<iframe src="https://www.youtube.com/embed/x" ONLOAD="fetch(1)"></iframe>',
			'<iframe src="https://www.youtube.com/embed/x" srcdoc="<p>login</p>"></iframe>',
			'<iframe src="data:image/svg+xml,%3Csvg onload=fetch(1)%3E%3C/svg%3E" data-src="https://www.youtube.com/embed/x"></iframe>',
			'<iframe src="data:text/html;base64,PHNjcmlwdD5mZXRjaCgxKTwvc2NyaXB0Pg==" data-src="https://www.youtube.com/embed/x"></iframe>',
			'<iframe src="https://lazy-cdn.example/blank.html" data-src="https://www.youtube.com/embed/x"></iframe>',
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
				} else {
					self::assertSame( array( 'medium', false ), array( $finding['severity'] ?? '', ! empty( $finding['known_embed'] ) ), $label . ': ' . $content );
				}
			}
		}
	}

	/**
	 * Lazy loaders put a placeholder into src and the video into data-src: a raster data: image, a placeholder file on the
	 * own host (with and without www), a relative one, one on a safe CDN, or no src at all. With the feed the video is
	 * approved as before 1.0.2, the placeholder needs no approval of its own (the trust of the benign stage), also the
	 * other way round (video in src, own placeholder in data-src). Without a feed they stay the medium finding they
	 * always were.
	 *
	 * @return void
	 */
	public function test_lazy_placeholders_with_a_video_in_data_src_are_approved(): void {
		$contents = array(
			'<iframe src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7" data-src="https://www.youtube.com/embed/abc"></iframe>',
			'<iframe src="data:image/png;base64,iVBORw0KGgo=" data-src="https://www.youtube.com/embed/abc" class="lazyload"></iframe>',
			'<iframe src="DATA:IMAGE/JPEG;base64,/9j/4AAQ" data-src="https://www.youtube.com/embed/abc"></iframe>',
			'<iframe src="data:image/webp;base64,UklGRg==" data-lazy-src="https://www.youtube.com/embed/abc"></iframe>',
			'<iframe src="https://kunde.example/wp-content/plugins/lazy/blank.html" data-src="https://www.youtube.com/embed/abc"></iframe>',
			'<iframe src="https://www.kunde.example/wp-content/plugins/lazy/blank.html" data-src="https://www.youtube.com/embed/abc"></iframe>',
			'<iframe src="/wp-content/plugins/lazy/blank.html" data-src="https://www.youtube.com/embed/abc"></iframe>',
			'<iframe src="https://cdn.jsdelivr.net/npm/lazy@1/blank.html" data-src="https://www.youtube.com/embed/abc"></iframe>',
			'<iframe class="lazyload" data-src="https://www.youtube.com/embed/abc"></iframe>',
			'<iframe src="https://www.youtube.com/embed/abc" data-src="https://kunde.example/wp-content/plugins/lazy/blank.html"></iframe>',
		);
		foreach ( self::feeds() as $label => $feed ) {
			foreach ( $contents as $content ) {
				$finding = self::inspect( $content, $feed );
				if ( $feed !== null ) {
					self::assertNull( $finding, $label . ': ' . $content );
				} else {
					self::assertSame( array( 'medium', false ), array( $finding['severity'] ?? '', ! empty( $finding['known_embed'] ) ), $label . ': ' . $content );
				}
			}
		}
	}

	/**
	 * The domain entries of YouTube-nocookie and the Vimeo player approve their embeds; without a feed they stay the low
	 * known embed finding.
	 *
	 * @return void
	 */
	public function test_nocookie_and_vimeo_embeds_are_approved_by_their_domain_entries(): void {
		foreach ( array(
			'<iframe src="https://www.youtube-nocookie.com/embed/abc?rel=0&amp;autoplay=1" loading="lazy" allowfullscreen></iframe>',
			'<iframe src="https://player.vimeo.com/video/123?h=1" data-src="https://player.vimeo.com/video/123?h=1"></iframe>',
		) as $content ) {
			self::assertNull( self::inspect( $content, self::feeds()['feed domain'] ), $content );
			self::assertSame( array( 'low', true ), array( self::inspect( $content, null )['severity'] ?? '', ! empty( self::inspect( $content, null )['known_embed'] ) ), $content );
		}
	}

	/**
	 * Scripts: a script domain approves only scripts whose every source loads from it, a code pattern only the inline
	 * code of a script without a source, never a URL or another attribute. An inline script with an indicator of
	 * decoded or generated code stays a finding even when a code pattern matches it.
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
			'<script>gtag("js", new Date()); var config = atob("e30=");</script>',
			'<script>gtag("config", "G-1"); eval(String.fromCharCode(102, 101, 116, 99, 104));</script>',
		) as $content ) {
			self::assertIsArray( self::inspect( $content, $feed, 'script_tag' ), $content );
		}

		foreach ( array(
			'<script async src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>',
			'<script src="https://www.googletagmanager.com/gtm.js" data-src="https://www.googletagmanager.com/gtm.js"></script>',
			'<script>window.dataLayer = window.dataLayer || []; function gtag(){dataLayer.push(arguments);} gtag("js", new Date());</script>',
		) as $content ) {
			self::assertNull( self::inspect( $content, $feed, 'script_tag' ), $content );
		}
	}

	/**
	 * The seed code pattern for empty email obfuscation placeholders matches any empty <script type="text/javascript">,
	 * also one that loads a file. A script from a host outside the script domains is a finding however its attributes
	 * read, one from a listed host is clean with type, async, defer, data-* attributes and the src attributes of
	 * WP Rocket and consent blockers; the empty placeholder itself stays clean.
	 *
	 * @return void
	 */
	public function test_type_text_javascript_pattern_approves_no_foreign_source(): void {
		$feed = self::scriptFeed();
		foreach ( array(
			"<script type='text/javascript' src='https://evil.example/m.js'></script>",
			'<script type="text/javascript" src="https://evil.example/m.js"></script>',
			'<SCRIPT TYPE="TEXT/JAVASCRIPT" SRC="//evil.example/m.js"></SCRIPT>',
			'<script type="text/javascript" async defer src="https://evil.example/m.js" data-cfasync="false"></script>',
			'<script type="rocketlazyloadscript" data-rocket-src="https://evil.example/m.js"></script>',
		) as $content ) {
			self::assertIsArray( self::inspect( $content, $feed, 'script_tag' ), $content );
		}

		foreach ( array(
			'<script type="text/javascript" src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>',
			"<script type='text/javascript' async src='https://www.googletagmanager.com/gtag/js?id=G-1'></script>",
			'<script defer src="https://www.googletagmanager.com/gtm.js?id=GTM-1" data-cfasync="false" id="gtm"></script>',
			'<script type="rocketlazyloadscript" data-rocket-src="https://www.googletagmanager.com/gtm.js?id=GTM-1" defer></script>',
			'<script type="text/plain" data-cookieconsent="statistics" data-src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>',
			'<script type="text/plain" data-category="analytics" data-cmplz-src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>',
			'<script type="text/javascript"></script>',
		) as $content ) {
			self::assertNull( self::inspect( $content, $feed, 'script_tag' ), $content );
		}
	}

	/**
	 * The feed may list embed hosts as safe CDN (the seed data lists youtube.com, youtube-nocookie.com and vimeo.com).
	 * The benign stage trusts such hosts, but srcdoc and event handlers carry their own content or code: a tag with one of
	 * them stays a finding even when every source is own or safe CDN, also on the own host.
	 *
	 * @return void
	 */
	public function test_safe_cdn_host_does_not_lift_srcdoc_and_event_handlers(): void {
		$feed = self::feed(
			array(
				array(
					'id'     => 'safe-cdn-domains:1',
					'bucket' => 'safe-cdn-domains',
					'value'  => 'youtube.com',
				),
				array(
					'id'     => 'safe-cdn-domains:2',
					'bucket' => 'safe-cdn-domains',
					'value'  => 'googletagmanager.com',
				),
			)
		);
		foreach ( array(
			'<iframe src="https://www.youtube.com/embed/x" srcdoc="<form action=https://evil.example>login</form>"></iframe>' => 'iframe_tag',
			'<iframe src="https://www.youtube.com/embed/x" onload="fetch(1)"></iframe>' => 'iframe_tag',
			'<iframe src="/wp-content/uploads/page.html" OnLoad="fetch(1)"></iframe>' => 'iframe_tag',
			'<script src="https://www.googletagmanager.com/gtag/js?id=G-1" onload="eval(atob(\'ZmV0Y2goMSk=\'))"></script>' => 'script_tag',
			'<script src="/wp-includes/js/x.js" onerror="fetch(1)"></script>' => 'script_tag',
		) as $content => $pattern ) {
			self::assertIsArray( self::inspect( $content, $feed, $pattern ), $content );
		}

		foreach ( array(
			'<iframe src="https://www.youtube.com/embed/x" loading="lazy" allowfullscreen></iframe>' => 'iframe_tag',
			'<script async src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>' => 'script_tag',
			'<script src="/wp-includes/js/x.js" defer></script>'                            => 'script_tag',
		) as $content => $pattern ) {
			self::assertNull( self::inspect( $content, $feed, $pattern ), $content );
		}
	}
}
