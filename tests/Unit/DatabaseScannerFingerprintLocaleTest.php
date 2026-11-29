<?php
/**
 * Pins that the content fingerprint of a database finding does not depend on the UI locale.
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
use ReportedIP\Scanner\Engine\Tests\Support\Translations;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Release 6.5.84 hashed a snippet that carried the German prefix "Zeile N: " for every post without a
 * regex match. The feed approvals, the known malware list and the dbv2 ledger keys of the fleet are keyed
 * on those fingerprints, so the engine has to produce the same values whatever the locale of the request.
 *
 * The expected values were computed with the 6.5.84 classes of the host plugin
 * (extract_post_content_context() followed by FindingNormalizer::fingerprint()), not with the engine.
 */
final class DatabaseScannerFingerprintLocaleTest extends TestCase {

	/**
	 * Stubs the WordPress functions the fingerprint normalizer touches.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		Functions\when( 'wp_generate_password' )->justReturn( 'abcd1234' );
		Functions\when( 'home_url' )->justReturn( 'https://kunde.example' );
		Functions\when( 'get_site_url' )->justReturn( 'https://kunde.example' );
		Functions\when( 'wp_parse_url' )->alias( 'parse_url' );
	}

	/**
	 * Fixtures: pattern key, post content, hashed snippet and its 6.5.84 fingerprint.
	 *
	 * @return array<string, array{0: string, 1: string, 2: string, 3: string}>
	 */
	public static function fixtures(): array {
		return array(
			'legacy pattern with more than three occurrences' => array(
				'eval_function',
				"alpha\n<?php eval(\$a); ?>\nbeta eval(\$b)\ngamma eval(\$c)\ndelta eval(\$d)\nomega eval(\$e)\n",
				"Zeile 2: <?php eval(\$a); ?>\n\nZeile 3: beta eval(\$b)\n\nZeile 4: gamma eval(\$c)\n\n(+2 weitere Vorkommen)",
				'b872df8037b17be3ef1b1ea147eeb09c',
			),
			'script tag without closing tag falls back to the context' => array(
				'script_tag',
				"<p>hi</p>\n<script src=\"http://evil.example/x.js\">\n",
				'Zeile 2: <script src="http://evil.example/x.js">',
				'5fff79acf04e218de7e35ce38f3775b2',
			),
			'script tag with regex match hashes the raw tag' => array(
				'script_tag',
				'<script src="http://evil.example/x.js"></script>',
				'<script src="http://evil.example/x.js"></script>',
				'167e49e2cbc83c810aad7f59864f5799',
			),
		);
	}

	/**
	 * Without a catalog and with the de_DE catalog, the hashed snippet and the fingerprint are the 6.5.84 values.
	 *
	 * @dataProvider fixtures
	 *
	 * @param string $key      Post pattern key.
	 * @param string $content  Post content.
	 * @param string $snippet  Expected hashed snippet.
	 * @param string $expected Expected fingerprint.
	 * @return void
	 */
	public function test_fingerprint_is_identical_in_every_locale_and_matches_6_5_84( string $key, string $content, string $snippet, string $expected ): void {
		$english = $this->inspect( $key, $content );

		$this->useGermanCatalog();
		$german = $this->inspect( $key, $content );

		self::assertSame( $expected, $english['content_fingerprint'], 'English source locale' );
		self::assertSame( $expected, $german['content_fingerprint'], 'de_DE catalog loaded' );
		self::assertSame( $snippet, $english['matched_content'] );
		self::assertSame( $snippet, $german['matched_content'] );
	}

	/**
	 * The text the user reads is still translated, only the hashed snippet is pinned.
	 *
	 * @return void
	 */
	public function test_display_context_stays_translated(): void {
		$content = "alpha\n<?php eval(\$a); ?>\n";

		$english = $this->inspect( 'eval_function', $content );
		self::assertSame( 'Line 2: <?php eval($a); ?>', $english['context'] );

		$this->useGermanCatalog();
		$german = $this->inspect( 'eval_function', $content );
		self::assertSame( 'Zeile 2: <?php eval($a); ?>', $german['context'] );

		Translations::reset();
	}

	/**
	 * Runs the per-row post inspection on a scanner that has no whitelist data.
	 *
	 * @param string $key     Post pattern key.
	 * @param string $content Post content.
	 * @return array<string, mixed>
	 */
	private function inspect( string $key, string $content ): array {
		$scanner  = $this->scanner();
		$patterns = $scanner->get_post_patterns();
		$post     = (object) array(
			'ID'            => 42,
			'post_title'    => 'Fixture',
			'post_type'     => 'post',
			'post_status'   => 'publish',
			'post_modified' => '2026-11-28 10:00:00',
			'post_content'  => $content,
		);

		$finding = $scanner->inspect_post_row( $post, $key, $patterns[ $key ] );
		self::assertIsArray( $finding );

		return $finding;
	}

	/**
	 * Builds a scanner whose whitelist trusts nothing and knows no feed fingerprint.
	 *
	 * @return DatabaseScanner
	 */
	private function scanner(): DatabaseScanner {
		$scanner = new DatabaseScanner();

		$whitelist = new class() {
			/**
			 * Nothing is whitelisted.
			 *
			 * @return bool
			 */
			public function is_whitelisted(): bool {
				return false;
			}

			/**
			 * No post content is whitelisted.
			 *
			 * @return bool
			 */
			public function is_post_content_whitelisted(): bool {
				return false;
			}

			/**
			 * No host is a trusted CDN.
			 *
			 * @return bool
			 */
			public function isSafeCdnHost(): bool {
				return false;
			}

			/**
			 * No fingerprint is approved.
			 *
			 * @return bool
			 */
			public function isContentFingerprintApproved(): bool {
				return false;
			}

			/**
			 * No fingerprint is known malware.
			 *
			 * @return bool
			 */
			public function isKnownMalwareContentFingerprint(): bool {
				return false;
			}
		};

		$property = new ReflectionProperty( DatabaseScanner::class, 'whitelist_manager' );
		$property->setValue( $scanner, $whitelist );

		return $scanner;
	}
}
