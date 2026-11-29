<?php
/**
 * Tests for the false positive rules of the file inspection.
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
use ReportedIP\Scanner\Engine\Scanner\ScannerEngine;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;
use ReportedIP\Scanner\Engine\Tests\TestCase;
use ReflectionClass;

/**
 * Tests for the false positive rules of the file inspection.
 *
 * Covers the hash verified short circuit (verified files skip all checks), feed malware that always wins, severity caps
 * (verified slug with unknown hash => medium, obfuscation heuristic alone => low) and the escalation for several
 * independent match categories.
 */
final class FileInspectionRulesTest extends TestCase {

	/** @var string */
	private $tmpDir;

	protected function setUp(): void {
		parent::setUp();

		$this->tmpDir = str_replace( '\\', '/', sys_get_temp_dir() ) . '/cmsadmins-inspect-' . uniqid( '', true );
		mkdir( $this->tmpDir, 0777, true );

		Functions\when( 'wp_generate_password' )->justReturn( 'abcd1234' );
		Functions\when( 'wp_normalize_path' )->alias(
			static fn( string $path ): string => str_replace( '\\', '/', $path )
		);
		Functions\when( 'wp_upload_dir' )->justReturn( array( 'basedir' => $this->tmpDir . '/uploads-elsewhere' ) );
	}

	protected function tearDown(): void {
		$this->removeDir( $this->tmpDir );
		parent::tearDown();
	}

	private function removeDir( string $dir ): void {
		if ( ! is_dir( $dir ) ) {
			return;
		}
		$items = scandir( $dir );
		if ( is_array( $items ) ) {
			foreach ( $items as $item ) {
				if ( $item === '.' || $item === '..' ) {
					continue;
				}
				$path = $dir . '/' . $item;
				if ( is_dir( $path ) ) {
					$this->removeDir( $path );
				} else {
					@unlink( $path );
				}
			}
		}
		@rmdir( $dir );
	}

	/**
	 * Creates a test file and returns its path (forward slashes).
	 */
	private function createFile( string $name, string $content ): string {
		$path = $this->tmpDir . '/' . $name;
		file_put_contents( $path, $content );
		return $path;
	}

	/**
	 * Signature DB fake with configurable signatures.
	 *
	 * @param array<int, array<string, string>> $signatures Signature definitions.
	 */
	private function fakeSignatureDb( array $signatures = array() ): object {
		return new class($signatures) {
			/** @var array<int, array<string, string>> */
			private $signatures;

			/** @param array<int, array<string, string>> $signatures Signature definitions. */
			public function __construct( array $signatures ) {
				$this->signatures = $signatures;
			}

			/** @return array<int, array<string, string>> */
			public function get_all_signatures(): array {
				return $this->signatures;
			}

			/**
			 * @param string $severity Minimum severity.
			 * @return array<int, array<string, string>>
			 */
			public function get_signatures_by_min_severity( $severity ): array {
				return $this->signatures;
			}
		};
	}

	/**
	 * Signature DB fake that throws on every access: proves that the short circuit skips the signature checks completely.
	 */
	private function throwingSignatureDb(): object {
		return new class() {
			/**
			 * Throws to prove that the signature checks are skipped.
			 */
			public function get_all_signatures(): array {
				throw new \RuntimeException( 'The signature DB must not be asked during the short circuit' );
			}

			/** @param string $severity Minimum severity. */
			public function get_signatures_by_min_severity( $severity ): array {
				throw new \RuntimeException( 'The signature DB must not be asked during the short circuit' );
			}
		};
	}

	/**
	 * Whitelist manager fake with configurable behavior.
	 *
	 * @param array<string, mixed> $config Overrides (known_malware, whitelisted, verification, has_checksums).
	 */
	private function fakeWhitelistManager( array $config = array() ): object {
		return new class($config) {
			/** @var array<string, mixed> */
			public $config;

			/** @var array<int, string> Features asked through is_feature_whitelisted(), in order. */
			public $asked = array();

			/** @param array<string, mixed> $config Overrides. */
			public function __construct( array $config ) {
				$this->config = array_merge(
					array(
						'known_malware' => false,
						'whitelisted'   => false,
						'verification'  => array(
							'verified' => false,
							'source'   => 'none',
						),
						'has_checksums' => false,
					),
					$config
				);
			}

			/** @param string $hash MD5-Hash. */
			public function is_known_malware_hash( $hash ): bool {
				return (bool) $this->config['known_malware'];
			}

			/**
			 * @param string $hash MD5-Hash.
			 * @return array<string, string> {reason, customer_note, source}
			 */
			public function get_feed_malware_info( $hash ): array {
				return isset( $this->config['malware_info'] )
					? $this->config['malware_info']
					: array(
						'reason'        => '',
						'customer_note' => '',
						'source'        => '',
					);
			}

			/** @param string $path File path. */
			public function is_whitelisted( $path ): bool {
				return (bool) $this->config['whitelisted'];
			}

			/**
			 * @param string $path File path.
			 * @param string $hash MD5-Hash.
			 * @return array{verified: bool, source: string}
			 */
			public function get_hash_verification( $path, $hash ): array {
				return $this->config['verification'];
			}

			/**
			 * @param string $path    File path.
			 * @param string $feature Feature-ID.
			 */
			public function is_feature_whitelisted( $path, $feature ): bool {
				$this->asked[] = (string) $feature;
				return in_array( $feature, (array) ( $this->config['whitelisted_features'] ?? array() ), true );
			}

			/** @param string $path File path. */
			public function has_checksums_for_path( $path ): bool {
				return (bool) $this->config['has_checksums'];
			}
		};
	}

	/**
	 * Signature hits code behind a comment.
	 *
	 * @return void
	 */
	public function test_signature_hits_code_behind_a_comment(): void {
		$file   = $this->createFile(
			'later.php',
			"<?php
// evil_call( im Kommentar
evil_call(\$x);
\$s = 'H3K tfm';
"
		);
		$engine = new ScannerEngine(
			$this->fakeSignatureDb(
				array(
					array(
						'id'          => 'sig_code',
						'pattern'     => 'evil_call\(',
						'severity'    => 'high',
						'description' => 'x',
					),
					array(
						'id'          => 'sig_str',
						'pattern'     => 'H3K tfm',
						'severity'    => 'high',
						'description' => 'x',
					),
					array(
						'id'          => 'sig_raw',
						'pattern'     => 'H3K tfm',
						'severity'    => 'high',
						'description' => 'x',
						'raw'         => true,
					),
				)
			),
			$this->fakeWhitelistManager()
		);

		$matches = $engine->scan_single_file( $file )['matches'];

		self::assertSame( array( 'sig_code', 'sig_raw' ), array_column( $matches, 'type' ) );
		self::assertSame( 3, $matches[0]['line'] );
	}

	/**
	 * A quote inside a comment opens no string: code behind "// don't" is still checked, and a "//" inside a string
	 * literal does not turn the rest of the line into a comment.
	 *
	 * @return void
	 */
	public function test_quotes_and_slashes_in_comments_and_strings_hide_no_code(): void {
		$signatures = array(
			array(
				'id'          => 'sig_code',
				'pattern'     => 'evil_call\(',
				'severity'    => 'critical',
				'description' => 'x',
			),
		);
		$cases      = array(
			'apostrophe-line-comment.php'  => "<?php\n// don't remove\nevil_call(\$k);\n",
			'apostrophe-hash-comment.php'  => "<?php\n# it's fine\nevil_call(\$k);\n",
			'apostrophe-block-comment.php' => "<?php\n/* don't */ evil_call(\$k);\n",
			'url-string-same-line.php'     => "<?php\n\$u = 'http://example.test'; evil_call(\$k);\n",
			'apostrophe-far-from-tag.php'  => "<?php\n" . str_repeat( "\$pad = 1;\n", 800 ) . "// don't remove\nevil_call(\$k);\n",
			'no-open-tag.php'              => "// don't remove\n\$u = 'http://example.test'; evil_call(\$k);\n",
		);
		foreach ( $cases as $name => $source ) {
			$engine = new ScannerEngine( $this->fakeSignatureDb( $signatures ), $this->fakeWhitelistManager() );
			self::assertSame( array( 'sig_code' ), array_column( $engine->scan_single_file( $this->createFile( $name, $source ) )['matches'], 'type' ), $name );
		}

		$inside = "<?php\n\$doc = 'see http://example.test/evil_call(x) for details';\n// evil_call( in a comment\n";
		$engine = new ScannerEngine( $this->fakeSignatureDb( $signatures ), $this->fakeWhitelistManager() );
		self::assertSame( array(), $engine->scan_single_file( $this->createFile( 'inside-string.php', $inside ) )['matches'] );
		self::assertSame( array(), $engine->scan_single_file( $this->createFile( 'no-open-tag-string.php', "\$doc = 'it is evil_call(x)';\n" ) )['matches'] );
	}

	/**
	 * Files above the tokenizer limit are read from the start: a closed heredoc or a string longer than the old window in
	 * front of the payload hides nothing, a hit inside a nowdoc body stays a string.
	 *
	 * @return void
	 */
	public function test_large_files_are_lexed_from_the_start(): void {
		$pad = "<?php\n" . str_repeat( "\$pad[] = 'x';\n", 46000 );

		foreach ( self::lexerCases() as $name => $case ) {
			$content = $pad . $case[0];
			self::assertGreaterThan( 524288, strlen( $content ) );
			self::assertSame( $case[1] ? array( 'sig_eval' ) : array(), $this->evalHits( $content, $name ), $name );
		}
	}

	/**
	 * Every hit of every lexer case gets the same answer from the PHP tokenizer and from the lexer on a small file.
	 *
	 * @return void
	 */
	public function test_lexer_and_tokenizer_agree_on_every_case(): void {
		$tokenizer = new \ReflectionMethod( ScannerEngine::class, 'safe_token_ranges' );
		$lexer     = new \ReflectionMethod( ScannerEngine::class, 'lexed_ranges' );
		$inside = static function ( array $ranges, int $offset ): bool {
			for ( $i = 0; $i < count( $ranges ); $i += 2 ) {
				if ( $offset >= $ranges[ $i ] && $offset < $ranges[ $i + 1 ] ) {
					return true;
				}
			}
			return false;
		};

		foreach ( self::lexerCases() as $name => $case ) {
			if ( 'php-open-tag-needs-space' === $name && ini_get( 'short_open_tag' ) ) {
				continue;
			}
			$content = "<?php\n" . $case[0];
			$tokens  = (array) $tokenizer->invoke( null, $content );
			$lexed   = (array) $lexer->invoke( null, $content );
			$code    = false;
			preg_match_all( '/eval\(base64_decode/', $content, $hits, PREG_OFFSET_CAPTURE );
			foreach ( $hits[0] as $hit ) {
				$token = $inside( $tokens, $hit[1] );
				self::assertSame( $token, $inside( $lexed, $hit[1] ), $name . ' at ' . $hit[1] );
				$code = $code || ! $token;
			}
			self::assertSame( $case[1], $code, $name . ' (tokenizer)' );
		}
	}

	/**
	 * A large file made of empty strings stops recording ranges at the cap, reads the rest as code and stays small; the cap
	 * also ends a string or heredoc that its interpolations cut into many ranges.
	 *
	 * @return void
	 */
	public function test_lexer_ranges_are_capped(): void {
		$content = "<?php\n" . str_repeat( "''", 2600000 ) . "\neval(base64_decode(\$x));\n";
		if ( function_exists( 'memory_reset_peak_usage' ) ) {
			memory_reset_peak_usage();
		}
		$before = memory_get_usage();

		self::assertSame( array( 'sig_eval' ), $this->evalHits( $content, 'empty-strings.php' ) );
		self::assertLessThan( 64 * 1048576, memory_get_peak_usage() - $before );

		$parts = str_repeat( 'x{$a}', 210000 ) . 'eval(base64_decode($x))';
		self::assertSame( array( 'sig_eval' ), $this->evalHits( "<?php\n\$s = \"" . $parts . "\";\n", 'interpolated-string.php' ), 'string' );
		self::assertSame( array( 'sig_eval' ), $this->evalHits( "<?php\n\$h = <<<X\n" . $parts . "\nX;\n", 'interpolated-heredoc.php' ), 'heredoc' );
	}

	/**
	 * Lexer cases: code after the padding and whether eval(base64_decode( in it is code.
	 *
	 * @return array<string, array{0: string, 1: bool}>
	 */
	private static function lexerCases(): array {
		$payload = "eval(base64_decode(\$_POST['x']));\n";

		return array(
			'closed-heredoc'           => array( "\$h = <<<X\nsome text\nX;\n" . $payload, true ),
			'long-string'              => array( "\$s = '" . str_repeat( 'A', 1200 ) . "';\n" . $payload, true ),
			'inside-nowdoc'            => array( "\$n = <<<'X'\n" . $payload . "X;\n", false ),
			'line-comment-ends-at-cr'  => array( "// don't\r" . $payload, true ),
			'heredoc-opener-cr'        => array( "\$h = <<<X\rdon't\rX;\r" . $payload, true ),
			'heredoc-label-high-bytes' => array( "\$h = <<<\xC3\xA4X\nit's\n\xC3\xA4X;\n" . $payload, true ),
			'php-open-tag-needs-space' => array( "?>\n<p>x</p>\n<?php'\n<?php " . $payload, true ),
			'string-interpolation'     => array( "\$s = \"don't {\${eval(base64_decode(\$x))}}\";\n", true ),
			'heredoc-interpolation'    => array( "\$h = <<<X\ndon't {\${eval(base64_decode(\$x))}}\nX;\n", true ),
			'nowdoc-no-interpolation'  => array( "\$n = <<<'X'\ndon't {\${eval(base64_decode(\$x))}}\nX;\n", false ),
			'brace-block-comment'      => array( "\$s = 'eval(base64_decode(' . \"{\$a /* } */ . eval(base64_decode(\$x))}\";\n", true ),
			'brace-line-comment'       => array( "\$s = \"{\$a // }\n . eval(base64_decode(\$x))}\";\n", true ),
			'brace-hash-comment'       => array( "\$s = \"{\$a # }\n . eval(base64_decode(\$x))}\";\n", true ),
			'brace-quoted'             => array( "\$s = \"{\$a['}']}{\$a[\"}\"]}\" . eval(base64_decode(\$x));\n", true ),
			'heredoc-label-in-braces'  => array( "\$h = <<<X\n{\$a[\"\nX\n\"]}\nX;\n" . $payload . "// \"\n", true ),
			'heredoc-backslash-closer' => array( "\$h = <<<X\nit's \\\nX;\n" . $payload, true ),
			'heredoc-closer-in-string' => array( "\$h = <<<X\n\" eval(base64_decode(\$x))\nX;\n", false ),
			'heredoc-crlf'             => array( "\$h = <<<X\r\ndon't\r\n\r\nX;\r\n" . $payload, true ),
			'brace-backtick'           => array( "\$s = \"{\$a[`}`.'\"']}\"; " . $payload . "// '\n", true ),
			'brace-heredoc'            => array( "\$s = \"{\$a[<<<Y\n}\nY . '\"']}\"; " . $payload . "// '\n", true ),
			'brace-nested-string'      => array( "\$s = \"{\$a[\"{\$b[\"}\"]}\" . '\"']}\"; " . $payload . "// '\n", true ),
			'backtick-quote'           => array( "\$o = `ls '`; " . $payload . "// '\n", true ),
			'brace-backtick-slash'     => array( "function f() {\n\$s = \"{\$a[`/`]}\";\n}\n" . $payload . "// \"\n", true ),
			'brace-quote-slash'        => array( "function f() {\n\$s = \"{\$a['/']}\";\n}\n" . $payload . "// \"\n", true ),
			'brace-dquote-slash'       => array( "function f() {\n\$s = \"{\$a[\"/\"]}\";\n}\n" . $payload . "// \"\n", true ),
			'brace-less-slash'         => array( "function f() {\n\$s = \"{\$a[1</2]}\";\n}\n" . $payload . "// \"\n", true ),
		);
	}

	/**
	 * Signature types of a content checked with the eval(base64_decode( signature only.
	 *
	 * @param string $content File content.
	 * @param string $name    File name.
	 * @return array<int, string>
	 */
	private function evalHits( string $content, string $name ): array {
		$engine = new ScannerEngine(
			$this->fakeSignatureDb(
				array(
					array(
						'id'          => 'sig_eval',
						'pattern'     => 'eval\(base64_decode\(',
						'severity'    => 'critical',
						'description' => 'x',
					),
				)
			),
			$this->fakeWhitelistManager()
		);

		return array_column( $engine->check_signatures( $content, $this->tmpDir . '/' . $name, array() ), 'type' );
	}

	/**
	 * The pattern whitelist is asked only for a signature that hit, and a whitelisted hit stays out of the result.
	 *
	 * @return void
	 */
	public function test_whitelist_is_asked_only_after_a_signature_hit(): void {
		$whitelist = $this->fakeWhitelistManager( array( 'whitelisted_features' => array( 'sig_hit' ) ) );
		$engine    = new ScannerEngine(
			$this->fakeSignatureDb(
				array(
					array(
						'id'          => 'sig_hit',
						'pattern'     => 'evil_call\(',
						'severity'    => 'critical',
						'description' => 'x',
					),
					array(
						'id'          => 'sig_miss',
						'pattern'     => 'never_present\(',
						'severity'    => 'critical',
						'description' => 'x',
					),
				)
			),
			$whitelist
		);

		$matches = $engine->scan_single_file( $this->createFile( 'listed.php', "<?php\nevil_call(\$k);\n" ) )['matches'];

		self::assertSame( array(), $matches );
		self::assertSame( array( 'sig_hit' ), array_values( array_intersect( $whitelist->asked, array( 'sig_hit', 'sig_miss' ) ) ) );
	}

	/**
	 * Camouflage patterns are reported as location heuristic.
	 *
	 * @return void
	 */
	public function test_camouflage_patterns_are_reported_as_location_heuristic(): void {
		mkdir( $this->tmpDir . '/wp-content/plugins/analytics-1786396846', 0777, true );
		$shell  = $this->createFile(
			'wp-content/plugins/analytics-1786396846/wp-config.php',
			'<?php
echo 1;
'
		);
		$marker = $this->createFile( 'marker.php', '<!--KlU4woA5-->' );
		$clean  = $this->createFile(
			'clean.php',
			'<?php
echo 1;
'
		);

		$engine = new ScannerEngine( $this->fakeSignatureDb(), $this->fakeWhitelistManager() );

		$types = static function ( array $result ): array {
			return array_column( $result['matches'], 'type' );
		};

		self::assertSame( array( 'timestamp_folder', 'wp_config_in_extension' ), $types( $engine->scan_single_file( $shell ) ) );
		self::assertSame( array( 'stealth_marker_file' ), $types( $engine->scan_single_file( $marker ) ) );
		self::assertSame( array(), $types( $engine->scan_single_file( $clean ) ) );
	}

	/**
	 * Verified file with signature hit in content stays clean.
	 *
	 * @return void
	 */
	public function test_verified_file_with_signature_hit_in_content_stays_clean(): void {
		/**
		 * Content that would trigger the signature: the throwing signature DB proves that the check does not even run.
		 */
		$file = $this->createFile( 'verified.php', "<?php\nevil_backdoor_call(\$x);\n" );

		$engine = new ScannerEngine(
			$this->throwingSignatureDb(),
			$this->fakeWhitelistManager(
				array(
					'verification' => array(
						'verified' => true,
						'source'   => 'wp_plugin',
					),
				)
			)
		);

		$result = $engine->scan_single_file( $file, array( 'sensitivity' => 'standard' ) );

		self::assertSame( array(), $result['matches'] );
		self::assertTrue( $result['hash_verified'] );
		self::assertSame( 'wp_plugin', $result['hash_source'] );
	}

	/**
	 * Feed malware hash wins over verification.
	 *
	 * @return void
	 */
	public function test_feed_malware_hash_wins_over_verification(): void {
		$file = $this->createFile( 'feed-malware.php', "<?php\necho 'harmlos';\n" );

		$engine = new ScannerEngine(
			$this->fakeSignatureDb( array() ),
			$this->fakeWhitelistManager(
				array(
					'known_malware' => true,
					/** Even a (theoretically) verified file must not neutralize the feed malware finding. */
					'verification'  => array(
						'verified' => true,
						'source'   => 'wp_plugin',
					),
					'malware_info'  => array(
						'reason'        => 'KI-Auto-Ablehnung (99%)',
						'customer_note' => 'Malicious code was found in this file.',
						'source'        => 'ki_malicious',
					),
				)
			)
		);

		$result = $engine->scan_single_file( $file, array( 'sensitivity' => 'standard' ) );

		self::assertCount( 1, $result['matches'] );
		self::assertSame( 'feed_confirmed_malware', $result['matches'][0]['type'] );
		self::assertSame( 'critical', $result['matches'][0]['severity'] );
		/** The customer text from the feed is passed through into the finding (description plus customer_note). */
		self::assertSame( 'Malicious code was found in this file.', $result['matches'][0]['description'] );
		self::assertSame( 'Malicious code was found in this file.', $result['matches'][0]['customer_note'] );
		self::assertSame( 'ki_malicious', $result['matches'][0]['source'] );
	}

	/**
	 * Signature hit in verified slug with unknown hash is capped to medium.
	 *
	 * @return void
	 */
	public function test_signature_hit_in_verified_slug_with_unknown_hash_is_capped_to_medium(): void {
		$file = $this->createFile( 'modified-plugin-file.php', "<?php\nevil_backdoor_call(\$x);\n" );

		$engine = new ScannerEngine(
			$this->fakeSignatureDb(
				array(
					array(
						'id'          => 'php_evil_backdoor',
						'pattern'     => 'evil_backdoor_call',
						'severity'    => 'critical',
						'description' => 'Backdoor-Aufruf',
					),
				)
			),
			$this->fakeWhitelistManager(
				array(
					/** The slug has wp.org checksums, this file hash is unknown. */
					'verification'  => array(
						'verified' => false,
						'source'   => 'none',
					),
					'has_checksums' => true,
				)
			)
		);

		$result = $engine->scan_single_file( $file, array( 'sensitivity' => 'standard' ) );

		self::assertCount( 1, $result['matches'] );
		self::assertSame( 'php_evil_backdoor', $result['matches'][0]['type'] );
		self::assertSame( 'medium', $result['matches'][0]['severity'] );
	}

	/**
	 * Signature hit without slug checksums keeps severity.
	 *
	 * @return void
	 */
	public function test_signature_hit_without_slug_checksums_keeps_severity(): void {
		$file = $this->createFile( 'no-checksums.php', "<?php\nevil_backdoor_call(\$x);\n" );

		$engine = new ScannerEngine(
			$this->fakeSignatureDb(
				array(
					array(
						'id'          => 'php_evil_backdoor',
						'pattern'     => 'evil_backdoor_call',
						'severity'    => 'critical',
						'description' => 'Backdoor-Aufruf',
					),
				)
			),
			$this->fakeWhitelistManager( array( 'has_checksums' => false ) )
		);

		$result = $engine->scan_single_file( $file, array( 'sensitivity' => 'standard' ) );

		self::assertCount( 1, $result['matches'] );
		self::assertSame( 'critical', $result['matches'][0]['severity'] );
	}

	/**
	 * Obfuscation heuristic alone is capped to low.
	 *
	 * @return void
	 */
	public function test_obfuscation_heuristic_alone_is_capped_to_low(): void {
		/**
		 * A line of more than 5000 characters without benign traits => long_line_obfuscation with severity medium, which drops
		 * to low as the only (heuristic) finding.
		 */
		$file = $this->createFile(
			'obfuscated-only.php',
			"<?php\n\$x = 1;\n" . str_repeat( 'A', 6000 ) . "\n"
		);

		$engine = new ScannerEngine(
			$this->fakeSignatureDb( array() ),
			$this->fakeWhitelistManager( array() )
		);

		$result = $engine->scan_single_file( $file, array( 'sensitivity' => 'standard' ) );

		self::assertCount( 1, $result['matches'] );
		self::assertSame( 'long_line_obfuscation', $result['matches'][0]['type'] );
		self::assertSame( 'low', $result['matches'][0]['severity'] );
	}

	/**
	 * Several categories escalate one level each.
	 *
	 * @return void
	 */
	public function test_several_categories_escalate_one_level_each(): void {
		/**
		 * The file sits in uploads (category uploads location) AND matches a signature (category signature) => both severities
		 * one level up.
		 */
		Functions\when( 'wp_upload_dir' )->justReturn( array( 'basedir' => $this->tmpDir ) );

		$padding = str_repeat( "// Filler lines for a file size above 200 bytes\n", 10 );
		$file    = $this->createFile( 'evil.php', "<?php\nevil_marker_low(\$x);\n" . $padding );

		$engine = new ScannerEngine(
			$this->fakeSignatureDb(
				array(
					array(
						'id'          => 'php_evil_marker',
						'pattern'     => 'evil_marker_low',
						'severity'    => 'low',
						'description' => 'Marker',
					),
				)
			),
			$this->fakeWhitelistManager( array() )
		);

		$result = $engine->scan_single_file( $file, array( 'sensitivity' => 'standard' ) );

		self::assertCount( 2, $result['matches'] );

		$severities = array();
		foreach ( $result['matches'] as $match ) {
			$severities[ $match['type'] ] = $match['severity'];
		}

		/** Signature: low -> medium, uploads finding: medium -> high. */
		self::assertSame( 'medium', $severities['php_evil_marker'] );
		self::assertSame( 'high', $severities['php_in_uploads'] );
	}

	/**
	 * Heuristic combination no longer escalates.
	 *
	 * @return void
	 */
	public function test_heuristic_combination_no_longer_escalates(): void {
		/**
		 * File in uploads (category uploads) plus the long line heuristic (category obfuscation) but NO signature match: since
		 * 6.5.11 this combination no longer escalates, heuristics do not confirm each other. Obfuscation is capped at low, the
		 * uploads finding keeps medium.
		 */
		Functions\when( 'wp_upload_dir' )->justReturn( array( 'basedir' => $this->tmpDir ) );

		$file = $this->createFile(
			'uploads-longline.php',
			"<?php\n\$x = 1;\n" . str_repeat( 'A', 6000 ) . "\n"
		);

		$engine = new ScannerEngine(
			$this->fakeSignatureDb( array() ),
			$this->fakeWhitelistManager( array() )
		);

		$result = $engine->scan_single_file( $file, array( 'sensitivity' => 'standard' ) );

		$severities = array();
		foreach ( $result['matches'] as $match ) {
			$severities[ $match['type'] ] = $match['severity'];
		}

		self::assertArrayHasKey( 'long_line_obfuscation', $severities );
		self::assertArrayHasKey( 'php_in_uploads', $severities );
		self::assertSame( 'low', $severities['long_line_obfuscation'] );
		self::assertSame( 'medium', $severities['php_in_uploads'] );
	}

	/**
	 * Binary string ignores valid utf8 strings.
	 *
	 * @return void
	 */
	public function test_binary_string_ignores_valid_utf8_strings(): void {
		/**
		 * Non-ASCII text (umlauts) triggers the binary_string regex through \x7f-\xff, but valid UTF-8 without control
		 * characters is legitimate text and must not be a finding.
		 */
		$file = $this->createFile(
			'umlaute.php',
			"<?php\n\$gruss = \"äöüß\";\n\$text = 'Grüße München';\n"
		);

		$engine = new ScannerEngine(
			$this->fakeSignatureDb( array() ),
			$this->fakeWhitelistManager( array() )
		);

		$result = $engine->scan_single_file( $file, array( 'sensitivity' => 'standard' ) );

		self::assertSame( array(), $result['matches'] );
	}

	/**
	 * Binary string with control characters stays a finding.
	 *
	 * @return void
	 */
	public function test_binary_string_with_control_characters_stays_a_finding(): void {
		/** Real binary data (control characters) in the string stays a finding. */
		$file = $this->createFile(
			'binary.php',
			"<?php\n\$payload = \"\x00\x01\x02\x1a\";\n"
		);

		$engine = new ScannerEngine(
			$this->fakeSignatureDb( array() ),
			$this->fakeWhitelistManager( array() )
		);

		$result = $engine->scan_single_file( $file, array( 'sensitivity' => 'standard' ) );

		self::assertCount( 1, $result['matches'] );
		self::assertSame( 'binary_string', $result['matches'][0]['type'] );
	}

	/**
	 * Has checksums for path uses only loaded checksums.
	 *
	 * @return void
	 */
	public function test_has_checksums_for_path_uses_only_loaded_checksums(): void {
		$ref     = new ReflectionClass( WhitelistManager::class );
		$manager = $ref->newInstanceWithoutConstructor();

		$checksums = $ref->getProperty( 'plugin_checksums' );
		$checksums->setValue( $manager, array( 'known-plugin' => array( 'file.php' => 'abc' ) ) );

		foreach ( array( 'plugin_checksums_loaded' ) as $flag ) {
			$prop = $ref->getProperty( $flag );
			$prop->setValue( $manager, true );
		}

		/** Slug with checksums: even a file unknown there returns true. */
		self::assertTrue(
			$manager->has_checksums_for_path( WP_PLUGIN_DIR . '/known-plugin/extra-file.php' )
		);

		/** Slug without checksums: false, and thanks to the loaded flag without HTTP. */
		self::assertFalse(
			$manager->has_checksums_for_path( WP_PLUGIN_DIR . '/other-plugin/file.php' )
		);
	}
}
