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
						'known_path'    => true,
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

			/** @param string $path File path. */
			public function is_known_package_path( string $path ): bool {
				return (bool) $this->config['known_path'];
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
		mkdir( $this->tmpDir . '/wp-content/plugins/backup-tool/helpers', 0777, true );
		mkdir( $this->tmpDir . '/wp-content/uploads/a', 0777, true );
		$shell  = $this->createFile(
			'wp-content/plugins/analytics-1786396846/wp-config.php',
			'<?php
$x( 1 );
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
		self::assertSame( array(), $types( $engine->scan_single_file( $this->createFile( 'wp-content/plugins/backup-tool/helpers/wp-config.php', "<?php\ndefine( 'DB_NAME', '' );\n" ) ) ), 'template of a backup plugin' );
		self::assertSame( array( 'wp_config_in_extension' ), $types( $engine->scan_single_file( $this->createFile( 'wp-content/uploads/a/wp-config.php', "<?php\ndefine( 'DB_NAME', '' );\n" ) ) ), 'never in uploads' );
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
	 * Rule 1 caps only a changed file the set lists and only weak signatures: a web shell signature (category backdoor or
	 * shell) in a listed file and any signature in a file the set does not list (dropped into a plugin or theme folder)
	 * keep their severity, in plugins and themes alike.
	 *
	 * @return void
	 */
	public function test_cap_needs_a_listed_path_and_a_weak_signature(): void {
		$signature = static fn( string $category ): array => array(
			'id'          => 'sig_' . ( '' === $category ? 'weak' : $category ),
			'pattern'     => 'evil_backdoor_call',
			'severity'    => 'critical',
			'description' => 'x',
			'category'    => $category,
		);
		$cases     = array(
			'theme webshell in a listed file'  => array( 'backdoor', true, 'critical' ),
			'plugin passthru in a listed file' => array( 'shell', true, 'critical' ),
			'weak hit in a file not listed'    => array( 'obfuscation', false, 'critical' ),
			'weak hit in a listed file'        => array( 'obfuscation', true, 'medium' ),
		);
		foreach ( $cases as $name => list( $category, $listed, $expected ) ) {
			$engine = new ScannerEngine(
				$this->fakeSignatureDb( array( $signature( $category ) ) ),
				$this->fakeWhitelistManager(
					array(
						'has_checksums' => true,
						'known_path'    => $listed,
					)
				)
			);
			$result = $engine->scan_single_file( $this->createFile( 'cap-' . md5( $name ) . '.php', "<?php\nevil_backdoor_call(\$x);\n" ), array( 'sensitivity' => 'standard' ) );
			self::assertSame( $expected, $result['matches'][0]['severity'], $name );
		}
	}

	/**
	 * Rule 2b: a single high obfuscation signature without any further hit in the file is capped at medium, in a package
	 * without a checksum set or in a file its set lists. A second signature hit, a heuristic next to it (Rule 3), a critical
	 * obfuscation signature, a shell or backdoor signature (by category or id), a feed hash and a file the set of its
	 * package does not list keep their severity.
	 *
	 * @return void
	 */
	public function test_lone_obfuscation_signature_is_capped_to_medium(): void {
		$signature = static fn( string $id, string $pattern, string $category, string $severity ): array => array(
			'id'          => $id,
			'pattern'     => $pattern,
			'severity'    => $severity,
			'description' => 'x',
			'category'    => $category,
		);
		$concat    = $signature( 'sig_concat', 'concat_marker', 'obfuscation', 'high' );
		$cases     = array(
			'lone high obfuscation'          => array( array( $concat ), "concat_marker(1);\n", false, array( 'sig_concat' => 'medium' ) ),
			'lone critical obfuscation'      => array( array( $signature( 'sig_eval', 'concat_marker', 'obfuscation', 'critical' ) ), "concat_marker(1);\n", false, array( 'sig_eval' => 'critical' ) ),
			'lone shell signature'           => array( array( $signature( 'sig_shell', 'concat_marker', 'shell', 'high' ) ), "concat_marker(1);\n", false, array( 'sig_shell' => 'high' ) ),
			'lone backdoor signature'        => array( array( $signature( 'sig_door', 'concat_marker', 'backdoor', 'high' ) ), "concat_marker(1);\n", false, array( 'sig_door' => 'high' ) ),
			'second strong signature'        => array( array( $concat, $signature( 'sig_door', 'door_marker', 'backdoor', 'high' ) ), "concat_marker(1);\ndoor_marker(2);\n", false, array( 'sig_concat' => 'high', 'sig_door' => 'high' ) ),
			'second obfuscation signature'   => array( array( $concat, $signature( 'sig_chr', 'chr_marker', 'obfuscation', 'high' ) ), "concat_marker(1);\nchr_marker(2);\n", false, array( 'sig_concat' => 'high', 'sig_chr' => 'high' ) ),
			'heuristic next to it (Rule 3)'  => array( array( $concat ), "concat_marker(1);\n\$x( '" . str_repeat( 'A', 6000 ) . "' );\n", false, array( 'sig_concat' => 'critical', 'long_line_obfuscation' => 'high' ) ),
			'feed hash next to it'           => array( array( $concat ), "concat_marker(1);\n", true, array( 'feed_confirmed_malware' => 'critical', 'sig_concat' => 'high' ) ),
			'backdoor in the id'             => array( array( $signature( 'php_backdoor_base64_decode_concat', 'concat_marker', 'obfuscation', 'high' ) ), "concat_marker(1);\n", false, array( 'php_backdoor_base64_decode_concat' => 'high' ) ),
			'shell in the id'                => array( array( $signature( 'php_shell_concat', 'concat_marker', 'obfuscation', 'high' ) ), "concat_marker(1);\n", false, array( 'php_shell_concat' => 'high' ) ),
			'file the set does not list'     => array( array( $concat ), "concat_marker(1);\n", false, array( 'sig_concat' => 'high' ), array( 'has_checksums' => true, 'known_path' => false ) ),
			'file the set lists'             => array( array( $concat ), "concat_marker(1);\n", false, array( 'sig_concat' => 'medium' ), array( 'has_checksums' => true, 'known_path' => true ) ),
		);
		foreach ( $cases as $name => $case ) {
			list( $signatures, $code, $feed, $expected ) = $case;
			$engine = new ScannerEngine(
				$this->fakeSignatureDb( $signatures ),
				$this->fakeWhitelistManager( array_merge( array( 'known_malware' => $feed ), $case[4] ?? array() ) )
			);
			$result = $engine->scan_single_file( $this->createFile( 'obf-' . md5( $name ) . '.php', "<?php\n\$x = 0;\n" . $code ), array( 'sensitivity' => 'standard' ) );
			self::assertSame( $expected, array_column( $result['matches'], 'severity', 'type' ), $name );
		}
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
			"<?php\n\$x( '" . str_repeat( 'A', 6000 ) . "' );\n"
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
	 * A PHP file that only returns literal data (the .l10n.php translation files of WordPress, the asset manifests of build
	 * tools) runs no code, so its long lines are no obfuscation. A data file with a single call (also of a string, a joined
	 * string, a parenthesised expression or an array), a name, a variable or an interpolated string in it is code again and
	 * stays a finding.
	 *
	 * @return void
	 */
	public function test_literal_data_files_are_no_obfuscation(): void {
		$long   = str_repeat( 'A', 6000 );
		$engine = new ScannerEngine(
			$this->fakeSignatureDb( array() ),
			$this->fakeWhitelistManager( array() )
		);
		$data   = array(
			'plugin-de_DE.l10n.php' => "<?php\nreturn ['domain'=>'plugin','plural-forms'=>'nplurals=2;','messages'=>['Hello'=>'" . $long . "','%s file'=>'%s Datei' . \"\\0\" . '%s Dateien']];\n",
			'assets.php'            => "<?php return array('dependencies' => array('wp-i18n'), 'version' => '" . $long . "', 'flag' => true, 'none' => null, 'n' => -1.5);",
			'manifest.asset.php'    => "<?php\nreturn array( /* generated */\n\t'dependencies' => array(),\n\t'version' => '" . $long . "',\n\t'nested' => [ [ 1, +2, 'x' . 'y', ], ],\n);\n?>\n",
		);
		foreach ( $data as $name => $content ) {
			self::assertSame( array(), $engine->scan_single_file( $this->createFile( $name, $content ), array( 'sensitivity' => 'standard' ) )['matches'], $name );
		}

		$code = array(
			'call.l10n.php'   => "<?php\nreturn ['messages'=>['Hello'=>base64_decode('" . $long . "')]];\n",
			'dropper.php'     => "<?php return ('file_put_contents')('x.php', ('base64_decode')('" . $long . "'));",
			'string-call.php' => "<?php return ['a' => '" . $long . "', 'b' => 'system'('id')];",
			'joined-call.php' => "<?php return ['a' => '" . $long . "', 'b' => ('sys'.'tem')('id')];",
			'array-call.php'  => "<?php return ['Foo','bar']('" . $long . "');",
			'two.php'         => "<?php return ['a' => '" . $long . "']; system('id');",
			'attribute.php'   => "<?php return ['a' => '" . $long . "', #[A] fn() => 0, 'b' => system(\$_GET['c']),\n'c' => 1];",
			'blob-below.php'  => "<?php\n\$a = '" . $long . "';\n\$b = base64_decode( \$a );\n\$f( \$b );",
			'escaped.php'     => "<?php \$a = \"\\x65\\x76\\x61\\x6c" . $long . "\";",
		);
		foreach ( $code as $name => $content ) {
			$matches = $engine->scan_single_file( $this->createFile( $name, $content ), array( 'sensitivity' => 'standard' ) )['matches'];
			self::assertContains( 'long_line_obfuscation', array_column( $matches, 'type' ), $name );
		}
	}

	/**
	 * Length alone is no obfuscation: descriptions, option arrays, word lists and picture paths of ordinary plugins are
	 * long, but nothing in the line runs, decodes or hides anything. The two signatures that measure the same length stay
	 * quiet as well, and next to a real sign they do not confirm the heuristic.
	 *
	 * @return void
	 */
	public function test_long_lines_without_any_sign_are_no_finding(): void {
		Functions\when( 'get_option' )->justReturn( array() );
		$prose    = str_repeat( 'Updates the selected blocks of a page and returns the new content. ', 180 );
		$shipped  = new ScannerEngine( new \ReportedIP\Scanner\Engine\Signatures\SignatureDatabase(), $this->fakeWhitelistManager( array() ) );
		$harmless = array(
			'ability.php' => "<?php\n\$args = array( 'description' => __( '" . $prose . "', 'example' ) );\n",
			'config.php'  => "<?php\n\$items = array(" . str_repeat( "'a' => array( 'type' => 'text', 'title' => __( 'Title', 'x' ) ), ", 200 ) . ");\n",
			'words.php'   => '<?php $words = "' . str_repeat( '_ach4 _ad4der \xc3\xa9 ', 700 ) . '";',
			'class.php'   => '<?php class A { public function b() { return $this->c( 1 ); } } /* ' . $prose . ' */ ?><p>x</p>',
			'doc.php'     => "<?php\n\$doc = 'Never pass \$_GET to eval( ), base64_decode( ) or \$callback( ) here. " . $prose . "';\n\$a = 1;",
			'pem.php'     => "<?php\n\$cert = 'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1J" . str_repeat( 'SUVwRE', 1000 ) . "';\nreturn base64_decode( \$cert );",
			'image.php'   => '<?php echo base64_decode( $x ); ?><img src="data:image/png;base64,' . str_repeat( 'iVBORw0K', 900 ) . '">',
			'path.php'    => '<?php ?><path d="' . str_repeat( 'M644.626 317.445C649.154 317.445 ', 300 ) . '" />',
		);
		foreach ( $harmless as $name => $content ) {
			self::assertSame( array(), array_column( $shipped->scan_single_file( $this->createFile( $name, $content ), array( 'sensitivity' => 'standard' ) )['matches'], 'type' ), $name );
		}

		$minified = '<?php $r = $callback( 1 ); $t = \'' . $prose . '\';';
		$found    = $shipped->scan_single_file( $this->createFile( 'minified.php', $minified ), array( 'sensitivity' => 'standard' ) )['matches'];
		self::assertSame( array( 'medium', 'low' ), array_values( array_unique( array_column( $found, 'severity' ) ) ), 'length measured twice is still one weak sign' );
	}

	/**
	 * PHP files in uploads that cannot do anything are no finding: logs that end themselves, font metrics, icon maps and
	 * empty files. Any call, include, request data or markup keeps the finding.
	 *
	 * @return void
	 */
	public function test_inert_php_files_in_uploads_are_no_finding(): void {
		Functions\when( 'wp_upload_dir' )->justReturn( array( 'basedir' => $this->tmpDir . '/uploads' ) );
		mkdir( $this->tmpDir . '/uploads' );
		$engine = new ScannerEngine( $this->fakeSignatureDb( array() ), $this->fakeWhitelistManager( array() ) );
		$inert  = array(
			'log.php'     => "<?php exit; ?>\nPOST /x?a=<script>\n",
			'log2.php'    => "<?php die(); ?>\n[error] y\n",
			'halt.php'    => "<?php __halt_compiler();\n{\"a\":1}",
			'font.php'    => "<?php\n\$type='Core';\n\$cw=array(chr(0)=>278,'a'=>556);\n",
			'charmap.php' => "<?php \$icons = array();\n\$icons['a']['b'] = array( 'class' => 'x', 'tags' => 'y' );",
			'comment.php' => "<?php\n# test\n",
			'plain.php'   => "2026-03-06 09:35:01 INFO Created index\n",
			'large.php'   => "<?php\n\$cw=array(" . str_repeat( '65267=>278,', 9000 ) . str_repeat( '33=>array(151,0,250,729),', 4000 ) . "65268=>1);\n// --- EOF ---",
			'guard.php'   => "<?php\nif ( ! defined( 'ABSPATH' ) ) { exit; }\nreturn array( 'a' => 1 );",
		);
		foreach ( $inert as $name => $content ) {
			self::assertSame( array(), array_column( $engine->scan_single_file( $this->createFile( 'uploads/' . $name, $content ), array() )['matches'], 'type' ), $name );
		}

		$active = array(
			"<?php if ( \$a ) { exit; } \$f( 1 );",
			"<?php exit( \$_GET['a'] );",
			"<?php \$a = 'sys' . 'tem'; \$a( 'id' );",
			"<?php ( 'sys' . 'tem' )( 'id' );",
			"<?php \\phpinfo();",
			"<?php \$a = `id`;",
			"<?php include 'x.jpg';",
			"<?php \$a = array( 'x' ); \$a[0]( 'id' );",
			"<?php \$a = 'x'; ?><form>",
			"<?php \$a = new Foo;",
			"<?php return array( 'a' => \$_POST );",
			"x <?php exit; ?>",
			"<?php foo::bar();",
			'<form action="x">',
			"<?php \$cw=array(" . str_repeat( '65267=>278,', 9000 ) . "1=>1); sys" . "tem( 'id' );",
			"<?= \$a ?>",
			"<?php \"{\$a( 1 )}\";",
		);
		foreach ( $active as $index => $content ) {
			self::assertContains( 'php_in_uploads', array_column( $engine->scan_single_file( $this->createFile( 'uploads/active-' . $index . '.php', $content ), array() )['matches'], 'type' ), $content );
		}
	}

	/**
	 * A file of short tokens is read in flat memory: the literal check uses no token array, so a 5 MB file of a million
	 * separators (which the file size limit allows) cannot exhaust a chunk. Above 200,000 separators the file is no data
	 * file and its long line stays a finding. Measured in a child process with memory_limit=64M.
	 *
	 * @return void
	 */
	public function test_a_large_literal_file_is_read_in_flat_memory(): void {
		$script = $this->createFile(
			'probe.php',
			"<?php\ndefine( 'ABSPATH', " . var_export( $this->tmpDir . '/', true ) . " );\nrequire " . var_export( dirname( __DIR__, 2 ) . '/vendor/autoload.php', true ) . ";\n" .
			"\$check = new ReflectionMethod( ReportedIP\\Scanner\\Engine\\Scanner\\ScannerEngine::class, 'is_literal_data_file' );\n\$check->setAccessible( true );\n" .
			"\$engine = ( new ReflectionClass( ReportedIP\\Scanner\\Engine\\Scanner\\ScannerEngine::class ) )->newInstanceWithoutConstructor();\n" .
			"\$base = memory_get_usage();\n" .
			"foreach ( array( '<?php return [' . str_repeat( '1,', 2621440 ) . '1];', '<?php return [' . str_repeat( '1,', 150000 ) . '1];', \"<?php return ['\" . str_repeat( 'x', 5242880 ) . \"'];\" ) as \$content ) {\n" .
			"\techo \$check->invoke( \$engine, \$content ) ? 'data ' : 'code ';\n\tunset( \$content );\n}\n" .
			"echo (int) ( ( memory_get_peak_usage() - \$base ) / 1048576 );\n"
		);

		$output = array();
		exec( escapeshellarg( PHP_BINARY ) . ' -d memory_limit=64M ' . escapeshellarg( $script ) . ' 2>&1', $output, $code );

		self::assertSame( 0, $code, implode( "\n", $output ) );
		$parts = explode( ' ', (string) end( $output ) );
		self::assertSame( array( 'code', 'data', 'data' ), array_slice( $parts, 0, 3 ), '5 MB of separators is code, 150,000 are data, one 5 MB string is data' );
		self::assertLessThan( 24, (int) $parts[3], 'peak growth in MB beyond the file contents of the loop' );

		$engine  = new ScannerEngine( $this->fakeSignatureDb( array() ), $this->fakeWhitelistManager( array() ) );
		$matches = $engine->scan_single_file( $this->createFile( 'huge.l10n.php', '<?php return [' . str_repeat( '1,', 2621400 ) . '$x( 1 )];' ), array( 'sensitivity' => 'standard' ) )['matches'];
		self::assertSame( array( 'long_line_obfuscation' ), array_column( $matches, 'type' ), 'not exempt above the budget' );
	}

	/**
	 * A signature is checked at its first 25 hits, as before: 24 hits in comments and the 25th in code is a finding, 25 in
	 * comments and the 26th in code is none; a raw signature takes its first hit, a whitelisted one none.
	 *
	 * @return void
	 */
	public function test_a_signature_checks_its_first_25_hits(): void {
		$engine = new ScannerEngine(
			$this->fakeSignatureDb(
				array(
					array(
						'id'          => 'php_marker_call',
						'pattern'     => 'marker_call\(',
						'severity'    => 'high',
						'description' => 'Marker',
					),
				)
			),
			$this->fakeWhitelistManager( array() )
		);
		$file   = static fn( int $hidden ): string => "<?php\n" . str_repeat( "// marker_call(\n", $hidden ) . "marker_call( 1 );\n";

		$hit = $engine->check_signatures( (string) file_get_contents( $this->createFile( 'h24.php', $file( 24 ) ) ), $this->tmpDir . '/h24.php', array( 'sensitivity' => 'standard' ) );
		self::assertSame( array( 'php_marker_call' ), array_column( $hit, 'type' ) );
		self::assertSame( 26, $hit[0]['line'], 'the hit in code below 24 comment lines' );

		self::assertSame( array(), $engine->check_signatures( $file( 25 ), $this->tmpDir . '/h25.php', array( 'sensitivity' => 'standard' ) ), 'the 26th hit is not read' );
	}

	/**
	 * Five MB of one short pattern are a million hits; the check reads at most 25 of them, so it stays flat in memory,
	 * where preg_match_all() built the whole list (about 266 MB on PHP 8.4, 435 MB on 7.4). A 512 KB file of comment lines,
	 * which the tokenizer read up to fix round 3 (about 92 MB), now goes to the lexer. Measured in a child process with
	 * memory_limit=64M.
	 *
	 * @return void
	 */
	public function test_signature_and_tokenizer_memory_stay_bounded(): void {
		$script = $this->createFile(
			'probe-signatures.php',
			"<?php\ndefine( 'ABSPATH', " . var_export( $this->tmpDir . '/', true ) . " );\nrequire " . var_export( dirname( __DIR__, 2 ) . '/vendor/autoload.php', true ) . ";\n" .
			"\$db = new class() {\n" .
			"\tpublic function get_signatures_by_min_severity( \$min ) { return \$this->get_all_signatures(); }\n" .
			"\tpublic function get_all_signatures() { return array( array( 'id' => 'php_short', 'pattern' => 'ZXhlY', 'severity' => 'high', 'description' => 'Short' ) ); }\n" .
			"};\n" .
			"\$engine = ( new ReflectionClass( ReportedIP\\Scanner\\Engine\\Scanner\\ScannerEngine::class ) )->newInstanceWithoutConstructor();\n" .
			"\$db_prop = new ReflectionProperty( \$engine, 'signature_db' );\n\$db_prop->setAccessible( true );\n\$db_prop->setValue( \$engine, \$db );\n" .
			"\$safe = new ReflectionMethod( \$engine, 'is_match_in_safe_context' );\n\$safe->setAccessible( true );\n" .
			"\$content = '<?php ' . str_repeat( 'ZXhlY', 1048576 );\n" .
			"\$base = memory_get_usage();\n" .
			"\$hits = \$engine->check_signatures( \$content, 'x.php', array( 'sensitivity' => 'all' ) );\n" .
			"\$signatures = (int) ( ( memory_get_peak_usage() - \$base ) / 1048576 );\n" .
			"unset( \$content );\n" .
			"\$tokens = \"<?php\\n\" . str_repeat( \"#\\n\", 262140 );\n" .
			"\$base = memory_get_usage();\n" .
			"\$safe->invoke( \$engine, \$tokens, 10, 'x' );\n" .
			"echo count( \$hits ), ' ', \$signatures, ' ', (int) ( ( memory_get_peak_usage() - \$base ) / 1048576 );\n"
		);

		$output = array();
		exec( escapeshellarg( PHP_BINARY ) . ' -d memory_limit=64M ' . escapeshellarg( $script ) . ' 2>&1', $output, $code );

		self::assertSame( 0, $code, implode( "\n", $output ) );
		list( $hits, $signatures, $tokens ) = array_map( 'intval', explode( ' ', (string) end( $output ) ) );
		self::assertSame( 1, $hits, 'the short signature still hits' );
		self::assertLessThan( 8, $signatures, 'MB for the signature check of 5 MB of hits' );
		self::assertLessThan( 40, $tokens, 'MB for the comment and string ranges of a 512 KB file of comment lines' );
	}

	/**
	 * PHP 7 tokenizes an attribute `#[...]` as a comment up to the line end, PHP 8 runs what follows. The comment and string
	 * ranges of the signature check therefore skip such a comment, so a call behind it stays in code on PHP 7 as well. The
	 * token stream below is what PHP 7.4 returns for `<?php $x = [#[A] fn() => 0, system($_GET['c'])];`.
	 *
	 * @return void
	 */
	public function test_an_attribute_is_no_safe_comment_on_php_7(): void {
		$ranges = new \ReflectionMethod( ScannerEngine::class, 'ranges_of_tokens' );
		$ranges->setAccessible( true );
		$php74  = array(
			array( T_OPEN_TAG, '<?php ', 1 ),
			array( T_VARIABLE, '$x', 1 ),
			array( T_WHITESPACE, ' ', 1 ),
			'=',
			array( T_WHITESPACE, ' ', 1 ),
			'[',
			array( T_COMMENT, "#[A] fn() => 0, system(\$_GET['c'])];", 1 ),
		);

		self::assertSame( array(), $ranges->invoke( null, $php74 ), 'the attribute line is code' );

		$php74[6] = array( T_COMMENT, '# a note', 1 );
		self::assertSame( array( 12, 20 ), $ranges->invoke( null, $php74 ), 'a plain # comment stays a safe range' );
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
			"<?php\n\$x( '" . str_repeat( 'A', 6000 ) . "' );\n"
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
			"<?php\n\$mask = \"" . str_repeat( "\x00", 16 ) . "\";\n\$payload = \"\x00\x01\x02\x1a\x00\x01\x02\x1a\x00\x01\x02\x1a\x00\x01\x02\x1a\";\n"
		);

		$engine = new ScannerEngine(
			$this->fakeSignatureDb( array() ),
			$this->fakeWhitelistManager( array() )
		);

		$result = $engine->scan_single_file( $file, array( 'sensitivity' => 'standard' ) );

		self::assertCount( 1, $result['matches'] );
		self::assertSame( 'binary_string', $result['matches'][0]['type'] );
		self::assertSame( 3, $result['matches'][0]['line'], 'a bit mask of one repeated byte is no payload' );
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
