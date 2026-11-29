<?php
/**
 * Tests for GuardedJson, the storage format of the scanner runtime data.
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

use ReportedIP\Scanner\Engine\Storage\GuardedJson;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Tests for GuardedJson, the storage format of the scanner runtime data.
 *
 * Background: the .htaccess protection only works on Apache. nginx hosts ignore it completely, which made scan reports
 * including code excerpts retrievable by URL on a live host. The stores therefore carry a .php extension and start with
 * an exit guard: whoever requests them through the web server gets an empty response because PHP executes the file
 * instead of delivering it.
 */
final class GuardedJsonTest extends TestCase {

	/**
	 * File name gets a php extension.
	 *
	 * @return void
	 */
	public function test_file_name_gets_a_php_extension(): void {
		self::assertSame( 'file-scan-state.php', GuardedJson::guardedName( 'file-scan-state.json' ) );
		self::assertSame( 'scan_2026_01_01_120000_abc.php', GuardedJson::guardedName( 'scan_2026_01_01_120000_abc.json' ) );
	}

	/**
	 * Already guarded name stays unchanged.
	 *
	 * @return void
	 */
	public function test_already_guarded_name_stays_unchanged(): void {
		self::assertSame( 'latest_scan.php', GuardedJson::guardedName( 'latest_scan.php' ) );
	}

	/**
	 * Encoding starts with the guard.
	 *
	 * @return void
	 */
	public function test_encoding_starts_with_the_guard(): void {
		$raw = GuardedJson::encode(
			array(
				'status' => 'infected',
				'hits'   => 3,
			)
		);

		self::assertIsString( $raw );
		self::assertStringStartsWith( '<?php', $raw );
		self::assertStringContainsString( 'exit', $raw );
	}

	/**
	 * The guard must leave PHP mode again, otherwise PHP would parse the following data as source code and answer with a
	 * parse error instead of exiting silently. Since v3 only the marker plus base64 stand behind the guard, no readable key.
	 */
	public function test_guard_closes_the_php_block(): void {
		$raw = (string) GuardedJson::encode( array( 'marker' => 'nutzdaten' ) );

		$guardEnd = strpos( $raw, '?>' );
		self::assertIsInt( $guardEnd, 'The guard must close the PHP block' );
		self::assertStringContainsString( '#cl-store:', substr( $raw, $guardEnd ) );
		self::assertStringNotContainsString( 'marker', $raw, 'The payload must not appear as plaintext in the file' );

		/** Losslessly readable back despite the encoding. */
		self::assertSame( array( 'marker' => 'nutzdaten' ), GuardedJson::decode( $raw ) );
	}

	/**
	 * Round trip.
	 *
	 * @return void
	 */
	public function test_round_trip(): void {
		$data = array(
			'phase'  => 'scanning',
			'cursor' => 1446,
			'list'   => array( 'a', 'b' ),
		);

		$decrypted = GuardedJson::decode( (string) GuardedJson::encode( $data ) );

		self::assertSame( $data, $decrypted );
	}

	/**
	 * Core of the antivirus fix: the delivered raw content must not carry signature tokens in plaintext, otherwise the
	 * hoster scanner flags it. The file contains neither the pattern itself nor a decode function that would trigger an
	 * obfuscation heuristic.
	 */
	public function test_encoded_content_contains_no_signature_tokens(): void {
		$raw = (string) GuardedJson::encode(
			array(
				'signatures' => array(
					array(
						'id'      => 'x',
						'pattern' => 'eval\\s*\\(\\s*base64_decode\\(',
					),
					array(
						'id'      => 'y',
						'pattern' => '(c99shell|r57shell|b374k)',
					),
				),
				'context'    => "<?php eval(base64_decode('...')); // c99shell",
			)
		);

		self::assertStringNotContainsString( 'base64_decode(', $raw );
		self::assertStringNotContainsString( 'eval\\s', $raw );
		self::assertStringNotContainsString( 'c99shell', $raw );
		self::assertStringNotContainsString( 'gzinflate(', $raw );
	}

	/**
	 * Encoding is clearly recognizable.
	 *
	 * @return void
	 */
	public function test_encoding_is_clearly_recognizable(): void {
		$raw = (string) GuardedJson::encode( array( 'a' => 1 ) );

		self::assertTrue( GuardedJson::isEncoded( $raw ) );
		self::assertFalse( GuardedJson::isEncoded( GuardedJson::GUARD . '{"a":1}' ), 'plaintext guarded is NOT v3 encoded' );
		self::assertFalse( GuardedJson::isEncoded( '{"a":1}' ), 'bare JSON is not encoded' );
	}

	/**
	 * Plaintext guarded format stays readable.
	 *
	 * @return void
	 */
	public function test_plaintext_guarded_format_stays_readable(): void {
		/** Format 2: data from 6.5.x before the v3 encoding. */
		$raw = GuardedJson::GUARD . '{"status":"clean","scanned_files":7}';

		$data = GuardedJson::decode( $raw );
		self::assertIsArray( $data );
		self::assertSame( 7, $data['scanned_files'] );
	}

	/**
	 * Broken base64 returns null.
	 *
	 * @return void
	 */
	public function test_broken_base64_returns_null(): void {
		self::assertNull( GuardedJson::decode( GuardedJson::GUARD . "#cl-store:v3:z\n@@@nicht base64@@@" ) );
	}

	/**
	 * Unknown marker returns null.
	 *
	 * @return void
	 */
	public function test_unknown_marker_returns_null(): void {
		/** base64('{}') = 'e30=': validly encoded, but an unknown version. */
		self::assertNull( GuardedJson::decode( GuardedJson::GUARD . "#cl-store:v9:x\ne30=" ) );
	}

	/**
	 * Existing installations still have bare .json files without a guard, which must stay readable, otherwise an update
	 * loses the last scan report.
	 */
	public function test_old_format_without_guard_stays_readable(): void {
		$legacyData = '{"status":"clean","scanned_files":42}';

		$decrypted = GuardedJson::decode( $legacyData );

		self::assertIsArray( $decrypted );
		self::assertSame( 42, $decrypted['scanned_files'] );
	}

	/**
	 * Invalid utf8 is replaced instead of discarded.
	 *
	 * @return void
	 */
	public function test_invalid_utf8_is_replaced_instead_of_discarded(): void {
		$raw = GuardedJson::encode( array( 'context' => "binaer \x80\xFF rest" ) );

		self::assertIsString( $raw, 'Non UTF-8 must not make the encoding fail' );

		$returned = GuardedJson::decode( $raw );
		self::assertIsArray( $returned );
		self::assertStringContainsString( 'binaer', $returned['context'] );
		self::assertStringContainsString( 'rest', $returned['context'] );
	}

	/**
	 * Broken content returns null.
	 *
	 * @return void
	 */
	public function test_broken_content_returns_null(): void {
		self::assertNull( GuardedJson::decode( '<?php exit; ?>' . "\n" . 'kein json' ) );
		self::assertNull( GuardedJson::decode( '' ) );
	}

	/**
	 * Characterization for the whitelist migration (GuardedArrayStore): legacy var_export stores (PHP block without a
	 * closing tag) must be recognized unambiguously as NOT GuardedJson, decode() returns null, and only that triggers the
	 * migration path.
	 */
	public function test_legacy_var_export_content_returns_null(): void {
		$legacy = "<?php\nif (!defined('ABSPATH')) {\n\texit;\n}\n\nreturn array('hash' => array('path' => 'x.php'));\n";

		self::assertNull( GuardedJson::decode( $legacy ) );
	}

	/**
	 * A request should look like a missing file: an empty 200 response would confirm the existence of the report.
	 */
	public function test_guard_reports_not_found(): void {
		$raw = (string) GuardedJson::encode( array( 'a' => 1 ) );

		self::assertStringContainsString( 'http_response_code(404)', $raw );
		self::assertStringContainsString( 'headers_sent()', $raw, 'Only set when nothing was sent yet' );
	}

	/**
	 * The guard must be syntactically valid PHP, otherwise the server answers with a parse error including the path instead
	 * of an empty response.
	 */
	public function test_guard_is_valid_php(): void {
		$file = tempnam( sys_get_temp_dir(), 'guard' ) . '.php';
		file_put_contents( $file, (string) GuardedJson::encode( array( 'path' => 'wp-content/x.php' ) ) );

		$output = array();
		$status = 0;
		exec( escapeshellarg( PHP_BINARY ) . ' -l ' . escapeshellarg( $file ) . ' 2>&1', $output, $status );
		@unlink( $file );

		self::assertSame( 0, $status, 'Syntaxpruefung fehlgeschlagen: ' . implode( "\n", $output ) );
	}

	/**
	 * The delivered raw content must reveal nothing when merely executed: everything sensitive stands behind the exit, and
	 * since v3 additionally encoded, so the path does not even appear as plaintext in the file.
	 */
	public function test_payload_stands_behind_the_exit(): void {
		$raw = (string) GuardedJson::encode( array( 'secret' => 'wp-content/plugins/x/backdoor.php' ) );

		$exitPos    = strpos( $raw, 'exit' );
		$payloadPos = strpos( $raw, '#cl-store:' );

		self::assertIsInt( $exitPos );
		self::assertIsInt( $payloadPos );
		self::assertLessThan( $payloadPos, $exitPos, 'exit must come before the payload' );
		self::assertStringNotContainsString( 'backdoor.php', $raw, 'The finding path must not appear as plaintext in the file' );
	}
}
