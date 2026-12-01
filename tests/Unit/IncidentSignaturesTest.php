<?php
/**
 * Tests for the signatures derived from the web shell incident of 2026-11.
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
use ReportedIP\Scanner\Engine\Signatures\SignatureDatabase;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * The shipped signatures find the shapes of the incident (auto login, upload to the client name, shell started from a
 * variable, file manager markers, browser console, crawler cloaking, reversed base64 loader) and stay quiet on the
 * legitimate code next to them. The fixtures are defused: each returns before its first statement, holds no payload and
 * names no real host.
 */
final class IncidentSignaturesTest extends TestCase {

	/**
	 * Stubs the WordPress functions the signature database and the engine touch.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		Functions\when( 'wp_normalize_path' )->alias( static fn( string $path ): string => str_replace( '\\', '/', $path ) );
		Functions\when( 'wp_upload_dir' )->justReturn( array( 'basedir' => WP_CONTENT_DIR . '/uploads' ) );
		Functions\when( 'get_option' )->justReturn( array() );
	}

	/**
	 * Severity by signature id for a content, with the sensitivity the scanner uses by default.
	 *
	 * @param string $content File content.
	 * @return array<string, string>
	 */
	private function hits( string $content ): array {
		$matches = ( new ScannerEngine( new SignatureDatabase() ) )->check_signatures( $content, ABSPATH . 'wp-includes/x.php', array() );

		return array_column( $matches, 'severity', 'type' );
	}

	/**
	 * Defused fixtures with the signature each one has to trigger.
	 *
	 * @return array<string, array{0: string, 1: string, 2: string}>
	 */
	public static function incidentShapes(): array {
		$head = "<?php\nreturn;\n";

		return array(
			'auto login as first administrator'  => array(
				'php_backdoor_auto_login_admin',
				'high',
				$head . "if (isset(\$_GET['area'])) {\n    \$admins = get_users(['role' => 'administrator']);\n    \$user = \$admins[0];\n    wp_set_current_user(\$user->ID);\n    wp_set_auth_cookie(\$user->ID);\n}\n",
			),
			'upload kept under the client name'  => array(
				'php_backdoor_upload_client_name',
				'critical',
				$head . "if (isset(\$_GET[\"\\x61\"])) { @copy(\$_FILES[\"\\x66\"][\"tmp_name\"], \$_FILES[\"\\x66\"][\"name\"]); }\n",
			),
			'auto login behind a bait comment'   => array(
				'php_backdoor_auto_login_admin',
				'high',
				$head . "// usage: if (isset(\$_GET['area'])) { then log in
if (isset(\$_GET['area'])) {
    \$admins = get_users(['role' => 'administrator']);
    wp_set_auth_cookie(\$admins[0]->ID);
}
",
			),
			'cloaking behind a bait comment'     => array(
				'php_backdoor_seo_cloaking_bot_echo',
				'high',
				$head . "// if (is_bot()) see below
if (is_bot() && isset(\$map[\$page])) {
    if (\$x = fetch_url(\$map[\$page])) { echo \$x; exit; }
}
",
			),
			'crawler cloaking in a core file'    => array(
				'php_backdoor_seo_cloaking_bot_echo',
				'high',
				$head . "\$page = '/contact';\n\$map = ['/contact' => 'https://example.invalid/page.txt'];\nif(is_bot() && isset(\$map[\$page])){\n    if(\$x=fetch_url(\$map[\$page])){ echo \$x; exit; }\n}\n",
			),
			'crawler cloaking with a direct get' => array(
				'php_backdoor_seo_cloaking_bot_echo',
				'high',
				$head . "if (\$is_crawler) { echo file_get_contents('https://example.invalid/page.txt'); die; }\n",
			),
			'cloaking for googlebot'             => array(
				'php_backdoor_seo_cloaking_bot_echo',
				'high',
				$head . "if (strpos(\$ua, 'Googlebot') !== false) { echo file_get_contents('https://example.invalid/page.txt'); exit; }
",
			),
			'cloaking for bingbot'               => array(
				'php_backdoor_seo_cloaking_bot_echo',
				'high',
				$head . "if (stripos(\$_SERVER['HTTP_USER_AGENT'], 'bingbot') !== false) {
    if (\$x = fetch_url(\$u)) { echo \$x; exit; }
}
",
			),
			'reversed base64 loader'             => array(
				'php_backdoor_hex2bin_strrev_base64',
				'critical',
				$head . "\$blob = hex2bin(strrev(base64_decode('')));\n",
			),
			'shell from a variable'              => array(
				'php_shell_proc_open_sh_array',
				'high',
				$head . "\$process = @proc_open(['/bin/sh', '-lc', \$cmd], \$spec, \$pipes, \$cwd);\n",
			),
			'file manager marker'                => array(
				'php_webshell_xfm_marker',
				'critical',
				$head . '// x' . "FM - File Manager\n",
			),
			'shell family marker'                => array(
				'php_webshell_gbl_marker',
				'critical',
				$head . '/** Copyright 2025 by t.me/' . "GBL */\n",
			),
			'shell family fake 403 login'        => array(
				'php_webshell_gbl_marker',
				'critical',
				$head . "function Login() { die('<hr><center>nginx (apache v.1" . "68 Nginx) </center>'); }\n",
			),
			'browser console settings'           => array(
				'php_webshell_web_console',
				'critical',
				$head . "// Example: \$NO_LOGIN = false;\n\$NO_LOGIN = false;\n\$USER = '';\n\$PASSWORD = '';\n\$ACCOUNTS = array();\n",
			),
		);
	}

	/**
	 * Each incident shape triggers its signature at its severity.
	 *
	 * @dataProvider incidentShapes
	 *
	 * @param string $id       Signature id.
	 * @param string $severity Expected severity.
	 * @param string $content  Defused fixture.
	 * @return void
	 */
	public function test_incident_shape_is_found( string $id, string $severity, string $content ): void {
		$hits = $this->hits( $content );

		self::assertArrayHasKey( $id, $hits );
		self::assertSame( $severity, $hits[ $id ] );
	}

	/**
	 * Legitimate code next to each shape: no hit of the new signatures.
	 *
	 * @return array<string, array{0: string}>
	 */
	public static function legitimateCode(): array {
		$head = "<?php\n";

		return array(
			'user switch behind a nonce'      => array( $head . "check_admin_referer('switch');\n\$user = get_user_by('id', absint(\$_GET['user_id']));\nwp_set_auth_cookie(\$user->ID);\n" ),
			'admin list without login'        => array( $head . "if (isset(\$_GET['page'])) { \$admins = get_users(['role' => 'administrator']); echo count(\$admins); }\n" ),
			'upload to a sanitized name'      => array( $head . "move_uploaded_file(\$_FILES['f']['tmp_name'], \$dir . '/' . sanitize_file_name(\$_FILES['f']['name']));\n" ),
			'fixed shell command'             => array( $head . "\$p = proc_open(['/bin/sh', '-c', 'ls'], \$spec, \$pipes);\n\$q = proc_open(['git', 'status'], \$spec, \$pipes);\n" ),
			'robots meta for crawlers'        => array( $head . "if (\$is_bot) { echo '<meta name=\"robots\" content=\"noindex\">'; }\n" ),
			'robots.txt request'              => array( $head . "if ( is_robots() ) { do_action( 'do_robots' ); return; }\n" ),
			'cloaking only in a comment'      => array( $head . "// if(is_bot()){ if(\$x=fetch_url(\$u)){ echo \$x; exit; } }\n" ),
			'plain hex and base64 decoding'   => array( $head . "\$a = hex2bin(\$hex);\n\$b = strrev(base64_decode(\$c));\n" ),
			'magic login with hash_equals'    => array( $head . "if (isset(\$_GET['login'])) {
    if (!hash_equals(\$stored, (string) \$_GET['token'])) { wp_die('no'); }
    \$admins = get_users(['role' => 'administrator']);
    wp_set_auth_cookie(\$admins[0]->ID);
}
" ),
			'staging login with a nonce'      => array( $head . "if (isset(\$_GET['login'])) {
    if (!wp_verify_nonce(\$_GET['_wpnonce'], 'login')) return;
    \$admins = get_users(['role' => 'administrator']);
    wp_set_auth_cookie(\$admins[0]->ID);
}
" ),
			'host login with a token'         => array( $head . "if (isset(\$_REQUEST['sso'])) {
    \$ok = get_transient('sso_' . md5(\$_REQUEST['sso']));
    if (!\$ok) return;
    \$admins = get_users(['role' => 'administrator']);
    wp_set_auth_cookie(\$admins[0]->ID);
}
" ),
			'words with bot inside'           => array( $head . "if (\$bottom > 0 && \$both) { if (\$x = fetch_url(\$u)) { echo \$x; exit; } }
if (\$robots) { if (\$x = fetch_url(\$u)) { echo \$x; exit; } }
" ),
			'robots.txt with a remote copy'   => array( $head . "if (strpos(\$uri, 'robots.txt') !== false) { echo file_get_contents('https://example.invalid/robots.txt'); exit; }
" ),
			'prerender without remote fetch'  => array( $head . "if (is_bot()) { echo \$html; exit; }
if (is_bot()) { if (\$html = get_cached_page(\$url)) { echo \$html; exit; } }
" ),
			'console words in a text'         => array( $head . "\$label = 'Web Console and File Manager';\n\$no_login = false;\n" ),
		);
	}

	/**
	 * The new signatures stay quiet on legitimate code.
	 *
	 * @dataProvider legitimateCode
	 *
	 * @param string $content Legitimate code.
	 * @return void
	 */
	public function test_legitimate_code_is_no_finding( string $content ): void {
		$new = array(
			'php_backdoor_auto_login_admin',
			'php_backdoor_upload_client_name',
			'php_backdoor_seo_cloaking_bot_echo',
			'php_backdoor_hex2bin_strrev_base64',
			'php_shell_proc_open_sh_array',
			'php_webshell_xfm_marker',
			'php_webshell_gbl_marker',
			'php_webshell_web_console',
		);

		self::assertSame( array(), array_values( array_intersect( $new, array_keys( $this->hits( $content ) ) ) ) );
	}
	/**
	 * The cloaking signature stays within the PCRE backtrack limit on a large template full of conditions and crawler words.
	 *
	 * @return void
	 */
	public function test_cloaking_signature_stays_within_the_backtrack_limit(): void {
		$content = "<?php
" . str_repeat( "if (\$a && \$bot_count > 1 && \$spider_mode && crawl_state(\$b) || \$c) {?>
<p>text with bots and crawlers</p>
<?php }
", 20000 );

		self::assertGreaterThan( 2 * 1024 * 1024, strlen( $content ) );
		self::assertArrayNotHasKey( 'php_backdoor_seo_cloaking_bot_echo', $this->hits( $content ) );
		self::assertSame( PREG_NO_ERROR, preg_last_error(), preg_last_error_msg() );
	}
}
