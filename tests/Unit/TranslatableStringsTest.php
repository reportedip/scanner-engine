<?php
/**
 * Pins that no visible string bypasses the translation functions.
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

use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use ReportedIP\Scanner\Engine\I18n;
use RecursiveIteratorIterator;

/**
 * Guards the mail and report files, and the text domain of every gettext call.
 */
final class TranslatableStringsTest extends TestCase {

	private const DOMAIN = 'reportedip-malware-scanner';

	/**
	 * German markers for text without umlauts, such as the former ASCII spelling of the email report.
	 */
	private const GERMAN_WORDS = '/\b(Pruefung|Pruefen|bestaetigt\w*|Groesse|Geaendert|Ausfuehrungszeit|Erkennungen|Funde?|Datei|Dateien|Bericht|Hinweis|Sie|Ihre|Ihrer|und|nicht|werden|wurde)\b/';

	/**
	 * Mail and report files contain no German string literal, inside or outside gettext calls.
	 *
	 * @return void
	 */
	public function test_mail_and_report_files_have_no_german_literal(): void {
		$hits = array();
		foreach ( array( 'Reporting/NotificationManager.php', 'Reporting/ReportGenerator.php' ) as $relative ) {
			$line = 1;
			foreach ( token_get_all( (string) file_get_contents( dirname( __DIR__, 2 ) . '/src/' . $relative ) ) as $token ) {
				$text = is_array( $token ) ? $token[1] : $token;
				if ( is_array( $token ) && in_array( $token[0], array( T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE ), true ) ) {
					if ( 1 === preg_match( '/[äöüÄÖÜß]/u', $text ) || 1 === preg_match( self::GERMAN_WORDS, $text ) ) {
						$hits[] = $relative . ':' . $line . ' ' . trim( substr( $text, 0, 70 ) );
					}
				}
				$line += substr_count( $text, "\n" );
			}
		}

		self::assertSame( array(), $hits, "German string literals:\n" . implode( "\n", $hits ) );
	}

	/**
	 * The constant for hosts and the literal in the gettext calls name the same domain.
	 *
	 * @return void
	 */
	public function test_domain_constant_matches_the_literal_domain(): void {
		self::assertSame( self::DOMAIN, I18n::DOMAIN );
	}

	/**
	 * Every gettext call names the literal engine text domain as its last argument, never the constant
	 * or anything else. The extraction tools (WP-CLI make-pot, translate.wordpress.org) only see literals.
	 *
	 * @return void
	 */
	public function test_every_gettext_call_uses_the_literal_engine_domain(): void {
		$functions = array( '__', 'esc_html__', 'esc_attr__', '_n', '_x', '_e', 'esc_html_e', 'esc_attr_e', '_nx', '_ex', 'esc_html_x', 'esc_attr_x' );
		$checked   = 0;
		$wrong     = array();
		$root      = dirname( __DIR__, 2 ) . '/src';

		$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, RecursiveDirectoryIterator::SKIP_DOTS ) );
		foreach ( $iterator as $file ) {
			if ( 'php' !== $file->getExtension() ) {
				continue;
			}

			$tokens = array_values(
				array_filter(
					token_get_all( (string) file_get_contents( $file->getPathname() ) ),
					static function ( $token ): bool {
						return ! is_array( $token ) || ! in_array( $token[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true );
					}
				)
			);

			foreach ( $tokens as $index => $token ) {
				if ( ! is_array( $token ) || T_STRING !== $token[0] || ! in_array( $token[1], $functions, true ) || '(' !== ( $tokens[ $index + 1 ] ?? null ) ) {
					continue;
				}

				$depth    = 0;
				$last_arg = '';
				for ( $cursor = $index + 1, $total = count( $tokens ); $cursor < $total; ++$cursor ) {
					$text = is_array( $tokens[ $cursor ] ) ? $tokens[ $cursor ][1] : $tokens[ $cursor ];
					if ( '(' === $text || '[' === $text ) {
						++$depth;
					} elseif ( ')' === $text || ']' === $text ) {
						--$depth;
						if ( 0 === $depth ) {
							break;
						}
					} elseif ( ',' === $text && 1 === $depth ) {
						$last_arg = '';
						continue;
					}
					if ( $cursor > $index + 1 ) {
						$last_arg .= $text;
					}
				}

				++$checked;
				if ( "'" . self::DOMAIN . "'" !== $last_arg ) {
					$wrong[] = substr( $file->getPathname(), strlen( $root ) + 1 ) . ': ' . $token[1] . '() ends with ' . $last_arg;
				}
			}
		}

		self::assertGreaterThan( 0, $checked, 'No gettext call found.' );
		self::assertSame( array(), $wrong, implode( "\n", $wrong ) );
	}
}
