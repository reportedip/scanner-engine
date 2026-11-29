<?php
/**
 * Enforces the monorepo code conventions on both scanner packages.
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
use RecursiveIteratorIterator;

/**
 * Walks the PHP files of the engine and, when it sits next to it (monorepo layout), the cloud package.
 */
final class CodeConventionsTest extends TestCase {

	/**
	 * Function and method names must not carry these German stems.
	 */
	private const GERMAN_IDENTIFIER = '/nutzbar|pruef|laden|urteil|aufwaerm|entwert|ermittel/i';

	/**
	 * Whole words that only occur in German text.
	 */
	private const GERMAN_WORDS = '/\b(der|die|das|und|nicht|wird|wenn|oder|keine|wurde|damit|sonst|beim|für|über)\b/iu';

	/**
	 * Literals that stay German on purpose: the content fingerprint of a database finding hashes them.
	 *
	 * @var array<int, string>
	 */
	private const FINGERPRINT_LITERALS = array(
		'Zeile %d: %s',
		'(+%d weitere Vorkommen)',
	);

	/**
	 * Files whose own source has to name German words, or the German tokens of the fixtures they exercise.
	 *
	 * @var array<int, string>
	 */
	private const WORD_CHECK_EXEMPT = array(
		'tests/Unit/CodeConventionsTest.php',
		'tests/Unit/NoGermanSourceTest.php',
		'tests/Unit/TranslatableStringsTest.php',
	);

	/**
	 * Absolute paths of all PHP files under src, tests and data of the available packages.
	 *
	 * @param array<int, string> $folders Sub folders to include.
	 * @return array<string, string> Package relative path (with package name) => absolute path.
	 */
	private function phpFiles( array $folders ): array {
		$packages = array( 'scanner-engine' => dirname( __DIR__, 2 ) );
		$cloud    = dirname( __DIR__, 3 ) . '/scanner-cloud';
		if ( is_dir( $cloud ) ) {
			$packages['scanner-cloud'] = $cloud;
		}

		$files = array();
		foreach ( $packages as $name => $root ) {
			foreach ( $folders as $folder ) {
				if ( ! is_dir( $root . '/' . $folder ) ) {
					continue;
				}
				$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root . '/' . $folder, RecursiveDirectoryIterator::SKIP_DOTS ) );
				foreach ( $iterator as $file ) {
					if ( 'php' === $file->getExtension() ) {
						$files[ $name . '/' . $folder . '/' . substr( $file->getPathname(), strlen( $root . '/' . $folder ) + 1 ) ] = $file->getPathname();
					}
				}
			}
		}
		ksort( $files );

		self::assertNotEmpty( $files );

		return $files;
	}

	/**
	 * Tokens of a file with their line numbers.
	 *
	 * @param string $path Absolute path.
	 * @return array<int, array{0: int|string, 1: string, 2: int}>
	 */
	private function tokens( string $path ): array {
		$tokens = array();
		$line   = 1;
		foreach ( token_get_all( (string) file_get_contents( $path ) ) as $token ) {
			$text     = is_array( $token ) ? $token[1] : $token;
			$tokens[] = array( is_array( $token ) ? $token[0] : $token, $text, $line );
			$line    += substr_count( $text, "\n" );
		}

		return $tokens;
	}

	/**
	 * Only the comment forms that external tools require may use the plain comment syntax.
	 *
	 * @return void
	 */
	public function test_no_inline_comments(): void {
		$hits = array();
		foreach ( $this->phpFiles( array( 'src', 'tests', 'data' ) ) as $relative => $path ) {
			foreach ( $this->tokens( $path ) as $token ) {
				if ( T_COMMENT !== $token[0] ) {
					continue;
				}
				if ( 1 === preg_match( '#^(//|/\*)\s*(translators:|phpcs:|@phpstan-ignore)#', $token[1] ) ) {
					continue;
				}
				$hits[] = $relative . ':' . $token[2] . ' ' . trim( substr( $token[1], 0, 60 ) );
			}
		}

		self::assertSame( array(), $hits, count( $hits ) . " inline comments:\n" . implode( "\n", $hits ) );
	}

	/**
	 * Every PHP file opens with the standard header DocBlock.
	 *
	 * @return void
	 */
	public function test_file_header_present(): void {
		$hits = array();
		foreach ( $this->phpFiles( array( 'src', 'tests', 'data' ) ) as $relative => $path ) {
			$source = (string) file_get_contents( $path );
			if ( 1 !== preg_match( '#\A<\?php\R/\*\*\R(?: \*[^\n]*\R)+? \*/\R#', $source, $match ) ) {
				$hits[] = $relative . ' has no header DocBlock';
				continue;
			}
			foreach ( array( '@package    ReportedIP\Scanner', '@license    GPL-2.0-or-later', '@since      1.0.0', '@author     Patrick Schlesinger <1@reportedip.com>' ) as $needle ) {
				if ( false === strpos( $match[0], $needle ) ) {
					$hits[] = $relative . ' header lacks ' . $needle;
				}
			}
		}

		self::assertSame( array(), $hits, count( $hits ) . " header problems:\n" . implode( "\n", $hits ) );
	}

	/**
	 * Function and method names are English.
	 *
	 * @return void
	 */
	public function test_no_german_identifiers(): void {
		$hits = array();
		foreach ( $this->phpFiles( array( 'src', 'tests' ) ) as $relative => $path ) {
			$tokens = $this->tokens( $path );
			foreach ( $tokens as $index => $token ) {
				if ( T_FUNCTION !== $token[0] ) {
					continue;
				}
				for ( $next = $index + 1; $next < count( $tokens ); ++$next ) {
					if ( in_array( $tokens[ $next ][0], array( T_WHITESPACE, '&' ), true ) ) {
						continue;
					}
					if ( T_STRING === $tokens[ $next ][0] && 1 === preg_match( self::GERMAN_IDENTIFIER, $tokens[ $next ][1] ) ) {
						$hits[] = $relative . ':' . $tokens[ $next ][2] . ' ' . $tokens[ $next ][1];
					}
					break;
				}
			}
		}

		self::assertSame( array(), $hits, count( $hits ) . " German function names:\n" . implode( "\n", $hits ) );
	}

	/**
	 * Every class, interface, trait and public method of the sources and the tests carries a DocBlock.
	 *
	 * @return void
	 */
	public function test_classes_and_public_methods_have_docblocks(): void {
		$hits      = array();
		$modifiers = array( T_WHITESPACE, T_FINAL, T_ABSTRACT, T_STATIC, T_PUBLIC, T_PROTECTED, T_PRIVATE, T_READONLY );
		foreach ( $this->phpFiles( array( 'src', 'tests' ) ) as $relative => $path ) {
			$tokens = $this->tokens( $path );
			foreach ( $tokens as $index => $token ) {
				$is_type = in_array( $token[0], array( T_CLASS, T_INTERFACE, T_TRAIT ), true );
				if ( ! $is_type && T_FUNCTION !== $token[0] ) {
					continue;
				}

				$modifier_text = '';
				for ( $back = $index - 1; $back >= 0 && in_array( $tokens[ $back ][0], $modifiers, true ); --$back ) {
					$modifier_text .= ' ' . $tokens[ $back ][1];
				}

				$name = '';
				for ( $next = $index + 1; $next < count( $tokens ); ++$next ) {
					if ( in_array( $tokens[ $next ][0], array( T_WHITESPACE, '&' ), true ) ) {
						continue;
					}
					$name = T_STRING === $tokens[ $next ][0] ? $tokens[ $next ][1] : '';
					break;
				}

				if ( '' === $name ) {
					continue;
				}
				if ( ! $is_type && ( false !== strpos( $modifier_text, 'private' ) || false !== strpos( $modifier_text, 'protected' ) ) ) {
					continue;
				}
				if ( $is_type && T_DOUBLE_COLON === ( $tokens[ $back ][0] ?? null ) ) {
					continue;
				}
				if ( $back < 0 || T_DOC_COMMENT !== $tokens[ $back ][0] ) {
					$hits[] = $relative . ':' . $token[2] . ' ' . $name;
				}
			}
		}

		self::assertSame( array(), $hits, count( $hits ) . " declarations without DocBlock:\n" . implode( "\n", $hits ) );
	}

	/**
	 * Comments and string literals of the sources contain no German word.
	 *
	 * The two fingerprint literals stay German because the stored hash depends on them.
	 *
	 * @return void
	 */
	public function test_comments_and_strings_have_no_german_words(): void {
		$hits = array();
		foreach ( $this->phpFiles( array( 'src', 'tests' ) ) as $relative => $path ) {
			$exempt = false;
			foreach ( self::WORD_CHECK_EXEMPT as $suffix ) {
				if ( substr( $relative, -strlen( $suffix ) ) === $suffix ) {
					$exempt = true;
				}
			}
			if ( $exempt ) {
				continue;
			}

			$in_tests = false !== strpos( $relative, '/tests/' );
			foreach ( $this->tokens( $path ) as $token ) {
				$is_comment = in_array( $token[0], array( T_COMMENT, T_DOC_COMMENT ), true );
				$is_string  = ! $in_tests && in_array( $token[0], array( T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE ), true );
				if ( ! $is_comment && ! $is_string ) {
					continue;
				}
				if ( $is_comment && 1 === preg_match( '#^//\s*translators:#', $token[1] ) ) {
					continue;
				}
				foreach ( self::FINGERPRINT_LITERALS as $literal ) {
					$token[1] = str_replace( $literal, '', $token[1] );
				}
				if ( 1 === preg_match_all( self::GERMAN_WORDS, $token[1], $words ) ) {
					$hits[] = $relative . ':' . $token[2] . ' ' . $words[0][0];
				} elseif ( count( $words[0] ) > 1 ) {
					$hits[] = $relative . ':' . $token[2] . ' ' . implode( ',', array_unique( $words[0] ) );
				}
			}
		}

		self::assertSame( array(), $hits, count( $hits ) . " German words in comments or strings:\n" . implode( "\n", $hits ) );
	}
}
