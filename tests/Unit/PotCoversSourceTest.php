<?php
/**
 * Pins that the translation template lists exactly the strings of the source.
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
 * A new or changed string without `composer make-pot` fails here, so it cannot reach a release untranslated.
 */
final class PotCoversSourceTest extends TestCase {

	private const DOMAIN = 'reportedip-malware-scanner';

	/**
	 * Gettext functions and the argument positions of text, plural and context, as WP-CLI make-pot reads them.
	 */
	private const FUNCTIONS = array(
		'__'         => array( 0, null, null ),
		'_e'         => array( 0, null, null ),
		'esc_html__' => array( 0, null, null ),
		'esc_html_e' => array( 0, null, null ),
		'esc_attr__' => array( 0, null, null ),
		'esc_attr_e' => array( 0, null, null ),
		'_x'         => array( 0, null, 1 ),
		'_ex'        => array( 0, null, 1 ),
		'esc_html_x' => array( 0, null, 1 ),
		'esc_attr_x' => array( 0, null, 1 ),
		'_n'         => array( 0, 1, null ),
		'_n_noop'    => array( 0, 1, null ),
		'_nx'        => array( 0, 1, 3 ),
		'_nx_noop'   => array( 0, 1, 2 ),
	);

	/**
	 * Every gettext call of src/ has its entry in the POT, and the POT holds nothing else.
	 *
	 * @return void
	 */
	public function test_template_matches_the_source_strings(): void {
		$root   = dirname( __DIR__, 2 );
		$source = self::source_strings( array( $root . '/src' ) );
		$pot    = array();
		foreach ( self::template( $root . '/languages/' . self::DOMAIN . '.pot' ) as $key => $entry ) {
			$pot[ $key ] = $entry['plural'];
		}

		self::assertNotEmpty( $source['strings'] );
		self::assertSame( array(), $source['dynamic'], "Gettext calls without a literal text:\n" . implode( "\n", $source['dynamic'] ) );

		$missing = array();
		foreach ( $source['strings'] as $key => $plural ) {
			if ( ! array_key_exists( $key, $pot ) || $pot[ $key ] !== $plural ) {
				$missing[] = str_replace( "\x04", ' | ', $key );
			}
		}
		$stale = array_map(
			static function ( string $key ): string {
				return str_replace( "\x04", ' | ', $key );
			},
			array_keys( array_diff_key( $pot, $source['strings'] ) )
		);

		self::assertSame( array(), $missing, "Strings missing in the POT, run composer make-pot:\n" . implode( "\n", $missing ) );
		self::assertSame( array(), $stale, "POT entries without a source string, run composer make-pot:\n" . implode( "\n", $stale ) );
	}

	/**
	 * The extractor reads context and plural, skips foreign domains and methods, and reports a non-literal text.
	 *
	 * @return void
	 */
	public function test_extractor_reads_the_call_forms(): void {
		$dir = sys_get_temp_dir() . '/reportedip-pot-source-' . getmypid();
		if ( ! is_dir( $dir ) ) {
			mkdir( $dir, 0777, true );
		}
		$sample = <<<'PHP'
<?php
__( 'One', 'reportedip-malware-scanner' );
_n( '%d file', '%d files', $n, 'reportedip-malware-scanner' );
esc_html_x( 'Free', 'plugin edition', 'reportedip-malware-scanner' );
__( 'Other', 'other-domain' );
$x->__( 'Method', 'reportedip-malware-scanner' );
__( $text, 'reportedip-malware-scanner' );
__( "It's \"quoted\"", 'reportedip-malware-scanner' );
PHP;
		file_put_contents( $dir . '/sample.php', $sample );

		$found = self::source_strings( array( $dir ) );
		unlink( $dir . '/sample.php' );
		rmdir( $dir );

		self::assertSame(
			array(
				"\x04One"                => '',
				"\x04%d file"            => '%d files',
				"plugin edition\x04Free" => '',
				"\x04It's \"quoted\""    => '',
			),
			$found['strings']
		);
		self::assertCount( 1, $found['dynamic'] );
	}

	/**
	 * Gettext strings of the scanner domain in every PHP file below the directories.
	 *
	 * @param string[] $dirs Directories or files.
	 * @return array{strings: array<string, string>, dynamic: string[]} Context and text joined by U+0004 => plural, and calls whose text is no literal.
	 */
	private static function source_strings( array $dirs ): array {
		$strings = array();
		$dynamic = array();
		foreach ( $dirs as $dir ) {
			$files = is_file( $dir ) ? array( $dir ) : array();
			if ( is_dir( $dir ) ) {
				foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS ) ) as $file ) {
					if ( 'php' === $file->getExtension() ) {
						$files[] = $file->getPathname();
					}
				}
			}
			foreach ( $files as $file ) {
				foreach ( self::calls( (string) file_get_contents( $file ) ) as $call ) {
					list( $text_at, $plural_at, $context_at ) = self::FUNCTIONS[ $call['function'] ];
					$args = $call['args'];
					if ( self::DOMAIN !== self::literal( end( $args ) ?: array() ) ) {
						continue;
					}
					$text = self::literal( $args[ $text_at ] ?? array() );
					if ( null === $text ) {
						$dynamic[] = basename( $file ) . ':' . $call['line'] . ' ' . $call['function'] . '()';
						continue;
					}
					$context = null === $context_at ? '' : (string) self::literal( $args[ $context_at ] ?? array() );
					$plural  = null === $plural_at ? '' : (string) self::literal( $args[ $plural_at ] ?? array() );

					$strings[ $context . "\x04" . $text ] = $plural;
				}
			}
		}

		return array(
			'strings' => $strings,
			'dynamic' => $dynamic,
		);
	}

	/**
	 * Gettext function calls of a PHP source with their arguments as token lists.
	 *
	 * @param string $source PHP source.
	 * @return array<int, array{function: string, line: int, args: array<int, array<int, mixed>>}>
	 */
	private static function calls( string $source ): array {
		$tokens = array_values(
			array_filter(
				token_get_all( $source ),
				static function ( $token ): bool {
					return ! is_array( $token ) || ! in_array( $token[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true );
				}
			)
		);
		$calls  = array();
		$total  = count( $tokens );
		foreach ( $tokens as $index => $token ) {
			if ( ! is_array( $token ) || ! in_array( $token[0], array( T_STRING, T_NAME_FULLY_QUALIFIED ), true ) ) {
				continue;
			}
			$name     = ltrim( $token[1], '\\' );
			$previous = $tokens[ $index - 1 ] ?? null;
			if ( ! isset( self::FUNCTIONS[ $name ] ) || '(' !== ( $tokens[ $index + 1 ] ?? null ) ) {
				continue;
			}
			if ( is_array( $previous ) && in_array( $previous[0], array( T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION ), true ) ) {
				continue;
			}

			$args  = array( array() );
			$depth = 0;
			for ( $cursor = $index + 1; $cursor < $total; ++$cursor ) {
				$text = is_array( $tokens[ $cursor ] ) ? $tokens[ $cursor ][1] : $tokens[ $cursor ];
				if ( in_array( $text, array( '(', '[', '{' ), true ) ) {
					++$depth;
					if ( 1 === $depth ) {
						continue;
					}
				} elseif ( in_array( $text, array( ')', ']', '}' ), true ) ) {
					--$depth;
					if ( 0 === $depth ) {
						break;
					}
				} elseif ( ',' === $text && 1 === $depth ) {
					$args[] = array();
					continue;
				}
				$args[ count( $args ) - 1 ][] = $tokens[ $cursor ];
			}

			$calls[] = array(
				'function' => $name,
				'line'     => (int) $token[2],
				'args'     => array_values(
					array_filter(
						$args,
						static function ( array $arg ): bool {
							return array() !== $arg;
						}
					)
				),
			);
		}

		return $calls;
	}

	/**
	 * The value of an argument that is a single string literal, null for anything else.
	 *
	 * @param array<int, mixed> $arg Tokens of one argument.
	 * @return string|null
	 */
	private static function literal( array $arg ): ?string {
		if ( 1 !== count( $arg ) || ! is_array( $arg[0] ) || T_CONSTANT_ENCAPSED_STRING !== $arg[0][0] ) {
			return null;
		}
		$quoted = $arg[0][1];
		$inner  = substr( $quoted, 1, -1 );

		return "'" === $quoted[0] ? str_replace( array( "\\'", '\\\\' ), array( "'", '\\' ), $inner ) : stripcslashes( $inner );
	}

	/**
	 * Entries of a POT or PO file without the header, keyed by context and text joined by U+0004.
	 *
	 * @param string $path File path.
	 * @return array<string, array{plural: string, comments: string, forms: array<int, string>}>
	 */
	private static function template( string $path ): array {
		$entries = array();
		$blocks  = preg_split( "/\n\s*\n/", str_replace( "\r\n", "\n", (string) file_get_contents( $path ) ) );
		foreach ( (array) $blocks as $block ) {
			$fields   = array();
			$comments = array();
			$field    = '';
			foreach ( explode( "\n", (string) $block ) as $line ) {
				if ( 0 === strpos( $line, '#. ' ) ) {
					$comments[] = substr( $line, 3 );
				} elseif ( 1 === preg_match( '/^(msgctxt|msgid_plural|msgid|msgstr(?:\[\d+\])?) "(.*)"$/', $line, $parts ) ) {
					$field            = $parts[1];
					$fields[ $field ] = stripcslashes( $parts[2] );
				} elseif ( '' !== $field && 1 === preg_match( '/^"(.*)"$/', $line, $parts ) ) {
					$fields[ $field ] .= stripcslashes( $parts[1] );
				}
			}
			if ( '' === ( $fields['msgid'] ?? '' ) ) {
				continue;
			}
			$forms = array();
			foreach ( $fields as $name => $value ) {
				if ( 1 === preg_match( '/^msgstr(?:\[(\d+)\])?$/', $name, $index ) ) {
					$forms[ (int) ( $index[1] ?? 0 ) ] = $value;
				}
			}
			$entries[ ( $fields['msgctxt'] ?? '' ) . "\x04" . $fields['msgid'] ] = array(
				'plural'   => $fields['msgid_plural'] ?? '',
				'comments' => implode( ' ', $comments ),
				'forms'    => $forms,
			);
		}

		return $entries;
	}
}
