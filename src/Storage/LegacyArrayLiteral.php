<?php
/**
 * Reader of the var_export stores of the predecessor, without include.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Storage
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Storage;

/**
 * Reads the array a store of the old format returns (`<?php ... return array ( ... );`, written by var_export up to
 * 6.5.15 of the predecessor) with the tokenizer instead of include, so the content of the file is never run.
 *
 * Only literals count: arrays in both spellings, single quoted strings, double quoted strings without variables, strings
 * joined with a dot, integers and floats with an optional sign, true, false, null, INF and NAN. Whatever stands before
 * the first return (the opening tag, an ABSPATH guard) is skipped. A call, a variable, a constant, an object or anything
 * after the closing semicolon gives null.
 */
final class LegacyArrayLiteral {

	/**
	 * Deepest nesting accepted.
	 */
	private const MAX_DEPTH = 64;

	/**
	 * Significant tokens after the return.
	 *
	 * @var array<int, array{0: int, 1: string}|string>
	 */
	private array $tokens;

	/**
	 * Position in $tokens.
	 *
	 * @var int
	 */
	private int $at = 0;

	/**
	 * @param array<int, array{0: int, 1: string}|string> $tokens Significant tokens after the return.
	 */
	private function __construct( array $tokens ) {
		$this->tokens = $tokens;
	}

	/**
	 * The array the source returns, or null when it is no literal array.
	 *
	 * @param string $source PHP source of the store.
	 * @return array<mixed>|null
	 */
	public static function parse( string $source ): ?array {
		$tokens = array();
		$seen   = false;
		foreach ( token_get_all( $source ) as $token ) {
			$id = is_array( $token ) ? $token[0] : null;
			if ( in_array( $id, array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG, T_CLOSE_TAG, T_INLINE_HTML ), true ) ) {
				continue;
			}
			if ( ! $seen ) {
				$seen = T_RETURN === $id;
				continue;
			}
			$tokens[] = $token;
		}
		if ( ! $seen ) {
			return null;
		}

		$reader = new self( $tokens );
		try {
			$value = $reader->value( 0 );
			$reader->expect( ';' );
			if ( $reader->at !== count( $reader->tokens ) ) {
				return null;
			}
		} catch ( \UnexpectedValueException $e ) {
			return null;
		}

		return is_array( $value ) ? $value : null;
	}

	/**
	 * One literal.
	 *
	 * @param int $depth Nesting depth.
	 * @return mixed
	 * @throws \UnexpectedValueException On anything but a literal.
	 */
	private function value( int $depth ): mixed {
		if ( $depth > self::MAX_DEPTH ) {
			throw new \UnexpectedValueException( 'too deep' );
		}
		$token = $this->next();
		$text  = is_array( $token ) ? $token[1] : $token;
		$id    = is_array( $token ) ? $token[0] : null;

		if ( '-' === $text || '+' === $text ) {
			$number = $this->number( $this->next() );

			return '-' === $text ? -$number : $number;
		}
		if ( T_ARRAY === $id ) {
			$this->expect( '(' );

			return $this->items( ')', $depth );
		}
		if ( '[' === $text ) {
			return $this->items( ']', $depth );
		}
		if ( T_CONSTANT_ENCAPSED_STRING === $id ) {
			$string = self::unquote( $text );
			while ( '.' === $this->peek() ) {
				++$this->at;
				$part = $this->next();
				if ( ! is_array( $part ) || T_CONSTANT_ENCAPSED_STRING !== $part[0] ) {
					throw new \UnexpectedValueException( 'not a string' );
				}
				$string .= self::unquote( $part[1] );
			}

			return $string;
		}
		if ( T_LNUMBER === $id || T_DNUMBER === $id ) {
			return $this->number( $token );
		}
		if ( T_STRING === $id ) {
			$constants = array(
				'true'  => true,
				'false' => false,
				'null'  => null,
				'inf'   => INF,
				'nan'   => NAN,
			);
			if ( array_key_exists( strtolower( $text ), $constants ) ) {
				return $constants[ strtolower( $text ) ];
			}
		}

		throw new \UnexpectedValueException( 'not a literal' );
	}

	/**
	 * Entries of an array up to the closing bracket.
	 *
	 * @param string $close Closing bracket.
	 * @param int    $depth Nesting depth.
	 * @return array<mixed>
	 * @throws \UnexpectedValueException On anything but literal entries.
	 */
	private function items( string $close, int $depth ): array {
		$items = array();
		while ( $close !== $this->peek() ) {
			$first = $this->value( $depth + 1 );
			$next  = $this->peek();
			if ( is_array( $next ) && T_DOUBLE_ARROW === $next[0] ) {
				++$this->at;
				if ( ! is_int( $first ) && ! is_string( $first ) ) {
					throw new \UnexpectedValueException( 'bad key' );
				}
				$items[ $first ] = $this->value( $depth + 1 );
			} else {
				$items[] = $first;
			}
			if ( ',' === $this->peek() ) {
				++$this->at;
			} elseif ( $close !== $this->peek() ) {
				throw new \UnexpectedValueException( 'missing comma' );
			}
		}
		++$this->at;

		return $items;
	}

	/**
	 * An integer or float token.
	 *
	 * @param array{0: int, 1: string}|string $token Token.
	 * @return int|float
	 * @throws \UnexpectedValueException On anything but a number.
	 */
	private function number( array|string $token ): int|float {
		if ( is_array( $token ) && T_LNUMBER === $token[0] && preg_match( '/^(0|[1-9][0-9]*)$/', $token[1] ) === 1 ) {
			return (int) $token[1];
		}
		if ( is_array( $token ) && T_DNUMBER === $token[0] && is_numeric( $token[1] ) ) {
			return (float) $token[1];
		}
		if ( is_array( $token ) && T_STRING === $token[0] && 'inf' === strtolower( $token[1] ) ) {
			return INF;
		}

		throw new \UnexpectedValueException( 'not a number' );
	}

	/**
	 * The value of a quoted string token: single quotes with their two escapes, double quotes (no variables in a constant
	 * string token) with the escapes of stripcslashes().
	 *
	 * @param string $text Token text with its quotes.
	 * @return string
	 */
	private static function unquote( string $text ): string {
		$inner = substr( $text, 1, -1 );
		if ( "'" === $text[0] ) {
			return (string) preg_replace_callback( '/\\\\([\\\\\'])/', static fn( array $m ): string => $m[1], $inner );
		}

		return stripcslashes( $inner );
	}

	/**
	 * The next token, consumed.
	 *
	 * @return array{0: int, 1: string}|string
	 * @throws \UnexpectedValueException At the end of the tokens.
	 */
	private function next(): array|string {
		if ( ! isset( $this->tokens[ $this->at ] ) ) {
			throw new \UnexpectedValueException( 'unexpected end' );
		}

		return $this->tokens[ $this->at++ ];
	}

	/**
	 * The next token, not consumed.
	 *
	 * @return array{0: int, 1: string}|string|null
	 */
	private function peek(): array|string|null {
		return $this->tokens[ $this->at ] ?? null;
	}

	/**
	 * Consumes one expected character token.
	 *
	 * @param string $char Expected token.
	 * @return void
	 * @throws \UnexpectedValueException When another token follows.
	 */
	private function expect( string $char ): void {
		if ( $char !== $this->next() ) {
			throw new \UnexpectedValueException( 'unexpected token' );
		}
	}
}
