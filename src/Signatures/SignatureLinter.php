<?php
/**
 * Lint, decode and encode for the bundled signature files.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Signatures
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

namespace ReportedIP\Scanner\Engine\Signatures;

use InvalidArgumentException;
use RuntimeException;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The messages go to the terminal through bin/signatures.php, never into HTML.

/**
 * Checks the signature files under data/signatures and converts them between the shipped and the readable form.
 *
 * The shipped form holds `p64` and `d64` (base64 of the regex body and of the description), the readable form holds
 * `pattern` and `description`. Readable files never live in the repository, they are produced on demand with decode and
 * turned back with encode.
 *
 * Loading a file runs its `include`, so the host (or the CLI) has to define ABSPATH first; without it the file guard would
 * end the process silently.
 *
 * The lookaround check is a plain substring search: a regex that spells `\(?=` (optional literal parenthesis followed by an
 * equals sign) is reported as a false positive and has to be rewritten.
 */
final class SignatureLinter {

	/**
	 * Allowed severity values.
	 *
	 * @var array<int, string>
	 */
	private const SEVERITIES = array( 'low', 'medium', 'high', 'critical' );

	/**
	 * Context fine tuning that belongs to the feed, not to the bundled set.
	 *
	 * @var array<int, string>
	 */
	public const LOOKAROUNDS = array( '(?=', '(?!', '(?<=', '(?<!' );

	/**
	 * Layout of a shipped signature file: category, then the var_export of the encoded entries.
	 */
	private const FILE_TEMPLATE = <<<'TXT'
<?php
/**
 * Bundled malware signatures of the category %s (patterns and descriptions base64 encoded).
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Data
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

return %s;

TXT;

	/**
	 * Lints every *.php file of a directory and checks the ids across the files.
	 *
	 * @param string $dir Directory with the signature files.
	 * @return array<int, string> Problems, empty when the directory is clean.
	 */
	public static function lintDirectory( string $dir ): array {
		$files = is_dir( $dir ) ? glob( rtrim( $dir, '/\\' ) . '/*.php' ) : false;
		if ( empty( $files ) ) {
			return array( 'no signature files in ' . $dir );
		}
		sort( $files );

		$problems = array();
		$seen     = array();
		foreach ( $files as $file ) {
			$result   = self::inspect( $file );
			$problems = array_merge( $problems, $result['problems'] );
			foreach ( $result['ids'] as $location => $id ) {
				if ( isset( $seen[ $id ] ) ) {
					$problems[] = $location . ': duplicate id ' . $id . ' (first seen at ' . $seen[ $id ] . ')';
					continue;
				}
				$seen[ $id ] = $location;
			}
		}

		return $problems;
	}

	/**
	 * Lints one signature file (ids are only compared inside lintDirectory).
	 *
	 * @param string $file Path of the file.
	 * @return array<int, string> Problems, empty when the file is clean.
	 */
	public static function lintFile( string $file ): array {
		return self::inspect( $file )['problems'];
	}

	/**
	 * Reads a signature file and returns its entries with plain `pattern` and `description`.
	 *
	 * Entries that already carry plain fields pass through, so a readable file can be read the same way.
	 *
	 * @param string $file Path of the file.
	 * @return array<int, array<string, mixed>>
	 * @throws InvalidArgumentException When the file does not return an array or a field is not valid base64.
	 */
	public static function decodeFile( string $file ): array {
		return self::convert(
			self::load( $file ),
			array(
				'p64' => 'pattern',
				'd64' => 'description',
			),
			true
		);
	}

	/**
	 * Turns plain `pattern` and `description` into `p64` and `d64`, keeping the key order of every entry.
	 *
	 * @param array<int, array<string, mixed>> $plain Entries in the readable form.
	 * @return array<int, array<string, mixed>>
	 */
	public static function encodeEntries( array $plain ): array {
		return self::convert(
			$plain,
			array(
				'pattern'     => 'p64',
				'description' => 'd64',
			),
			false
		);
	}

	/**
	 * Renders the content of a shipped signature file.
	 *
	 * @param string                           $category Category, also the file name without extension.
	 * @param array<int, array<string, mixed>> $encoded  Entries with `p64` and `d64`.
	 * @return string
	 */
	public static function renderFile( string $category, array $encoded ): string {
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Generates the PHP source of a signature file, no debugging output.
		return sprintf( self::FILE_TEMPLATE, $category, var_export( $encoded, true ) );
	}

	/**
	 * Checks one file.
	 *
	 * @param string $file Path of the file.
	 * @return array{problems: array<int, string>, ids: array<string, string>} Problems and the ids by location.
	 */
	private static function inspect( string $file ): array {
		$name     = basename( $file );
		$problems = array();
		$ids      = array();

		try {
			$entries = self::load( $file );
		} catch ( InvalidArgumentException $exception ) {
			return array(
				'problems' => array( $exception->getMessage() ),
				'ids'      => array(),
			);
		}

		foreach ( $entries as $index => $entry ) {
			$where = $name . '#' . $index;

			if ( ! is_array( $entry ) ) {
				$problems[] = $where . ': entry is not an array';
				continue;
			}

			if ( isset( $entry['pattern'] ) || isset( $entry['description'] ) ) {
				$problems[] = $where . ": plain 'pattern' or 'description' literal, ship p64 and d64 only";
				continue;
			}

			if ( empty( $entry['id'] ) || ! is_string( $entry['id'] ) ) {
				$problems[] = $where . ': missing id';
			} else {
				$ids[ $where ] = $entry['id'];
			}
			if ( ! in_array( $entry['severity'] ?? null, self::SEVERITIES, true ) ) {
				$problems[] = $where . ': severity must be one of ' . implode( ', ', self::SEVERITIES );
			}
			if ( empty( $entry['category'] ) || ! is_string( $entry['category'] ) ) {
				$problems[] = $where . ': missing category';
			}

			self::decodeField( $entry, 'd64', $where, $problems );
			$pattern = self::decodeField( $entry, 'p64', $where, $problems );
			if ( null !== $pattern ) {
				$problems = array_merge( $problems, self::patternProblems( $pattern, $where ) );
			}
		}

		return array(
			'problems' => $problems,
			'ids'      => $ids,
		);
	}

	/**
	 * Decodes one base64 field of an entry, reporting a missing or invalid value.
	 *
	 * @param array<string, mixed> $entry    Entry.
	 * @param string               $key      Field name (p64 or d64).
	 * @param string               $where    Location for the message.
	 * @param array<int, string>   $problems Problem list to append to.
	 * @return string|null Decoded value, null when it is missing or invalid.
	 */
	private static function decodeField( array $entry, string $key, string $where, array &$problems ): ?string {
		$decoded = isset( $entry[ $key ] ) && is_string( $entry[ $key ] ) ? base64_decode( $entry[ $key ], true ) : false;
		if ( false === $decoded || '' === $decoded ) {
			$problems[] = $where . ': ' . $key . ' is missing or not valid base64';
			return null;
		}

		return $decoded;
	}

	/**
	 * Checks a decoded regex body the way the engine uses it: wrapped in `/.../i`.
	 *
	 * @param string $pattern Regex body.
	 * @param string $where   Location for the messages.
	 * @return array<int, string>
	 */
	private static function patternProblems( string $pattern, string $where ): array {
		$problems = array();

		foreach ( self::LOOKAROUNDS as $lookaround ) {
			if ( false !== strpos( $pattern, $lookaround ) ) {
				$problems[] = $where . ': lookaround ' . $lookaround . ' belongs to the feed, not to the bundled set';
				break;
			}
		}

		if ( false !== strpos( (string) preg_replace( '/\\\\./s', '', $pattern ), '/' ) ) {
			$problems[] = $where . ': pattern has an unescaped / that ends the /.../i wrapper';
		} elseif ( false === @preg_match( '/' . $pattern . '/i', '' ) ) {
			$problems[] = $where . ': pattern does not compile';
		}

		return $problems;
	}

	/**
	 * Includes a signature file and returns its array.
	 *
	 * @param string $file Path of the file.
	 * @return array<int|string, mixed>
	 * @throws RuntimeException         When ABSPATH is not defined, the include would end the process at the file guard.
	 * @throws InvalidArgumentException When the file is missing or does not return an array.
	 */
	private static function load( string $file ): array {
		if ( ! defined( 'ABSPATH' ) ) {
			throw new RuntimeException( 'Define ABSPATH before loading signature files.' );
		}
		if ( ! is_file( $file ) ) {
			throw new InvalidArgumentException( 'file not found: ' . $file );
		}

		$entries = include $file;
		if ( ! is_array( $entries ) ) {
			throw new InvalidArgumentException( 'file does not return an array: ' . $file );
		}

		return $entries;
	}

	/**
	 * Renames and converts the base64 fields of every entry in place.
	 *
	 * @param array<int|string, mixed> $entries Entries.
	 * @param array<string, string>    $map     Source field => target field.
	 * @param bool                     $decode  True to base64 decode the fields, false to encode them.
	 * @return array<int, array<string, mixed>>
	 * @throws InvalidArgumentException When a field cannot be decoded.
	 */
	private static function convert( array $entries, array $map, bool $decode ): array {
		$out = array();
		foreach ( $entries as $index => $entry ) {
			if ( ! is_array( $entry ) ) {
				throw new InvalidArgumentException( 'entry ' . $index . ' is not an array' );
			}

			$converted = array();
			foreach ( $entry as $key => $value ) {
				if ( ! isset( $map[ $key ] ) ) {
					$converted[ $key ] = $value;
					continue;
				}

				$new = $decode ? base64_decode( (string) $value, true ) : base64_encode( (string) $value );
				if ( false === $new ) {
					throw new InvalidArgumentException( 'entry ' . $index . ': ' . $key . ' is not valid base64' );
				}
				$converted[ $map[ $key ] ] = $new;
			}
			$out[] = $converted;
		}

		return $out;
	}
}
