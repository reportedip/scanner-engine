<?php
/**
 * Guarded storage format for the scanner runtime data (states, scan reports, ledger).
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
 * Encodes and decodes the guarded storage format and derives the file name. Older formats (plaintext guarded up to
 * 6.5.20, unguarded .json) are still accepted when reading, so an update loses no existing data.
 *
 * The data lives in a file with a .php extension that starts with an exit guard. Since format v3 the payload behind the
 * guard is base64 encoded (optionally deflate compressed).
 *
 * Guard background: protection through .htaccess only works on Apache. nginx hosts ignore the file silently, which was
 * observed live on a production host where scan reports including code excerpts of the findings were retrievable by URL.
 * When a guarded file is requested through the web server, PHP executes it and stops at the first statement, so the
 * payload never reaches the response.
 *
 * Encoding background (v3): the payload holds malware signatures (regexes with eval/base64_decode/webshell names) and
 * raw code excerpts of the findings. As plaintext JSON, external hoster virus scanners (ClamAV, ImunifyAV, Linux Malware
 * Detect) flagged these files and sometimes blocked the customer site. Since v3 only a base64 block without usable
 * signature tokens stands behind the guard. Decoding happens exclusively in this class: the stored file contains NO
 * base64_decode()/gzinflate() calls that would trigger an obfuscation heuristic themselves.
 */
final class GuardedJson {

	/**
	 * Guard prefix. The PHP block is closed on purpose: if the file stayed in PHP mode, the parser would read the following
	 * data as source code and abort with a parse error instead of exiting silently. This way the payload is plain inline
	 * HTML behind an exit.
	 *
	 * The 404 status makes a request indistinguishable from a missing file: an empty 200 response would confirm that a
	 * report exists for exactly this scan ID.
	 *
	 * Byte identical to all earlier versions: the nginx direct access protection and the strncmp checks in the migrator
	 * depend on it.
	 */
	public const GUARD = "<?php if (!headers_sent()) { http_response_code(404); } exit; ?>\n";

	/**
	 * Common prefix of both v3 markers. It starts with '#', which can never open a valid JSON document, so the new format is
	 * clearly distinguishable from plaintext guarded JSON and bare legacy JSON.
	 */
	private const MARKER_PREFIX = '#cl-store:';

	/**
	 * Marker for base64(gzdeflate(json)). Default when zlib is available.
	 */
	private const MARKER_DEFLATE = '#cl-store:v3:z';

	/**
	 * Marker for base64(json) without compression, the fallback when zlib is missing.
	 */
	private const MARKER_PLAIN = '#cl-store:v3:b';

	/**
	 * JSON flags of the store. The substitute flag is mandatory: finding excerpts can contain binary bytes and without the
	 * flag the encoding fails silently (cause of the scan stall, see version 6.5.7). PRETTY_PRINT is dropped since v3: the
	 * file is never read raw, and compact JSON compresses better.
	 */
	private const JSON_FLAGS = JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;

	/**
	 * Derives the guarded file name from a legacy name.
	 *
	 * @param string $filename File name, usually with a .json extension.
	 * @return string File name with a .php extension (already guarded names stay the same).
	 */
	public static function guardedName( string $filename ): string {
		if ( substr( $filename, -4 ) === '.php' ) {
			return $filename;
		}

		if ( substr( $filename, -5 ) === '.json' ) {
			return substr( $filename, 0, -5 ) . '.php';
		}

		return $filename . '.php';
	}

	/**
	 * Encodes data into the guarded, encoded format (v3).
	 *
	 * Layout: guard, marker line, then base64 in 76 character lines. The line breaks (chunk_split) avoid the "one giant
	 * base64 line" heuristics of LMD/ImunifyAV; base64_decode() in strict mode skips whitespace, so the breaks are harmless
	 * when reading.
	 *
	 * @param array<string, mixed>|array<int, mixed> $data Data to store.
	 * @return string|null File content, or null when the encoding failed.
	 */
	public static function encode( array $data ): ?string {
		$json = json_encode( $data, self::JSON_FLAGS );
		if ( $json === false ) {
			return null;
		}

		if ( function_exists( 'gzdeflate' ) ) {
			$bin = @gzdeflate( $json, 6 );
			if ( $bin !== false ) {
				return self::GUARD . self::MARKER_DEFLATE . "\n"
					. chunk_split( base64_encode( $bin ), 76, "\n" );
			}
		}

		return self::GUARD . self::MARKER_PLAIN . "\n"
			. chunk_split( base64_encode( $json ), 76, "\n" );
	}

	/**
	 * Decodes file content and recognizes all three formats:
	 *   1. v3 encoded (guard + marker line + base64)
	 *   2. plaintext guarded (guard + JSON, up to 6.5.20)
	 *   3. bare legacy JSON (no guard, very old .json stores)
	 *
	 * @param string $raw Raw file content.
	 * @return array<string, mixed>|null Data, or null for broken content.
	 */
	public static function decode( string $raw ): ?array {
		$payload = self::stripGuard( $raw );
		if ( $payload === '' ) {
			/**
			 * A var_export legacy store (PHP block without closing tag) ends up here; only this triggers the migration path in the
			 * GuardedArrayStore.
			 */
			return null;
		}

		if ( strncmp( $payload, self::MARKER_PREFIX, strlen( self::MARKER_PREFIX ) ) === 0 ) {
			$json = self::decodeV3( $payload );
			if ( $json === null ) {
				return null;
			}
		} else {
			/** Plaintext guarded JSON and bare JSON. */
			$json = $payload;
		}

		$data = json_decode( $json, true );
		if ( json_last_error() !== JSON_ERROR_NONE || ! is_array( $data ) ) {
			/** A broken store must not cause a fatal error: the caller treats null as "no data". */
			return null;
		}

		return $data;
	}

	/**
	 * Resolves the v3 payload (marker line + base64) into the raw JSON string.
	 *
	 * @param string $payload Content behind the guard, starts with the marker.
	 * @return string|null JSON string, or null for broken or unknown content.
	 */
	private static function decodeV3( string $payload ): ?string {
		$nl = strpos( $payload, "\n" );
		if ( $nl === false ) {
			return null;
		}

		$marker = substr( $payload, 0, $nl );
		$body   = base64_decode( substr( $payload, $nl + 1 ), true );
		if ( $body === false ) {
			return null;
		}

		if ( $marker === self::MARKER_DEFLATE ) {
			$body = @gzinflate( $body );
			if ( $body === false ) {
				return null;
			}
		} elseif ( $marker !== self::MARKER_PLAIN ) {
			/** Unknown (newer) format version: do not guess. */
			return null;
		}

		return $body;
	}

	/**
	 * Checks whether content already carries the guard.
	 *
	 * @param string $raw Raw file content.
	 * @return bool
	 */
	public static function isGuarded( string $raw ): bool {
		return strncmp( ltrim( $raw ), '<?php', 5 ) === 0;
	}

	/**
	 * Checks whether content already uses the encoded v3 format.
	 *
	 * The migrator uses it to tell v3 files (nothing to do) from plaintext guarded v2 files (must be re-encoded): both start
	 * with the identical guard, so a plain strncmp on the guard would wrongly skip v2.
	 *
	 * @param string $raw Raw file content.
	 * @return bool
	 */
	public static function isEncoded( string $raw ): bool {
		if ( ! self::isGuarded( $raw ) ) {
			return false;
		}

		return strncmp( self::stripGuard( $raw ), self::MARKER_PREFIX, strlen( self::MARKER_PREFIX ) ) === 0;
	}

	/**
	 * Removes the guard and returns the JSON part.
	 *
	 * @param string $raw Raw file content.
	 * @return string JSON part (empty when none was found).
	 */
	private static function stripGuard( string $raw ): string {
		if ( ! self::isGuarded( $raw ) ) {
			return trim( $raw );
		}

		$end = strpos( $raw, '?>' );
		if ( $end === false ) {
			return '';
		}

		return trim( substr( $raw, $end + 2 ) );
	}
}
