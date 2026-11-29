<?php
/**
 * Minimal PO and POT reader for the catalog tests.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Tests\Support
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Tests\Support;

/**
 * Reads msgid, msgid_plural and msgstr entries. Contexts and flags are not needed here.
 */
final class PoParser {

	/**
	 * Parses a PO or POT file without its header entry.
	 *
	 * @param string $path File path.
	 * @return array<int, array{msgid: string, plural: string|null, msgstr: array<int, string>}>
	 */
	public static function parse( string $path ): array {
		$entries = array();
		$current = null;
		$field   = '';

		foreach ( (array) file( $path, FILE_IGNORE_NEW_LINES ) as $raw ) {
			$line = trim( (string) $raw );

			if ( '' === $line || '#' === $line[0] ) {
				continue;
			}

			if ( '"' === $line[0] ) {
				self::append( $current, $field, $line );
				continue;
			}

			if ( 1 !== preg_match( '/^(msgid_plural|msgid|msgstr\[(\d+)\]|msgstr)\s+(".*")$/', $line, $parts ) ) {
				continue;
			}

			if ( 'msgid' === $parts[1] ) {
				if ( null !== $current ) {
					$entries[] = $current;
				}
				$current = array(
					'msgid'  => '',
					'plural' => null,
					'msgstr' => array(),
				);
			}

			if ( 'msgstr' === $parts[1] ) {
				$field = 'msgstr:0';
			} elseif ( '' !== $parts[2] ) {
				$field = 'msgstr:' . $parts[2];
			} else {
				$field = $parts[1];
			}
			self::append( $current, $field, $parts[3] );
		}

		if ( null !== $current ) {
			$entries[] = $current;
		}

		return array_values(
			array_filter(
				$entries,
				static function ( array $entry ): bool {
					return '' !== $entry['msgid'];
				}
			)
		);
	}

	/**
	 * Appends one quoted chunk to the field that is currently open.
	 *
	 * @param array<string, mixed>|null $current Entry being built.
	 * @param string                    $field   Field name, msgstr forms as msgstr:N.
	 * @param string                    $quoted  Quoted PO string.
	 * @return void
	 */
	private static function append( ?array &$current, string $field, string $quoted ): void {
		if ( null === $current ) {
			return;
		}

		$text = stripcslashes( substr( $quoted, 1, -1 ) );

		if ( 'msgid' === $field ) {
			$current['msgid'] .= $text;
		} elseif ( 'msgid_plural' === $field ) {
			$current['plural'] = ( $current['plural'] ?? '' ) . $text;
		} elseif ( 0 === strpos( $field, 'msgstr:' ) ) {
			$index                       = (int) substr( $field, 7 );
			$current['msgstr'][ $index ] = ( $current['msgstr'][ $index ] ?? '' ) . $text;
		}
	}
}
