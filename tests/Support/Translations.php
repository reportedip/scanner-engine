<?php
/**
 * In-memory translation table behind the gettext stubs.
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
 * Empty by default, so the stubs return the English source text. A test can load a PO file to see a locale.
 */
final class Translations {

	/**
	 * Translated forms keyed by msgid.
	 *
	 * @var array<string, array<int, string>>
	 */
	private static array $forms = array();

	/**
	 * Loads every non-empty entry of a PO file.
	 *
	 * @param string $path PO file path.
	 * @return void
	 */
	public static function load( string $path ): void {
		foreach ( PoParser::parse( $path ) as $entry ) {
			self::$forms[ $entry['msgid'] ] = $entry['msgstr'];
		}
	}

	/**
	 * Forgets the loaded catalog.
	 *
	 * @return void
	 */
	public static function reset(): void {
		self::$forms = array();
	}

	/**
	 * Translates a singular string.
	 *
	 * @param string $text Source text.
	 * @return string
	 */
	public static function translate( string $text ): string {
		$form = self::$forms[ $text ][0] ?? '';

		return '' !== $form ? $form : $text;
	}

	/**
	 * Picks the singular or plural form, using the two-form rule of English and German.
	 *
	 * @param string $single Singular source text.
	 * @param string $plural Plural source text.
	 * @param int    $number Count.
	 * @return string
	 */
	public static function plural( string $single, string $plural, int $number ): string {
		$index = 1 === $number ? 0 : 1;
		$form  = self::$forms[ $single ][ $index ] ?? '';

		if ( '' !== $form ) {
			return $form;
		}

		return 0 === $index ? $single : $plural;
	}
}
