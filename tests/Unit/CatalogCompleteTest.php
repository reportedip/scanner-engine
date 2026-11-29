<?php
/**
 * Checks the seven shipped catalogs against the extracted template.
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
use ReportedIP\Scanner\Engine\Tests\Support\PoParser;

/**
 * Every string of the template needs a translation in every shipped locale, and the compiled files must be fresh.
 */
final class CatalogCompleteTest extends TestCase {

	/**
	 * Seconds a compiled file may be older than the PO file. A fresh checkout writes files in any order.
	 */
	private const CHECKOUT_TOLERANCE = 5;

	/**
	 * Locales the engine ships, the same set as the free plugin (tools/glotpress/glotpress.py, LOCALES).
	 */
	private const LOCALES = array( 'de_DE', 'de_DE_formal', 'de_AT', 'de_CH', 'de_CH_informal', 'fr_FR', 'es_ES' );

	/**
	 * Absolute path of a file in the languages folder.
	 *
	 * @param string $name File name.
	 * @return string
	 */
	private function languages( string $name ): string {
		return dirname( __DIR__, 2 ) . '/languages/' . $name;
	}

	/**
	 * One data set per shipped locale.
	 *
	 * @return array<string, array{0: string}>
	 */
	public function locales(): array {
		$sets = array();
		foreach ( self::LOCALES as $locale ) {
			$sets[ $locale ] = array( $locale );
		}

		return $sets;
	}

	/**
	 * Every msgid of the POT has a non-empty msgstr in the PO file, one per plural form (all shipped locales have two).
	 *
	 * @dataProvider locales
	 * @param string $locale Locale.
	 * @return void
	 */
	public function test_every_template_string_is_translated( string $locale ): void {
		self::assertFileExists( $this->languages( 'reportedip-malware-scanner.pot' ) );
		self::assertFileExists( $this->languages( 'reportedip-malware-scanner-' . $locale . '.po' ) );

		$template = PoParser::parse( $this->languages( 'reportedip-malware-scanner.pot' ) );
		$catalog  = array();
		foreach ( PoParser::parse( $this->languages( 'reportedip-malware-scanner-' . $locale . '.po' ) ) as $entry ) {
			$catalog[ $entry['msgid'] ] = $entry;
		}

		self::assertNotEmpty( $template );

		$missing = array();
		foreach ( $template as $entry ) {
			$forms = null === $entry['plural'] ? 1 : 2;
			$found = $catalog[ $entry['msgid'] ]['msgstr'] ?? array();
			for ( $form = 0; $form < $forms; ++$form ) {
				if ( '' === trim( $found[ $form ] ?? '' ) ) {
					$missing[] = $entry['msgid'] . ( $forms > 1 ? ' [' . $form . ']' : '' );
				}
			}
		}

		self::assertSame( array(), $missing, $locale . " untranslated:\n" . implode( "\n", $missing ) );
	}

	/**
	 * The PO file holds no string that the template does not know, so renamed source strings do not linger.
	 *
	 * @dataProvider locales
	 * @param string $locale Locale.
	 * @return void
	 */
	public function test_catalog_has_no_orphaned_strings( string $locale ): void {
		$template = array();
		foreach ( PoParser::parse( $this->languages( 'reportedip-malware-scanner.pot' ) ) as $entry ) {
			$template[ $entry['msgid'] ] = true;
		}

		$orphans = array();
		foreach ( PoParser::parse( $this->languages( 'reportedip-malware-scanner-' . $locale . '.po' ) ) as $entry ) {
			if ( ! isset( $template[ $entry['msgid'] ] ) ) {
				$orphans[] = $entry['msgid'];
			}
		}

		self::assertSame( array(), $orphans, "Strings missing in the POT:\n" . implode( "\n", $orphans ) );
	}

	/**
	 * The MO and the PHP translation file are not older than the PO file.
	 *
	 * @dataProvider locales
	 * @param string $locale Locale.
	 * @return void
	 */
	public function test_compiled_catalogs_are_not_older_than_the_po_file( string $locale ): void {
		$po = $this->languages( 'reportedip-malware-scanner-' . $locale . '.po' );
		self::assertFileExists( $po );

		foreach ( array( 'reportedip-malware-scanner-' . $locale . '.mo', 'reportedip-malware-scanner-' . $locale . '.l10n.php' ) as $compiled ) {
			self::assertFileExists( $this->languages( $compiled ) );
			self::assertGreaterThanOrEqual(
				(int) filemtime( $po ),
				(int) filemtime( $this->languages( $compiled ) ) + self::CHECKOUT_TOLERANCE,
				$compiled . ' is older than the PO file. Run composer i18n:build.'
			);
		}
	}
}
