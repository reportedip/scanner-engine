<?php
/**
 * Keeps German out of the PHP sources of both packages.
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
 * No umlaut, eszett, em dash, en dash or ellipsis character in the sources of both packages, comments included.
 */
final class NoGermanSourceTest extends TestCase {

	private const PATTERN = '/[\x{e4}\x{f6}\x{fc}\x{c4}\x{d6}\x{dc}\x{df}\x{2014}\x{2013}\x{2026}]/u';

	/**
	 * German literals that stay as they are because they are part of the data sent to the review server: the context
	 * label of a post finding is shown to the reviewer there, and the server expects the German wording.
	 *
	 * @var array<int, string>
	 */
	private const ALLOWED_PAYLOAD_LITERALS = array(
		"', geändert '",
	);

	/**
	 * Neither code, string literals nor comments contain a German character or one of the banned dash characters.
	 *
	 * @return void
	 */
	public function test_source_has_no_german_characters(): void {
		$code     = array();
		$comments = array();
		$roots    = array( dirname( __DIR__, 2 ) . '/src' );
		$cloud    = dirname( __DIR__, 3 ) . '/scanner-cloud/src';
		if ( is_dir( $cloud ) ) {
			$roots[] = $cloud;
		}

		foreach ( $roots as $root ) {
			$this->scan( $root, $code, $comments );
		}

		self::assertSame( array(), $code, "German characters in code or strings:\n" . implode( "\n", $code ) );
		self::assertSame( array(), $comments, "German characters in comments:\n" . implode( "\n", $comments ) );
	}

	/**
	 * Collects the hits of one source root.
	 *
	 * @param string             $root     Source root.
	 * @param array<int, string> $code     Hits in code and strings, by reference.
	 * @param array<int, string> $comments Hits in comments, by reference.
	 * @return void
	 */
	private function scan( string $root, array &$code, array &$comments ): void {
		$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, RecursiveDirectoryIterator::SKIP_DOTS ) );
		foreach ( $iterator as $file ) {
			if ( 'php' !== $file->getExtension() ) {
				continue;
			}

			$relative = basename( dirname( $root ) ) . '/' . substr( $file->getPathname(), strlen( $root ) + 1 );
			$line     = 1;
			foreach ( token_get_all( (string) file_get_contents( $file->getPathname() ) ) as $token ) {
				$text = is_array( $token ) ? $token[1] : $token;
				if ( 1 === preg_match( self::PATTERN, $text ) && ! in_array( $text, self::ALLOWED_PAYLOAD_LITERALS, true ) ) {
					$is_comment = is_array( $token ) && in_array( $token[0], array( T_COMMENT, T_DOC_COMMENT ), true );
					$hit        = $relative . ':' . $line;
					if ( $is_comment ) {
						$comments[] = $hit;
					} else {
						$code[] = $hit . ' ' . trim( substr( $text, 0, 80 ) );
					}
				}
				$line += substr_count( $text, "\n" );
			}
		}
	}
}
