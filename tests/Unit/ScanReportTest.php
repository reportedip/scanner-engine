<?php
/**
 * Tests for the scan report shared by the report command and the admin download.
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

use ReportedIP\Scanner\Engine\Reporting\ScanReport;
use ReportedIP\Scanner\Engine\ScanState;
use ReportedIP\Scanner\Engine\Tests\Support\FindingsCliTestCase;

/**
 * latest() collects the stored results that exist, render() turns them into one document.
 */
final class ScanReportTest extends FindingsCliTestCase {

	/**
	 * Only the scan kinds with a stored result are part of the report, keyed by kind.
	 *
	 * @return void
	 */
	public function test_latest_holds_the_kinds_with_a_result(): void {
		self::assertSame( array(), ScanReport::latest( $this->register() ) );

		$file = $this->fileResult( array() );
		self::assertSame( array( ScanState::KIND_FILE => $file ), ScanReport::latest( $this->register( $file ) ) );

		$db = $this->dbResult( array() );
		self::assertSame( array( ScanState::KIND_FILE, ScanState::KIND_DB ), array_keys( ScanReport::latest( $this->register( $file, $db ) ) ) );
	}

	/**
	 * HTML is one document with the file findings, JSON the results by kind, text the mail texts.
	 *
	 * @return void
	 */
	public function test_render_formats(): void {
		$controller = $this->register( $this->fileResult( array( $this->suspiciousFile( 'wp-content/plugins/demo/evil.php' ) ) ), $this->dbResult( array() ) );
		$results    = ScanReport::latest( $controller );

		$html = ScanReport::render( 'html', $results, null );
		self::assertStringStartsWith( '<!doctype html>', $html );
		self::assertStringContainsString( 'wp-content/plugins/demo/evil.php', $html );
		self::assertStringEndsWith( '</body></html>', $html );

		self::assertSame( array( ScanState::KIND_FILE, ScanState::KIND_DB ), array_keys( (array) json_decode( ScanReport::render( 'json', $results, null ), true ) ) );
		self::assertStringContainsString( 'wp-content/plugins/demo/evil.php', ScanReport::render( 'text', $results, null ) );
		self::assertSame( array( 'html', 'json', 'text' ), ScanReport::FORMATS );
	}

	/**
	 * The static report for a download carries no control that only works inside an admin page, and shows the grouped
	 * plugin findings open; the default report keeps its controls.
	 *
	 * @return void
	 */
	public function test_static_html_has_no_controls(): void {
		$controller = $this->register(
			$this->fileResult(
				array(
					$this->suspiciousFile( 'wp-content/uploads/evil.php' ),
					$this->suspiciousFile( 'wp-content/plugins/demo/a.php' ),
					$this->suspiciousFile( 'wp-content/plugins/demo/b.php', '', 'medium' ),
				)
			),
			$this->dbResult( array( $this->optionFinding() + array( 'option_value_preview' => '<script src=x></script>' ) ) )
		);
		$results = ScanReport::latest( $controller );

		$static = ScanReport::render( 'html', $results, null, true );
		self::assertStringContainsString( 'wp-content/uploads/evil.php', $static );
		self::assertStringContainsString( 'wp-content/plugins/demo/a.php', $static );
		self::assertStringContainsString( 'widget_text', $static );
		foreach ( array( '<button', '<input', 'display: none', 'Select all', 'Add selection to whitelist', 'Approve all', 'send to support' ) as $control ) {
			self::assertStringNotContainsString( $control, $static, $control );
		}

		$admin = ScanReport::render( 'html', $results, null );
		self::assertStringContainsString( 'Select all', $admin );
		self::assertStringContainsString( '<input type="checkbox"', $admin );
	}
}
