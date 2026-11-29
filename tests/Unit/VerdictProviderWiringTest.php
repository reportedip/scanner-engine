<?php
/**
 * Tests for the way verdicts reach the whitelist managers.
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

use Brain\Monkey\Functions;
use ReportedIP\Scanner\Engine\Database\DatabaseScanner;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\ScanState;
use ReportedIP\Scanner\Engine\Tests\Support\FakeVerdictProvider;
use ReportedIP\Scanner\Engine\Tests\TestCase;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * The host hands one provider to the scan controller and one call to the database scanner.
 */
final class VerdictProviderWiringTest extends TestCase {

	private const HASH = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
	private const FP   = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

	/**
	 * Provider that knows one malware hash, one malware fingerprint and their customer notes.
	 *
	 * @return FakeVerdictProvider
	 */
	private function provider(): FakeVerdictProvider {
		return new FakeVerdictProvider(
			array(
				self::HASH => 'rejected',
				self::FP   => 'rejected',
			),
			array(
				self::HASH => array(
					'customer_note' => 'Known web shell.',
					'source'        => 'review',
				),
				self::FP   => array(
					'customer_note' => 'Injected script.',
					'source'        => 'review',
				),
			)
		);
	}

	/**
	 * Without a provider nothing is known; with one, malware and its note reach the scanner.
	 *
	 * @return void
	 */
	public function test_whitelist_manager_asks_the_provider(): void {
		$manager = new WhitelistManager();

		self::assertFalse( $manager->is_known_malware_hash( self::HASH ) );
		self::assertSame( '', $manager->get_feed_malware_info( self::HASH )['customer_note'] );

		$manager->set_verdict_cache( $this->provider() );

		self::assertTrue( $manager->is_known_malware_hash( strtoupper( self::HASH ) ) );
		self::assertFalse( $manager->is_feed_approved_hash( self::HASH ) );
		self::assertSame(
			array(
				'reason'        => '',
				'customer_note' => 'Known web shell.',
				'source'        => 'review',
			),
			$manager->get_feed_malware_info( self::HASH )
		);
	}

	/**
	 * The scan controller forwards its provider to the whitelist manager it is given.
	 *
	 * @return void
	 */
	public function test_scan_controller_forwards_the_provider(): void {
		$provider = $this->provider();
		$manager  = new WhitelistManager();

		new ScanController( new \stdClass(), new \stdClass(), $manager, $this->createMock( ScanState::class ), null, null, $provider );

		self::assertSame( $provider, $manager->verdict_cache() );
	}

	/**
	 * The database scanner hands the provider to its database whitelist manager.
	 *
	 * @return void
	 */
	public function test_database_scanner_forwards_the_provider(): void {
		Functions\when( 'wp_generate_password' )->justReturn( 'abcd1234' );
		Functions\when( 'get_option' )->justReturn( array() );

		$scanner = new DatabaseScanner();
		$scanner->setVerdictProvider( $this->provider() );
		$manager = $scanner->get_whitelist_manager();

		self::assertTrue( $manager->isKnownMalwareContentFingerprint( self::FP ) );
		self::assertSame( 'Injected script.', $manager->getMalwareContentFingerprintInfo( self::FP )['customer_note'] );
	}
}
