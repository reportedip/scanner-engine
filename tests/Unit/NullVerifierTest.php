<?php
/**
 * Tests for the verifier that runs when the host provides none.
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

use Mockery;
use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;
use ReportedIP\Scanner\Engine\Reporting\NotificationManager;
use ReportedIP\Scanner\Engine\Reporting\ReportGenerator;
use ReportedIP\Scanner\Engine\ScanState;
use ReportedIP\Scanner\Engine\ScanStatusEvaluator;
use ReportedIP\Scanner\Engine\Tests\TestCase;
use ReportedIP\Scanner\Engine\Verification\NullVerifier;

/**
 * Without a verifier every scan may start, signature hits high or critical are judged alone and the rest stays unverified.
 */
final class NullVerifierTest extends TestCase {

	/**
	 * Two findings without a verdict.
	 *
	 * @return array<string, mixed>
	 */
	private function fileState(): array {
		return array(
			'kind'             => ScanState::KIND_FILE,
			'scan_id'          => 'scan_null',
			'suspicious_files' => array(
				array(
					'file'    => 'wp-content/uploads/a.php',
					'hash'    => str_repeat( 'a', 32 ),
					'matches' => array(
						array(
							'type'     => 'php_eval',
							'severity' => 'high',
						),
					),
				),
				array(
					'file'    => 'wp-content/uploads/b.php',
					'hash'    => str_repeat( 'b', 32 ),
					'matches' => array(
						array(
							'type'     => 'php_eval',
							'severity' => 'critical',
						),
					),
				),
			),
		);
	}

	/**
	 * The null verifier never blocks a scan.
	 *
	 * @return void
	 */
	public function test_ready(): void {
		$verifier = new NullVerifier();

		self::assertTrue( $verifier->isReady() );
		self::assertSame( '', $verifier->readinessMessage() );
	}

	/**
	 * A real signature hit of severity high or critical is judged by the signature alone and marked unknown.
	 *
	 * @return void
	 */
	public function test_signature_hits_high_or_critical_become_unknown(): void {
		$state  = $this->fileState();
		$result = ( new NullVerifier() )->verifyFileFindings( $state );

		self::assertSame( 'unknown', $result['suspicious_files'][0]['verify_status'] );
		self::assertSame( 'unknown', $result['suspicious_files'][1]['verify_status'] );
		self::assertTrue( ScanStatusEvaluator::isConfirmedFile( $result['suspicious_files'][1] ) );

		unset( $result['suspicious_files'][0]['verify_status'], $result['suspicious_files'][1]['verify_status'] );
		self::assertSame( $state, $result );
	}

	/**
	 * Heuristic hits, medium signatures and a status set before stay as they are or become unverified.
	 *
	 * @return void
	 */
	public function test_heuristic_only_findings_stay_unverified(): void {
		$state = array(
			'kind'             => ScanState::KIND_FILE,
			'suspicious_files' => array(
				array(
					'file'    => 'wp-content/uploads/heuristic.php',
					'matches' => array(
						array(
							'type'     => 'php_in_uploads',
							'severity' => 'critical',
						),
						array(
							'type'     => 'long_line_obfuscation',
							'severity' => 'high',
						),
					),
				),
				array(
					'file'    => 'wp-content/plugins/demo/medium.php',
					'matches' => array(
						array(
							'type'     => 'php_eval',
							'severity' => 'medium',
						),
					),
				),
				array(
					'file'          => 'wp-content/plugins/demo/pending.php',
					'verify_status' => 'unverified',
					'verify_reason' => 'checksums_pending',
					'matches'       => array(
						array(
							'type'     => 'php_eval',
							'severity' => 'critical',
						),
					),
				),
			),
		);

		$files = ( new NullVerifier() )->verifyFileFindings( $state )['suspicious_files'];

		self::assertSame( 'unverified', $files[0]['verify_status'] );
		self::assertSame( 'unverified', $files[1]['verify_status'] );
		self::assertSame( 'unverified', $files[2]['verify_status'] );
		self::assertFalse( ScanStatusEvaluator::isConfirmedFile( $files[0] ) );
		self::assertFalse( ScanStatusEvaluator::isConfirmedFile( $files[2] ) );
	}

	/**
	 * Database findings follow the rule of the file findings: a pattern hit with high or critical severity becomes
	 * unknown, counts as confirmed and so reaches the alert mail; a medium hit and the heuristic recent_admin stay
	 * unverified. The free scanner promises alert mails for serious findings, and the maintenance plugin mails
	 * database findings too.
	 *
	 * @return void
	 */
	public function test_db_findings_high_or_critical_become_unknown(): void {
		$state = array(
			'kind'       => ScanState::KIND_DB,
			'categories' => array(
				'posts'   => array(
					array(
						'type'     => 'post_injection',
						'severity' => 'critical',
					),
					array(
						'type'     => 'post_injection',
						'severity' => 'medium',
					),
				),
				'users'   => array(
					array(
						'type'     => 'recent_admin',
						'severity' => 'high',
					),
				),
				'options' => array(),
			),
		);

		$result = ( new NullVerifier() )->verifyDbFindings( $state );

		self::assertSame( 'unknown', $result['categories']['posts'][0]['verify_status'] );
		self::assertTrue( ScanStatusEvaluator::isConfirmedDbFinding( $result['categories']['posts'][0] ) );
		self::assertSame( 'unverified', $result['categories']['posts'][1]['verify_status'] );
		self::assertSame( 'unverified', $result['categories']['users'][0]['verify_status'] );
		self::assertFalse( ScanStatusEvaluator::isConfirmedDbFinding( $result['categories']['users'][0] ) );
		self::assertSame( array(), $result['categories']['options'] );
	}

	/**
	 * A new database finding that the null verifier marked unknown is actionable, so the alert mail goes out.
	 *
	 * @return void
	 */
	public function test_unknown_db_finding_is_actionable(): void {
		$manager = new NotificationManager(
			Mockery::mock( FindingsLedger::class ),
			Mockery::mock( ReportGenerator::class )
		);
		$method  = new \ReflectionMethod( NotificationManager::class, 'actionableNewEntries' );

		$actionable = $method->invoke(
			$manager,
			array(
				'new' => array(
					array(
						'key'           => 'db:post_1',
						'kind'          => FindingsLedger::KIND_DB,
						'severity'      => 'critical',
						'status'        => FindingsLedger::STATUS_OPEN,
						'verify_status' => 'unknown',
					),
				),
			)
		);

		self::assertCount( 1, $actionable );
	}

	/**
	 * A file the scan stopped on is high and marked unknown, so its new entry is actionable and gets the immediate mail;
	 * as a heuristic it never makes the scan infected, the status is warning.
	 *
	 * @return void
	 */
	public function test_a_skipped_file_is_mailed_but_not_confirmed(): void {
		$state  = array(
			'kind'             => ScanState::KIND_FILE,
			'suspicious_files' => array(
				array(
					'file'    => 'wp-content/uploads/stopper.php',
					'matches' => array(
						array(
							'type'     => 'scan_aborted',
							'severity' => 'high',
						),
					),
				),
			),
		);
		$result = ( new NullVerifier() )->verifyFileFindings( $state );

		self::assertSame( 'unknown', $result['suspicious_files'][0]['verify_status'] );
		self::assertFalse( ScanStatusEvaluator::isConfirmedFile( $result['suspicious_files'][0] ) );
		self::assertSame( 'warning', ScanStatusEvaluator::fileStatus( $result['suspicious_files'] ) );

		$manager = new NotificationManager( Mockery::mock( FindingsLedger::class ), Mockery::mock( ReportGenerator::class ) );
		$new     = array(
			array(
				'key'           => 'file:stopper',
				'kind'          => FindingsLedger::KIND_FILE,
				'severity'      => 'high',
				'status'        => FindingsLedger::STATUS_OPEN,
				'verify_status' => $result['suspicious_files'][0]['verify_status'],
			),
		);
		self::assertCount( 1, ( new \ReflectionMethod( NotificationManager::class, 'actionableNewEntries' ) )->invoke( $manager, array( 'new' => $new ) ) );
		self::assertTrue( ( new \ReflectionMethod( NotificationManager::class, 'hasHighOrCritical' ) )->invoke( $manager, $new ) );
	}

	/**
	 * A file wordpress.org could not vouch for in time is capped at medium, the scan_aborted marker never: no checksum
	 * clears a file the scan never read.
	 *
	 * @return void
	 */
	public function test_checksum_outage_never_caps_scan_aborted(): void {
		$state  = array(
			'kind'             => ScanState::KIND_FILE,
			'suspicious_files' => array(
				array(
					'file'          => 'wp-includes/known.php',
					'verify_reason' => 'checksums_unavailable',
					'matches'       => array(
						array(
							'type'     => 'php_obfuscate_eval_comment',
							'severity' => 'critical',
						),
					),
				),
				array(
					'file'          => 'wp-includes/died.php',
					'verify_reason' => 'checksums_unavailable',
					'matches'       => array(
						array(
							'type'     => 'scan_aborted',
							'severity' => 'high',
						),
					),
				),
			),
		);
		$result = ( new NullVerifier() )->verifyFileFindings( $state );

		self::assertSame( 'medium', $result['suspicious_files'][0]['matches'][0]['severity'] );
		self::assertSame( 'high', $result['suspicious_files'][1]['matches'][0]['severity'] );
	}

	/**
	 * The lookup step hands the state back untouched.
	 *
	 * @return void
	 */
	public function test_lookup_is_passthrough(): void {
		$state = $this->fileState();

		self::assertSame( $state, ( new NullVerifier() )->lookupVerdicts( $state ) );
	}

	/**
	 * An unverified finding never counts as confirmed, even with a critical signature hit.
	 *
	 * @return void
	 */
	public function test_unverified_never_counts_as_confirmed(): void {
		$file                  = $this->fileState()['suspicious_files'][1];
		$file['verify_status'] = ScanStatusEvaluator::VERIFY_UNVERIFIED;

		self::assertFalse( ScanStatusEvaluator::isConfirmedFile( $file ) );
		self::assertFalse(
			ScanStatusEvaluator::isConfirmedDbFinding(
				array(
					'type'          => 'post_injection',
					'severity'      => 'critical',
					'verify_status' => ScanStatusEvaluator::VERIFY_UNVERIFIED,
				)
			)
		);
	}

	/**
	 * Only the confirmed one of two new ledger entries triggers a mail.
	 *
	 * @return void
	 */
	public function test_unverified_finding_sends_no_mail(): void {
		$manager = new NotificationManager(
			Mockery::mock( FindingsLedger::class ),
			Mockery::mock( ReportGenerator::class )
		);
		$method  = new \ReflectionMethod( NotificationManager::class, 'actionableNewEntries' );

		$actionable = $method->invoke(
			$manager,
			array(
				'new' => array(
					array(
						'key'           => 'datei:evil.php',
						'status'        => FindingsLedger::STATUS_OPEN,
						'verify_status' => ScanStatusEvaluator::VERIFY_UNVERIFIED,
					),
					array(
						'key'           => 'datei:other.php',
						'status'        => FindingsLedger::STATUS_OPEN,
						'verify_status' => 'rejected',
					),
				),
			)
		);

		self::assertCount( 1, $actionable );
		self::assertSame( 'datei:other.php', $actionable[0]['key'] );
	}
}
