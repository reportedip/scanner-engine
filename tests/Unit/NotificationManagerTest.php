<?php
/**
 * Tests for the NotificationManager (rule matrix of the escalation logic).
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
use ReportedIP\Scanner\Engine\Cli\Context;
use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;
use ReportedIP\Scanner\Engine\Reporting\NotificationManager;
use ReportedIP\Scanner\Engine\Reporting\ReportGenerator;
use ReportedIP\Scanner\Engine\Findings\FindingShape;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\ScanStatusEvaluator;
use ReportedIP\Scanner\Engine\Tests\Support\FakeHost;
use ReportedIP\Scanner\Engine\Tests\Support\Translations;
use ReportedIP\Scanner\Engine\Tests\TestCase;
use ReportedIP\Scanner\Engine\Verification\NullVerifier;
use Mockery;

/**
 * Tests for the NotificationManager (rule matrix of the escalation logic).
 *
 * Covers the priority mail, the immediate mail, dedup (no mail for known findings), the setting gate, recipients and
 * headers, and the assertions that real umlauts are present and no emojis appear.
 */
final class NotificationManagerTest extends TestCase {

	/**
	 * Recorded wp_mail calls: [to, subject, message, headers].
	 *
	 * @var array<int, array<int, mixed>>
	 */
	private $mails = array();

	/** @var FindingsLedger&Mockery\MockInterface */
	private $ledger;

	/** @var ReportGenerator&Mockery\MockInterface */
	private $reportGenerator;

	protected function setUp(): void {
		parent::setUp();
		$this->useGermanCatalog();
		$this->mails = array();

		Functions\when( 'home_url' )->justReturn( 'https://kunde.example' );
		Functions\when( 'get_site_url' )->justReturn( 'https://kunde.example' );
		Functions\when( 'get_bloginfo' )->justReturn( 'Kundensite' );
		Functions\when( 'wp_parse_url' )->alias(
			static function ( string $url, int $component = -1 ) {
				return parse_url( $url, $component );
			}
		);
		Functions\when( 'sanitize_email' )->returnArg();
		Functions\when( 'is_email' )->alias(
			static function ( string $email ) {
				return filter_var( $email, FILTER_VALIDATE_EMAIL ) !== false ? $email : false;
			}
		);

		$this->ledger          = Mockery::mock( FindingsLedger::class );
		$this->reportGenerator = Mockery::mock( ReportGenerator::class );
		$this->reportGenerator->shouldReceive( 'generate_email_report' )
			->andReturn( "=== CMS ADMINS Sicherheitsbericht ===\nBericht über verdächtige Dateien\n" )
			->byDefault();
		$this->reportGenerator->shouldReceive( 'generate_database_email_report' )
			->andReturn( "=== CMS ADMINS Datenbank-Sicherheitsbericht ===\nBericht über auffällige Inhalte\n" )
			->byDefault();
	}

	private function manager(): NotificationManager {
		return new NotificationManager( $this->ledger, $this->reportGenerator );
	}

	/**
	 * Stubs wp_mail as a recorder that logs every call.
	 */
	private function recordMails(): void {
		$mails = &$this->mails;
		Functions\when( 'wp_mail' )->alias(
			static function ( $to, $subject, $message, $headers = array() ) use ( &$mails ): bool {
				$mails[] = array( $to, $subject, $message, $headers );
				return true;
			}
		);
	}

	/**
	 * @param array<string, mixed> $overrides
	 * @return array<string, mixed>
	 */
	private function newEntry( array $overrides = array() ): array {
		return array_merge(
			array(
				'fingerprint'         => 'file:' . md5( uniqid( '', true ) ),
				'kind'                => 'file',
				'severity'            => 'high',
				'path_or_identifiers' => array( 'wp-content/plugins/x/evil.php' ),
				'first_seen'          => time(),
				'last_seen'           => time(),
				'notified_at'         => 0,
				'status'              => 'open',
				'verify_status'       => 'unknown',
				'confirmed'           => false,
			),
			$overrides
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	private function settings(): array {
		return array(
			'auto_email'         => '1',
			'notification_email' => 'kunde@example.test',
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	private function scanResult(): array {
		return array(
			'scan_id'          => 'scan-1',
			'status'           => 'infected',
			'suspicious_files' => array(
				array(
					'file'    => 'wp-content/plugins/x/evil.php',
					'matches' => array(),
				),
			),
		);
	}

	/**
	 * New critical finding produces a priority mail.
	 *
	 * @return void
	 */
	public function test_new_critical_finding_produces_a_priority_mail(): void {
		$this->recordMails();
		/** Only CONFIRMED critical findings escalate to the priority mail, the attack wording needs a malware verdict. */
		$entry = $this->newEntry(
			array(
				'severity'      => 'critical',
				'confirmed'     => true,
				'verify_status' => 'rejected',
			)
		);
		$this->ledger->shouldReceive( 'markNotified' )
			->once()
			->with( array( $entry['fingerprint'] ) );

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array( $entry ),
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertSame( 'priority', $result['mail'] );
		self::assertContains( 'new_critical', $result['reasons'] );

		self::assertCount( 2, $this->mails );
		[, $subject, $body] = $this->mails[0];
		self::assertSame( '[kunde.example] Malware Scanner: bestätigter Fund in 1 Datei', $subject );

		self::assertStringContainsString( 'Der letzte Scan von kunde.example hat 1 neuen Fund ergeben.', $body );
		self::assertStringContainsString( "Wie sicher:\n  - Bestätigt: 1.", $body );
		self::assertStringContainsString( '1. Prüfen Sie die Funde im Dashboard von Test Brand.', $body );
		self::assertStringContainsString( '2. Machen Sie vor jeder Änderung ein Backup', $body );
		self::assertStringContainsString( '3. Bereinigen Sie die bestätigten Funde', $body );
		self::assertStringContainsString( '4. Ändern Sie danach die Passwörter', $body );

		self::assertStringContainsString( 'Sicherheitsbericht', $body );
		self::assertStringContainsString( 'Neue Funde seit der letzten Prüfung:', $body );
	}

	/**
	 * A critical signature hit without a malware verdict keeps its escalation level but reads as a review request: no
	 * attack, no team, no reply, no passwords. The way to the findings names the host brand and its WP-CLI prefix. Only a
	 * verdict of the central service brings the steps for confirmed findings, and never alarm words or capitals.
	 *
	 * @return void
	 */
	public function test_attack_wording_needs_a_malware_verdict_and_nobody_promises_a_team(): void {
		Context::configure( 'scanner-test', static fn() => null );
		$this->recordMails();
		$this->ledger->shouldReceive( 'markNotified' )->twice();

		foreach ( array( 'unknown', 'rejected' ) as $verify ) {
			$result = $this->manager()->dispatch(
				$this->scanResult(),
				array(
					'new'      => array(
						$this->newEntry(
							array(
								'severity'      => 'critical',
								'confirmed'     => true,
								'verify_status' => $verify,
							)
						),
					),
					'known'    => 0,
					'resolved' => 0,
				),
				'file',
				$this->settings()
			);
			self::assertSame( 'priority', $result['mail'], $verify );
		}
		Context::reset();

		[, $signatureSubject, $signatureBody] = $this->mails[0];
		[, $verdictSubject, $verdictBody]     = $this->mails[2];

		self::assertSame( '[kunde.example] Malware Scanner: 1 Datei zu prüfen', $signatureSubject );
		self::assertStringContainsString( 'Unbestätigt: 1.', $signatureBody );
		self::assertStringNotContainsString( 'Passwörter', $signatureBody );
		self::assertStringContainsString( '1. Prüfen Sie die Funde im Dashboard von Test Brand oder mit `wp scanner-test findings list`.', $signatureBody );

		self::assertSame( '[kunde.example] Malware Scanner: bestätigter Fund in 1 Datei', $verdictSubject );
		self::assertStringContainsString( 'Ändern Sie danach die Passwörter', $verdictBody );
		foreach ( array( $signatureSubject, $verdictSubject, $signatureBody, $verdictBody ) as $text ) {
			foreach ( array( 'Angriff', 'DRINGEND', 'Team', 'Antworten Sie', 'Rücksprache', '!', 'Sicherheitswarnung' ) as $word ) {
				self::assertStringNotContainsString( $word, $text );
			}
			self::assertSame( 0, preg_match( '/\b[A-ZÄÖÜ]{4,}\b/u', (string) strstr( $text . '=====', '=====', true ) ), 'no words in capitals before the report' );
		}
	}

	/**
	 * Malware the feed confirmed stays reportable when the verification round trip failed afterwards (unverified): the
	 * verdict is already there, and the mail names the confirmed finding.
	 *
	 * @return void
	 */
	public function test_feed_confirmed_malware_is_mailed_although_unverified(): void {
		$this->recordMails();
		$this->ledger->shouldReceive( 'markNotified' )->once();

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array(
					$this->newEntry(
						array(
							'severity'       => 'critical',
							'verify_status'  => 'unverified',
							'feed_confirmed' => true,
						)
					),
					$this->newEntry(
						array(
							'severity'            => 'critical',
							'verify_status'       => 'unverified',
							'path_or_identifiers' => array( 'wp-content/plugins/y/unchecked.php' ),
						)
					),
				),
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertSame( 'immediate', $result['mail'] );
		[, $subject, $body ] = $this->mails[0];
		self::assertSame( '[kunde.example] Malware Scanner: bestätigter Fund in 1 Datei', $subject );
		self::assertStringContainsString( 'wp-content/plugins/x/evil.php', $body );
		self::assertStringNotContainsString( 'unchecked.php', $body, 'an unverified finding without a verdict stays out' );
	}

	/**
	 * A plugin update replaces many files at once. If each of them brushes a heuristic, dozens of new findings appear in ONE
	 * directory. That is no attack and must not trigger a priority mail.
	 */
	public function test_many_medium_findings_from_one_plugin_do_not_escalate(): void {
		$entries = array();
		for ( $i = 0; $i < 54; $i++ ) {
			$entries[] = $this->newEntry(
				array(
					'severity'            => 'medium',
					'confirmed'           => false,
					'path_or_identifiers' => array( 'wp-content/plugins/advanced-custom-fields-pro/lang/acf-x' . $i . '.l10n.php' ),
				)
			);
		}

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => $entries,
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertNotSame( 'priority', $result['mail'] );
		self::assertNotContains( 'mass_new_findings', $result['reasons'] );
	}

	/**
	 * Five high level findings spread over three packages: that is the picture of an attack and still escalates.
	 */
	public function test_high_findings_across_several_packages_escalate(): void {
		$this->recordMails();
		$packages = array( 'alpha', 'beta', 'gamma' );
		$entries  = array();
		for ( $i = 0; $i < 5; $i++ ) {
			$entries[] = $this->newEntry(
				array(
					'severity'            => 'high',
					'path_or_identifiers' => array( 'wp-content/plugins/' . $packages[ $i % 3 ] . '/file' . $i . '.php' ),
				)
			);
		}
		$this->ledger->shouldReceive( 'markNotified' )->once();

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => $entries,
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertSame( 'priority', $result['mail'] );
		self::assertContains( 'mass_new_findings', $result['reasons'] );
	}

	/**
	 * High level findings, but all from the same package: this also stays an update picture and does not escalate through
	 * the mass rule.
	 */
	public function test_high_findings_from_one_package_do_not_escalate_by_mass(): void {
		$this->recordMails();
		$entries = array();
		for ( $i = 0; $i < 6; $i++ ) {
			$entries[] = $this->newEntry(
				array(
					'severity'            => 'high',
					'path_or_identifiers' => array( 'wp-content/plugins/js_composer/include/file' . $i . '.php' ),
				)
			);
		}
		$this->ledger->shouldReceive( 'markNotified' )->once();

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => $entries,
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertNotContains( 'mass_new_findings', $result['reasons'] );
	}

	/**
	 * Foreign files outside the package directories count individually: a handful of them already needs an explanation.
	 */
	public function test_findings_outside_the_package_directories_escalate(): void {
		$this->recordMails();
		$entries = array();
		for ( $i = 0; $i < 5; $i++ ) {
			$entries[] = $this->newEntry(
				array(
					'severity'            => 'high',
					'path_or_identifiers' => array( 'wp-includes/fremd' . $i . '.php' ),
				)
			);
		}
		$this->ledger->shouldReceive( 'markNotified' )->once();

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => $entries,
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertSame( 'priority', $result['mail'] );
		self::assertContains( 'mass_new_findings', $result['reasons'] );
	}

	/**
	 * Three new uploads findings produce a priority mail.
	 *
	 * @return void
	 */
	public function test_three_new_uploads_findings_produce_a_priority_mail(): void {
		$this->recordMails();
		$entries = array();
		for ( $i = 0; $i < 3; $i++ ) {
			$entries[] = $this->newEntry(
				array(
					'severity'            => 'low',
					'path_or_identifiers' => array( 'wp-content/uploads/2026/07/shell' . $i . '.php' ),
				)
			);
		}
		$this->ledger->shouldReceive( 'markNotified' )->once();

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => $entries,
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertSame( 'priority', $result['mail'] );
		self::assertContains( 'uploads_cluster', $result['reasons'] );
	}

	/**
	 * One new high finding produces an immediate mail.
	 *
	 * @return void
	 */
	public function test_one_new_high_finding_produces_an_immediate_mail(): void {
		$this->recordMails();
		$entry = $this->newEntry( array( 'severity' => 'high' ) );
		$this->ledger->shouldReceive( 'markNotified' )
			->once()
			->with( array( $entry['fingerprint'] ) );

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array( $entry ),
				'known'    => 2,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertSame( 'immediate', $result['mail'] );
		self::assertSame( array( 'new_high_critical' ), $result['reasons'] );

		[, $subject, $body] = $this->mails[0];
		self::assertSame( '[kunde.example] Malware Scanner: 1 Datei zu prüfen', $subject );
		self::assertStringContainsString( 'Neue Funde seit der letzten Prüfung:', $body );
		self::assertStringContainsString( 'wp-content/plugins/x/evil.php', $body );
		self::assertStringContainsString( '(Schweregrad: hoch)', $body );
		self::assertStringContainsString( 'Sicherheitsbericht', $body );
	}

	/**
	 * Without a verifier a high signature hit is mailed at once, a high heuristic hit only lands in the digest.
	 *
	 * @return void
	 */
	public function test_unknown_signature_hit_is_mailed_and_unverified_heuristic_is_not(): void {
		$this->recordMails();
		$state   = ( new NullVerifier() )->verifyFileFindings(
			array(
				'suspicious_files' => array(
					array(
						'file'    => 'wp-content/plugins/x/evil.php',
						'matches' => array(
							array(
								'type'     => 'php_eval',
								'severity' => 'high',
							),
						),
					),
					array(
						'file'    => 'wp-content/uploads/2026/11/upload.php',
						'matches' => array(
							array(
								'type'     => 'php_in_uploads',
								'severity' => 'high',
							),
						),
					),
				),
			)
		);
		$entries = array();
		foreach ( $state['suspicious_files'] as $file ) {
			$entries[] = $this->newEntry(
				array(
					'severity'            => FindingShape::maxSeverity( $file ),
					'path_or_identifiers' => array( $file['file'] ),
					'verify_status'       => $file['verify_status'],
					'confirmed'           => ScanStatusEvaluator::isConfirmedFile( $file ),
				)
			);
		}
		$this->ledger->shouldReceive( 'markNotified' )
			->once()
			->with( array( $entries[0]['fingerprint'] ) );

		$heuristicOnly = $this->manager()->dispatch( $this->scanResult(), array( 'new' => array( $entries[1] ) ), 'file', $this->settings() );
		$signature     = $this->manager()->dispatch( $this->scanResult(), array( 'new' => $entries ), 'file', $this->settings() );

		self::assertSame( 'none', $heuristicOnly['mail'] );
		self::assertSame( 'immediate', $signature['mail'] );
		self::assertSame( array( 'new_high_critical' ), $signature['reasons'] );
		[, , $body] = $this->mails[0];
		self::assertStringContainsString( 'wp-content/plugins/x/evil.php', $body );
		self::assertStringNotContainsString( 'upload.php (', $body );
	}

	/**
	 * Unconfirmed critical produces an immediate mail instead of a priority mail.
	 *
	 * @return void
	 */
	public function test_unconfirmed_critical_produces_an_immediate_mail_instead_of_a_priority_mail(): void {
		$this->recordMails();
		/**
		 * Unconfirmed critical (for example heuristic or signature without a verdict): no urgent escalation, but a de-escalated
		 * immediate mail.
		 */
		$entry = $this->newEntry(
			array(
				'severity'  => 'critical',
				'confirmed' => false,
			)
		);
		$this->ledger->shouldReceive( 'markNotified' )->once();

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array( $entry ),
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertSame( 'immediate', $result['mail'] );
		self::assertSame( array( 'new_high_critical' ), $result['reasons'] );

		[, $subject, $body] = $this->mails[0];
		self::assertSame( '[kunde.example] Malware Scanner: 1 Datei zu prüfen', $subject );
		self::assertStringContainsString( 'Unbestätigt: 1. Eine Signatur oder Heuristik hat angeschlagen.', $body );
		self::assertStringContainsString( '2. Prüfen Sie bei einem unbestätigten Fund', $body );
		self::assertStringNotContainsString( 'Bestätigt: ', $body );
	}

	/**
	 * A file the scan stopped at, and nothing else, gets its own subject and the step for an unchecked file. Next to
	 * another finding it is counted as unchecked and the subject asks for a review.
	 *
	 * @return void
	 */
	public function test_a_file_the_scan_stopped_at_is_named_unchecked(): void {
		$this->recordMails();
		$this->ledger->shouldReceive( 'markNotified' )->twice();
		$scan = array(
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
				array(
					'file'    => 'wp-content/plugins/x/evil.php',
					'matches' => array(
						array(
							'type'     => 'php_eval',
							'severity' => 'high',
						),
					),
				),
			),
		);
		$stopper = $this->newEntry(
			array(
				'severity'            => 'high',
				'path_or_identifiers' => array( 'wp-content/uploads/stopper.php' ),
			)
		);

		$this->manager()->dispatch( $scan, array( 'new' => array( $stopper ) ), 'file', $this->settings() );
		$this->manager()->dispatch( $scan, array( 'new' => array( $stopper, $this->newEntry( array( 'severity' => 'high' ) ) ) ), 'file', $this->settings() );

		[, $alone, $aloneBody] = $this->mails[0];
		self::assertSame( '[kunde.example] Malware Scanner: Scan an 1 Datei angehalten', $alone );
		self::assertStringContainsString( 'Ungeprüft: 1. Der Scan ist an der Datei stehen geblieben', $aloneBody );
		self::assertStringContainsString( '2. Sehen Sie sich eine ungeprüfte Datei selbst an.', $aloneBody );
		self::assertStringNotContainsString( 'Unbestätigt', $aloneBody );

		[, $mixed, $mixedBody] = $this->mails[2];
		self::assertSame( '[kunde.example] Malware Scanner: 2 Dateien zu prüfen', $mixed );
		self::assertStringContainsString( 'Unbestätigt: 1.', $mixedBody );
		self::assertStringContainsString( 'Ungeprüft: 1.', $mixedBody );
	}

	/**
	 * Confirmed finding uses the warning subject.
	 *
	 * @return void
	 */
	public function test_confirmed_finding_uses_the_warning_subject(): void {
		$this->recordMails();
		$entry = $this->newEntry(
			array(
				'severity'      => 'high',
				'confirmed'     => true,
				'verify_status' => 'rejected',
			)
		);
		$this->ledger->shouldReceive( 'markNotified' )->once();

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array( $entry ),
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertSame( 'immediate', $result['mail'] );

		[, $subject, $body] = $this->mails[0];
		self::assertSame( '[kunde.example] Malware Scanner: bestätigter Fund in 1 Datei', $subject );
		self::assertStringContainsString( 'Bestätigt: 1. Die zentrale Prüfung hat den Inhalt als Malware eingestuft.', $body );
		self::assertStringNotContainsString( 'Machen Sie vor jeder Änderung ein Backup', $body, 'the evidence step belongs to the priority mail' );
		self::assertStringNotContainsString( 'Unbestätigt', $body );
	}

	/**
	 * Db finding uses the database report.
	 *
	 * @return void
	 */
	public function test_db_finding_uses_the_database_report(): void {
		$this->recordMails();
		$entry = $this->newEntry(
			array(
				'fingerprint'         => FindingsLedger::dbFingerprint( md5( 'inhalt' ) ),
				'kind'                => 'db',
				'severity'            => 'high',
				'path_or_identifiers' => array( 'post:123' ),
			)
		);
		$this->ledger->shouldReceive( 'markNotified' )->once();

		$result = $this->manager()->dispatch(
			array(
				'scan_id'        => 'db-1',
				'total_findings' => 1,
				'categories'     => array(),
			),
			array(
				'new'      => array( $entry ),
				'known'    => 0,
				'resolved' => 0,
			),
			'db',
			$this->settings()
		);

		self::assertSame( 'immediate', $result['mail'] );
		[, , $body] = $this->mails[0];
		self::assertStringContainsString( 'Datenbank-Sicherheitsbericht', $body );
		self::assertStringContainsString( 'post:123', $body );
	}

	/**
	 * Only known findings produce no mail.
	 *
	 * @return void
	 */
	public function test_only_known_findings_produce_no_mail(): void {
		Functions\expect( 'wp_mail' )->never();
		$this->ledger->shouldNotReceive( 'markNotified' );

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array(),
				'known'    => 4,
				'resolved' => 1,
			),
			'file',
			$this->settings()
		);

		self::assertSame( 'none', $result['mail'] );
		self::assertSame( array( 'only_known_findings' ), $result['reasons'] );
	}

	/**
	 * Only new medium findings produce no mail.
	 *
	 * @return void
	 */
	public function test_only_new_medium_findings_produce_no_mail(): void {
		Functions\expect( 'wp_mail' )->never();
		$this->ledger->shouldNotReceive( 'markNotified' );

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array( $this->newEntry( array( 'severity' => 'medium' ) ) ),
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertSame( 'none', $result['mail'] );
		self::assertSame( array( 'digest_only_low_medium' ), $result['reasons'] );
	}

	/**
	 * Disabled auto email suppresses every mail.
	 *
	 * @return void
	 */
	public function test_disabled_auto_email_suppresses_every_mail(): void {
		Functions\expect( 'wp_mail' )->never();
		$this->ledger->shouldNotReceive( 'markNotified' );

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array( $this->newEntry( array( 'severity' => 'critical' ) ) ),
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			array( 'auto_email' => '' )
		);

		self::assertSame( 'none', $result['mail'] );
		self::assertSame( array( 'auto_email_disabled' ), $result['reasons'] );
	}

	/**
	 * Approved findings are not reported.
	 *
	 * @return void
	 */
	public function test_approved_findings_are_not_reported(): void {
		Functions\expect( 'wp_mail' )->never();
		$this->ledger->shouldNotReceive( 'markNotified' );

		$result = $this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array(
					$this->newEntry(
						array(
							'severity'      => 'critical',
							'verify_status' => 'approved',
						)
					),
				),
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertSame( 'none', $result['mail'] );
	}

	/**
	 * Mail goes to the brand support and the configured address.
	 *
	 * @return void
	 */
	public function test_mail_goes_to_the_brand_support_and_the_configured_address(): void {
		$this->recordMails();
		$this->ledger->shouldReceive( 'markNotified' )->once();

		$this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array( $this->newEntry( array( 'severity' => 'high' ) ) ),
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertCount( 2, $this->mails );
		self::assertSame( 'tech@example.test', $this->mails[0][0] );
		self::assertSame( 'kunde@example.test', $this->mails[1][0] );

		/** Headers exactly like the alert mail logic of the host. */
		$headers = $this->mails[0][3];
		self::assertContains( 'Content-Type: text/plain; charset=UTF-8', $headers );
		self::assertContains( 'From: Kundensite <wordpress@kunde.example>', $headers );
	}

	/**
	 * A host that already lists the configured address gets it once.
	 *
	 * @return void
	 */
	public function test_configured_address_listed_by_the_host_gets_one_mail(): void {
		$host             = new FakeHost();
		$host->recipients = array( 'kunde@example.test' );
		Runtime::setHost( $host );
		$this->recordMails();
		$this->ledger->shouldReceive( 'markNotified' )->once();

		$this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array( $this->newEntry( array( 'severity' => 'high' ) ) ),
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		self::assertSame( array( 'kunde@example.test' ), array_column( $this->mails, 0 ) );
	}

	/**
	 * Mail texts contain real umlauts and no emojis.
	 *
	 * @return void
	 */
	public function test_mail_texts_contain_real_umlauts_and_no_emojis(): void {
		$this->recordMails();
		$this->ledger->shouldReceive( 'markNotified' )->once();

		$this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array( $this->newEntry( array( 'severity' => 'critical' ) ) ),
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		[, $subject, $body] = $this->mails[0];

		/** Real umlauts are present (no ae/oe/ue substitute in the prefix block). */
		self::assertSame( 1, preg_match( '/[äöüß]/u', $body ), 'Mail-Body muss echte Umlaute enthalten' );

		/** No emojis in subject and body. */
		self::assertSame(
			1,
			preg_match( '/^[^\x{1F300}-\x{1FAFF}]*$/u', $subject ),
			'Betreff darf keine Emojis enthalten'
		);
		self::assertSame(
			1,
			preg_match( '/^[^\x{1F300}-\x{1FAFF}]*$/u', $body ),
			'Mail-Body darf keine Emojis enthalten'
		);
	}

	/**
	 * Without a catalog the code returns the English source text. The other tests of this class run with the de_DE catalog
	 * and secure the German wording.
	 */
	public function test_without_catalog_the_mails_are_english(): void {
		Translations::reset();
		$this->recordMails();
		$this->reportGenerator->shouldReceive( 'generate_email_report' )->andReturn( "English report\n" );
		$this->ledger->shouldReceive( 'markNotified' )->once();

		$this->manager()->dispatch(
			$this->scanResult(),
			array(
				'new'      => array(
					$this->newEntry(
						array(
							'severity'      => 'critical',
							'confirmed'     => true,
							'verify_status' => 'rejected',
						)
					),
				),
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			$this->settings()
		);

		[, $subject, $body] = $this->mails[0];
		self::assertSame( '[kunde.example] Malware Scanner: confirmed finding in 1 file', $subject );
		self::assertStringContainsString( 'The latest scan of kunde.example found 1 new finding.', $body );
		self::assertStringContainsString( '  - Confirmed: 1. The central review classified the content as malware.', $body );
		self::assertStringContainsString( '4. Then change the passwords of the administrator accounts', $body );
		self::assertStringContainsString( 'New findings since the last check:', $body );
		self::assertSame( 0, preg_match( '/[äöüß]/u', $body ), 'English source text has no umlauts' );
	}

	/**
	 * Weekly digest is skipped for an empty ledger.
	 *
	 * @return void
	 */
	public function test_weekly_digest_is_skipped_for_an_empty_ledger(): void {
		Functions\expect( 'wp_mail' )->never();
		$this->ledger->shouldReceive( 'getOpenEntries' )->once()->andReturn( array() );

		self::assertFalse( $this->manager()->sendWeeklyDigest( $this->settings() ) );
	}

	/**
	 * Weekly digest follows the auto email switch like the immediate mail.
	 *
	 * @return void
	 */
	public function test_weekly_digest_is_skipped_when_auto_email_is_off(): void {
		Functions\expect( 'wp_mail' )->never();
		$this->ledger->shouldReceive( 'getOpenEntries' )->andReturn(
			array( 'file:aaa' => $this->newEntry( array( 'severity' => 'critical' ) ) )
		);

		self::assertFalse( $this->manager()->sendWeeklyDigest( array_merge( $this->settings(), array( 'auto_email' => '' ) ) ) );
	}

	/**
	 * Weekly digest groups open findings by severity.
	 *
	 * @return void
	 */
	public function test_weekly_digest_groups_open_findings_by_severity(): void {
		$this->recordMails();
		$this->ledger->shouldReceive( 'getOpenEntries' )->once()->andReturn(
			array(
				'file:aaa' => $this->newEntry(
					array(
						'severity'            => 'critical',
						'path_or_identifiers' => array( 'wp-content/uploads/shell.php' ),
						'first_seen'          => strtotime( '2026-07-01 12:00:00' ),
					)
				),
				'dbv2:bbb' => $this->newEntry(
					array(
						'kind'                => 'db',
						'severity'            => 'medium',
						'path_or_identifiers' => array( 'post:77' ),
					)
				),
			)
		);
		$this->ledger->shouldReceive( 'getResolvedThisWeek' )->once()->andReturn(
			array(
				'file:ccc' => $this->newEntry( array( 'status' => 'resolved' ) ),
			)
		);

		$result = $this->manager()->sendWeeklyDigest( $this->settings() );

		self::assertTrue( $result );
		self::assertCount( 2, $this->mails );

		[, $subject, $body] = $this->mails[0];
		self::assertSame( '[kunde.example] Malware Scanner: Wochenübersicht der offenen Funde', $subject );
		self::assertStringContainsString( "Kritisch (1):\n", $body );
		self::assertStringContainsString( "Mittel (1):\n", $body );
		self::assertStringNotContainsString( 'KRITISCH', $body );
		self::assertStringContainsString( 'wp-content/uploads/shell.php', $body );
		self::assertStringContainsString( 'erstmals gesehen: 01.07.2026', $body );
		self::assertStringContainsString( 'In den letzten 7 Tagen erledigt: 1', $body );

		/** The digest is emoji free and uses real umlauts too. */
		self::assertSame( 1, preg_match( '/[äöüß]/u', $body ) );
		self::assertSame( 1, preg_match( '/^[^\x{1F300}-\x{1FAFF}]*$/u', $body ) );
	}

	/**
	 * Settings provider is used for empty settings.
	 *
	 * @return void
	 */
	public function test_settings_provider_is_used_for_empty_settings(): void {
		Functions\expect( 'wp_mail' )->never();

		$manager = new NotificationManager(
			$this->ledger,
			$this->reportGenerator,
			static function (): array {
				return array( 'auto_email' => '' );
			}
		);

		$result = $manager->dispatch(
			$this->scanResult(),
			array(
				'new'      => array( $this->newEntry( array( 'severity' => 'critical' ) ) ),
				'known'    => 0,
				'resolved' => 0,
			),
			'file',
			array()
		);

		self::assertSame( 'none', $result['mail'] );
		self::assertSame( array( 'auto_email_disabled' ), $result['reasons'] );
	}
}
