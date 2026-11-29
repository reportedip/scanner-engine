<?php
/**
 * Tests for the ScanStatusEvaluator.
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

use ReportedIP\Scanner\Engine\ScanStatusEvaluator;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Tests for the ScanStatusEvaluator.
 *
 * Covers the confirmed predicates (file and DB) and the central status derivation clean|warning|infected. Core rule
 * 6.5.11: "infected" only for confirmed findings: feed confirmed, verdict rejected or a real signature hit with severity
 * high/critical. Heuristic findings lead to "warning" at most.
 */
final class ScanStatusEvaluatorTest extends TestCase {

	/**
	 * @param array<int, array<string, mixed>> $matches
	 * @param array<string, mixed>             $overrides
	 * @return array<string, mixed>
	 */
	private function file( array $matches, array $overrides = array() ): array {
		return array_merge(
			array(
				'file'    => 'wp-content/plugins/x/datei.php',
				'matches' => $matches,
			),
			$overrides
		);
	}

	/**
	 * Signature hit high is confirmed.
	 *
	 * @return void
	 */
	public function test_signature_hit_high_is_confirmed(): void {
		$file = $this->file(
			array(
				array(
					'type'     => 'php_webshell_c99',
					'severity' => 'high',
				),
			)
		);

		self::assertTrue( ScanStatusEvaluator::isConfirmedFile( $file ) );
	}

	/**
	 * Feed confirmed finding is confirmed.
	 *
	 * @return void
	 */
	public function test_feed_confirmed_finding_is_confirmed(): void {
		$file = $this->file(
			array(
				array(
					'type'     => 'feed_confirmed_malware',
					'severity' => 'critical',
				),
			)
		);

		self::assertTrue( ScanStatusEvaluator::isConfirmedFile( $file ) );
	}

	/**
	 * Rejected verdict is confirmed regardless of matches.
	 *
	 * @return void
	 */
	public function test_rejected_verdict_is_confirmed_regardless_of_matches(): void {
		$file = $this->file(
			array(
				array(
					'type'     => 'long_line_obfuscation',
					'severity' => 'high',
				),
			),
			array( 'verify_status' => 'rejected' )
		);

		self::assertTrue( ScanStatusEvaluator::isConfirmedFile( $file ) );
	}

	/**
	 * Heuristic high is not confirmed.
	 *
	 * @return void
	 */
	public function test_heuristic_high_is_not_confirmed(): void {
		foreach ( ScanStatusEvaluator::FILE_HEURISTIC_TYPES as $type ) {
			$file = $this->file(
				array(
					array(
						'type'     => $type,
						'severity' => 'high',
					),
				)
			);

			self::assertFalse(
				ScanStatusEvaluator::isConfirmedFile( $file ),
				"Heuristic type {$type} must not count as confirmed."
			);
		}
	}

	/**
	 * Signature medium is not confirmed.
	 *
	 * @return void
	 */
	public function test_signature_medium_is_not_confirmed(): void {
		$file = $this->file(
			array(
				array(
					'type'     => 'php_eval_request',
					'severity' => 'medium',
				),
			)
		);

		self::assertFalse( ScanStatusEvaluator::isConfirmedFile( $file ) );
	}

	/**
	 * Pending verdict alone does not confirm.
	 *
	 * @return void
	 */
	public function test_pending_verdict_alone_does_not_confirm(): void {
		$file = $this->file(
			array(
				array(
					'type'     => 'binary_string',
					'severity' => 'medium',
				),
			),
			array( 'verify_status' => 'pending' )
		);

		self::assertFalse( ScanStatusEvaluator::isConfirmedFile( $file ) );
	}

	/**
	 * No findings yield clean.
	 *
	 * @return void
	 */
	public function test_no_findings_yield_clean(): void {
		self::assertSame( 'clean', ScanStatusEvaluator::fileStatus( array() ) );
	}

	/**
	 * Heuristic only high yields warning.
	 *
	 * @return void
	 */
	public function test_heuristic_only_high_yields_warning(): void {
		$files = array(
			$this->file(
				array(
					array(
						'type'     => 'long_line_obfuscation',
						'severity' => 'high',
					),
				)
			),
			$this->file(
				array(
					array(
						'type'     => 'php_in_uploads',
						'severity' => 'high',
					),
				)
			),
		);

		self::assertSame( 'warning', ScanStatusEvaluator::fileStatus( $files ) );
	}

	/**
	 * Signature high yields infected.
	 *
	 * @return void
	 */
	public function test_signature_high_yields_infected(): void {
		$files = array(
			$this->file(
				array(
					array(
						'type'     => 'binary_string',
						'severity' => 'low',
					),
				)
			),
			$this->file(
				array(
					array(
						'type'     => 'php_webshell_c99',
						'severity' => 'critical',
					),
				)
			),
		);

		self::assertSame( 'infected', ScanStatusEvaluator::fileStatus( $files ) );
	}

	/**
	 * Rejected verdict yields infected.
	 *
	 * @return void
	 */
	public function test_rejected_verdict_yields_infected(): void {
		$files = array(
			$this->file(
				array(
					array(
						'type'     => 'long_line_obfuscation',
						'severity' => 'high',
					),
				),
				array( 'verify_status' => 'rejected' )
			),
		);

		self::assertSame( 'infected', ScanStatusEvaluator::fileStatus( $files ) );
	}

	/**
	 * Pattern based db finding high is confirmed.
	 *
	 * @return void
	 */
	public function test_pattern_based_db_finding_high_is_confirmed(): void {
		foreach ( array( 'post_injection', 'suspicious_option', 'suspicious_cron' ) as $type ) {
			$finding = array(
				'type'     => $type,
				'severity' => 'high',
			);

			self::assertTrue(
				ScanStatusEvaluator::isConfirmedDbFinding( $finding ),
				"Pattern type {$type} with high must count as confirmed."
			);
		}
	}

	/**
	 * Recent admin high is not confirmed.
	 *
	 * @return void
	 */
	public function test_recent_admin_high_is_not_confirmed(): void {
		$finding = array(
			'type'     => 'recent_admin',
			'severity' => 'high',
		);

		self::assertFalse( ScanStatusEvaluator::isConfirmedDbFinding( $finding ) );
	}

	/**
	 * Feed flag also confirms recent admin.
	 *
	 * @return void
	 */
	public function test_feed_flag_also_confirms_recent_admin(): void {
		$finding = array(
			'type'                   => 'recent_admin',
			'severity'               => 'medium',
			'feed_confirmed_malware' => true,
		);

		self::assertTrue( ScanStatusEvaluator::isConfirmedDbFinding( $finding ) );
	}

	/**
	 * Rejected db verdict is confirmed.
	 *
	 * @return void
	 */
	public function test_rejected_db_verdict_is_confirmed(): void {
		$finding = array(
			'type'          => 'post_injection',
			'severity'      => 'medium',
			'verify_status' => 'rejected',
		);

		self::assertTrue( ScanStatusEvaluator::isConfirmedDbFinding( $finding ) );
	}

	/**
	 * Db finding medium is not confirmed.
	 *
	 * @return void
	 */
	public function test_db_finding_medium_is_not_confirmed(): void {
		$finding = array(
			'type'     => 'suspicious_option',
			'severity' => 'medium',
		);

		self::assertFalse( ScanStatusEvaluator::isConfirmedDbFinding( $finding ) );
	}

	/**
	 * Db status clean without findings.
	 *
	 * @return void
	 */
	public function test_db_status_clean_without_findings(): void {
		$categories = array(
			'posts'   => array(),
			'options' => array(),
			'users'   => array(),
			'crons'   => array(),
		);

		self::assertSame( 'clean', ScanStatusEvaluator::dbStatus( $categories ) );
	}

	/**
	 * Db status warning on high recent admin.
	 *
	 * @return void
	 */
	public function test_db_status_warning_on_high_recent_admin(): void {
		$categories = array(
			'posts'   => array(),
			'options' => array(),
			'users'   => array(
				array(
					'type'     => 'recent_admin',
					'severity' => 'high',
				),
			),
			'crons'   => array(),
		);

		self::assertSame( 'warning', ScanStatusEvaluator::dbStatus( $categories ) );
	}

	/**
	 * Db status infected on high pattern finding.
	 *
	 * @return void
	 */
	public function test_db_status_infected_on_high_pattern_finding(): void {
		$categories = array(
			'posts'   => array(
				array(
					'type'     => 'post_injection',
					'severity' => 'high',
				),
			),
			'options' => array(),
			'users'   => array(),
			'crons'   => array(),
		);

		self::assertSame( 'infected', ScanStatusEvaluator::dbStatus( $categories ) );
	}

	/**
	 * Db status infected on feed confirmed finding.
	 *
	 * @return void
	 */
	public function test_db_status_infected_on_feed_confirmed_finding(): void {
		$categories = array(
			'posts' => array(
				array(
					'type'                   => 'post_injection',
					'severity'               => 'low',
					'feed_confirmed_malware' => true,
				),
			),
		);

		self::assertSame( 'infected', ScanStatusEvaluator::dbStatus( $categories ) );
	}

	/**
	 * Regression from a production incident, 2026-08-22.
	 *
	 * The scanner reported two unmodified WP core files and a generated SEO plugin file as "confirmed findings", headed
	 * "Suspected attack" together with the request to change all passwords. The central service had answered 'pending' for
	 * all three: it did not know the files. That is a reason to queue them for review, but no proof of malware.
	 */
	public function test_file_unknown_to_the_central_service_is_not_confirmed(): void {
		$file = array(
			'file'          => 'wp-includes/assets/script-loader-packages.php',
			'hash'          => str_repeat( 'e', 32 ),
			'hash_verified' => false,
			'verify_status' => 'pending',
			'matches'       => array(
				array(
					'type'     => 'base64_keyword',
					'severity' => 'critical',
					'line'     => 1,
				),
			),
		);

		self::assertFalse( ScanStatusEvaluator::isConfirmedFile( $file ) );
	}

	/**
	 * Without feedback the signature hit stays confirmed.
	 *
	 * @return void
	 */
	public function test_without_feedback_the_signature_hit_stays_confirmed(): void {
		/**
		 * No verify_status means that no statement was ever obtained for this file. Then the signature hit counts as before,
		 * otherwise the scanner would conceal findings on installations without a connection.
		 */
		$file = array(
			'file'          => 'wp-content/uploads/evil.php',
			'hash'          => str_repeat( 'f', 32 ),
			'hash_verified' => false,
			'matches'       => array(
				array(
					'type'     => 'php_backdoor',
					'severity' => 'critical',
					'line'     => 1,
				),
			),
		);

		self::assertTrue( ScanStatusEvaluator::isConfirmedFile( $file ) );
	}

	/**
	 * Confirmed malware stays confirmed despite pending.
	 *
	 * @return void
	 */
	public function test_confirmed_malware_stays_confirmed_despite_pending(): void {
		/** A rejected verdict and a feed confirmed malware hash outweigh any queueing. */
		self::assertTrue(
			ScanStatusEvaluator::isConfirmedFile(
				array(
					'verify_status' => 'rejected',
					'matches'       => array(
						array(
							'type'     => 'php_backdoor',
							'severity' => 'critical',
						),
					),
				)
			)
		);

		self::assertTrue(
			ScanStatusEvaluator::isConfirmedFile(
				array(
					'verify_status' => 'pending',
					'matches'       => array(
						array(
							'type'     => 'feed_confirmed_malware',
							'severity' => 'critical',
						),
					),
				)
			)
		);
	}

	/**
	 * Flagged db finding is not confirmed.
	 *
	 * @return void
	 */
	public function test_flagged_db_finding_is_not_confirmed(): void {
		self::assertFalse(
			ScanStatusEvaluator::isConfirmedDbFinding(
				array(
					'type'          => 'post_injection',
					'severity'      => 'critical',
					'verify_status' => 'pending',
				)
			)
		);
	}
}
