<?php
/**
 * Notification manager of the malware scanner (dedup and escalation).
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Reporting
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Reporting;

use ReportedIP\Scanner\Engine\Cli\Context;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\ScanStatusEvaluator;
use ReportedIP\Scanner\Engine\Settings;

/**
 * Sends deduplicated scanner notifications including escalation.
 *
 * Decides from the ledger diff whether and which mail is sent:
 *
 * - Rule 2 (checked first): escalation. Many new findings, a new critical finding or an uploads cluster lead to a
 * priority mail. It adds the step that keeps the evidence only when the central service confirmed at least one finding
 * as malware; otherwise it reads like the rule 1 mail.
 * - Rule 1: new high or critical findings lead to an immediate mail with a "new findings" block.
 * - Rule 3: only known findings lead to no mail.
 * - Rule 4: only new low or medium findings lead to no mail (they land in the weekly digest).
 *
 * All mails are plain text and sober: a subject such as "[example.com] Malware Scanner: 2 files to review", no alarm
 * words, capitals or emojis, then what was found, how certain it is and the next steps. The texts are English with
 * bundled catalogs.
 */
class NotificationManager {

	public const MAIL_NONE      = 'none';
	public const MAIL_IMMEDIATE = 'immediate';
	public const MAIL_PRIORITY  = 'priority';

	/**
	 * Threshold for the mass escalation (number of new findings of any severity).
	 */
	private const PRIORITY_NEW_FINDINGS_THRESHOLD = 5;

	/**
	 * Threshold for the uploads cluster (new files below /uploads/).
	 */
	private const PRIORITY_UPLOADS_THRESHOLD = 3;

	/**
	 * Threshold for the mass escalation on file scans: number of different affected packages or locations.
	 */
	private const PRIORITY_CONTAINER_THRESHOLD = 3;

	/**
	 * ASCII separator line in line with the existing reports.
	 */
	private const SEPARATOR = '==================================================';

	/**
	 * Dedup-Ledger.
	 *
	 * @var FindingsLedger
	 */
	private $ledger;

	/**
	 * Report generator for the existing mail bodies.
	 *
	 * @var ReportGenerator
	 */
	private $reportGenerator;

	/**
	 * Optional settings provider (testability): supplies the settings array when the call passed none.
	 *
	 * @var callable|null
	 */
	private $settingsProvider;

	/**
	 * @param FindingsLedger  $ledger           Dedup-Ledger.
	 * @param ReportGenerator $reportGenerator  Generator for the report bodies.
	 * @param callable|null   $settingsProvider Optional settings provider.
	 */
	public function __construct( FindingsLedger $ledger, ReportGenerator $reportGenerator, ?callable $settingsProvider = null ) {
		$this->ledger           = $ledger;
		$this->reportGenerator  = $reportGenerator;
		$this->settingsProvider = $settingsProvider;
	}

	/**
	 * Decides from the ledger diff and sends the matching mail if needed.
	 *
	 * @param array<string, mixed>                                                       $scanResult Complete scan result (frozen shape).
	 * @param array{new?: array<int, array<string, mixed>>, known?: int, resolved?: int} $ledgerDiff Diff from FindingsLedger::reconcile().
	 * @param string                                                                     $kind       Scan kind: "file" or "db".
	 * @param array<string, mixed>                                                       $settings   Plugin-Settings.
	 * @return array{mail: string, reasons: array<int, string>}
	 */
	public function dispatch( array $scanResult, array $ledgerDiff, string $kind, array $settings ): array {
		$settings = $this->resolveSettings( $settings );

		/** Setting gate: without auto email there is never an immediate or priority mail. */
		if ( empty( $this->setting( $settings, 'auto_email' ) ) ) {
			return array(
				'mail'    => self::MAIL_NONE,
				'reasons' => array( 'auto_email_disabled' ),
			);
		}

		$newEntries = $this->actionableNewEntries( $ledgerDiff );

		if ( count( $newEntries ) === 0 ) {
			return array(
				'mail'    => self::MAIL_NONE,
				'reasons' => array( 'only_known_findings' ),
			);
		}

		$priorityReasons = $this->priorityReasons( $newEntries, $kind );
		if ( count( $priorityReasons ) > 0 ) {
			$this->sendPriorityMail( $scanResult, $newEntries, $kind, $settings );

			return array(
				'mail'    => self::MAIL_PRIORITY,
				'reasons' => $priorityReasons,
			);
		}

		if ( $this->hasHighOrCritical( $newEntries ) ) {
			$this->sendImmediateMail( $scanResult, $newEntries, $kind, $settings );

			return array(
				'mail'    => self::MAIL_IMMEDIATE,
				'reasons' => array( 'new_high_critical' ),
			);
		}

		return array(
			'mail'    => self::MAIL_NONE,
			'reasons' => array( 'digest_only_low_medium' ),
		);
	}

	/**
	 * Sends the weekly digest about open findings.
	 *
	 * Skipped (return false) when auto email is off, the same switch as for the immediate mail, or when the ledger has no
	 * open entries.
	 *
	 * @param array<string, mixed> $settings Plugin-Settings.
	 * @return bool True when a mail was sent.
	 */
	public function sendWeeklyDigest( array $settings ): bool {
		$settings = $this->resolveSettings( $settings );
		if ( empty( $this->setting( $settings, 'auto_email' ) ) ) {
			return false;
		}
		$openEntries = $this->ledger->getOpenEntries();

		if ( count( $openEntries ) === 0 ) {
			return false;
		}

		$resolvedCount = count( $this->ledger->getResolvedThisWeek() );
		$host          = $this->getHost();

		// translators: %s: host name of the website.
		$subject = sprintf( __( '[%s] Malware Scanner: weekly overview of open findings', 'reportedip-malware-scanner' ), $host );

		$body = __( 'Weekly overview of open findings', 'reportedip-malware-scanner' ) . "\n\n";
		// translators: %s: host name or address of the website.
		$body .= sprintf( __( 'Website: %s', 'reportedip-malware-scanner' ), $host ) . "\n";
		// translators: %d: number of open findings.
		$body .= sprintf( __( 'Open findings in total: %d', 'reportedip-malware-scanner' ), count( $openEntries ) ) . "\n";
		// translators: %d: number of findings resolved in the last 7 days.
		$body .= sprintf( __( 'Resolved in the last 7 days: %d', 'reportedip-malware-scanner' ), $resolvedCount ) . "\n";
		$body .= "\n" . self::SEPARATOR . "\n\n";

		foreach ( $this->groupBySeverity( $openEntries ) as $severity => $entries ) {
			$body .= $this->severityLabel( $severity ) . ' (' . count( $entries ) . "):\n";
			foreach ( $entries as $entry ) {
				$firstSeen = (int) ( $entry['first_seen'] ?? 0 );
				$dateLabel = $firstSeen > 0 ? date( 'd.m.Y', $firstSeen ) : __( 'unknown', 'reportedip-malware-scanner' );
				// translators: %s: date such as 01.07.2026, or the word "unknown".
				$seenLabel = sprintf( __( 'first seen: %s', 'reportedip-malware-scanner' ), $dateLabel );
				$body     .= '  - ' . $this->formatIdentifiers( $entry ) . ' (' . $seenLabel . ")\n";
			}
			$body .= "\n";
		}

		$body .= self::SEPARATOR . "\n\n";
		$body .= __( 'This overview lists all open findings. Findings that were already reported are not mailed again one by one. You can find detailed results in the dashboard.', 'reportedip-malware-scanner' ) . "\n";

		return $this->sendMail( $subject, $body, $settings );
	}

	/**
	 * Filters the new ledger entries down to findings that actually need reporting (open and not verified as approved or
	 * whitelisted).
	 *
	 * @param array{new?: array<int, array<string, mixed>>} $ledgerDiff Diff from reconcile().
	 * @return array<int, array<string, mixed>>
	 */
	private function actionableNewEntries( array $ledgerDiff ): array {
		$new = $ledgerDiff['new'] ?? array();
		if ( ! is_array( $new ) ) {
			return array();
		}

		$actionable = array();
		foreach ( $new as $entry ) {
			if ( ! is_array( $entry ) ) {
				continue;
			}
			if ( ( $entry['status'] ?? FindingsLedger::STATUS_OPEN ) !== FindingsLedger::STATUS_OPEN ) {
				continue;
			}
			if ( ( $entry['verify_status'] ?? 'unknown' ) === 'approved' ) {
				continue;
			}
			/**
			 * Unverified findings do not report: without a verdict of the central service a heuristic hit cannot be told apart from
			 * an approval. They appear in the report but trigger no mail. Malware the feed confirmed already has its verdict.
			 */
			if ( ( $entry['verify_status'] ?? 'unknown' ) === ScanStatusEvaluator::VERIFY_UNVERIFIED && empty( $entry['feed_confirmed'] ) ) {
				continue;
			}
			$actionable[] = $entry;
		}

		return $actionable;
	}

	/**
	 * Checks the escalation conditions (rule 2).
	 *
	 * @param array<int, array<string, mixed>> $newEntries New reportable entries.
	 * @param string                           $kind       Scan-Art.
	 * @return array<int, string> Reasons (empty = no escalation).
	 */
	private function priorityReasons( array $newEntries, string $kind ): array {
		$reasons = array();

		if ( $this->looksLikeMassAttack( $newEntries, $kind ) ) {
			$reasons[] = 'mass_new_findings';
		}

		foreach ( $newEntries as $entry ) {
			/**
			 * Only CONFIRMED critical findings escalate to the priority mail: a single unconfirmed heuristic finding is no attack.
			 */
			if ( ( $entry['severity'] ?? '' ) === 'critical' && ! empty( $entry['confirmed'] ) ) {
				$reasons[] = 'new_critical';
				break;
			}
		}

		if ( $kind === FindingsLedger::KIND_FILE ) {
			$uploadsCount = 0;
			foreach ( $newEntries as $entry ) {
				foreach ( $this->entryIdentifiers( $entry ) as $identifier ) {
					if ( strpos( $identifier, '/uploads/' ) !== false ) {
						++$uploadsCount;
						break;
					}
				}
			}
			if ( $uploadsCount >= self::PRIORITY_UPLOADS_THRESHOLD ) {
				$reasons[] = 'uploads_cluster';
			}
		}

		return $reasons;
	}

	/**
	 * Checks whether the set of new findings looks like an attack.
	 *
	 * The plain count is no good for this: a plugin or theme update replaces hundreds of files at once, and every one that
	 * brushes a heuristic counts as a new finding. Exactly this picture, many similar medium level hits in a single package
	 * directory, used to trigger a mail about a suspected attack.
	 *
	 * An attack looks different: it spreads over several packages, drops files outside the package directories or produces
	 * confirmed or high level findings. That is why the number of affected locations counts here, and pure medium/low
	 * heuristics without confirmation no longer escalate.
	 *
	 * @param array<int, array<string, mixed>> $newEntries New entries.
	 * @param string                           $kind       Scan-Art.
	 * @return bool
	 */
	private function looksLikeMassAttack( array $newEntries, string $kind ): bool {
		if ( count( $newEntries ) < self::PRIORITY_NEW_FINDINGS_THRESHOLD ) {
			return false;
		}

		/** Database findings know no package directories: there the count stays the only available measure. */
		if ( $kind !== FindingsLedger::KIND_FILE ) {
			return true;
		}

		/** Unconfirmed heuristic hits below high are no attack indicator, no matter how many there are. */
		if ( ! $this->hasHighOrCritical( $newEntries ) && ! $this->hasConfirmed( $newEntries ) ) {
			return false;
		}

		return count( $this->affectedContainers( $newEntries ) ) >= self::PRIORITY_CONTAINER_THRESHOLD;
	}

	/**
	 * Maps the new findings to their locations.
	 *
	 * Files inside one plugin or theme count together as one location; everything outside these directories counts
	 * individually, because a single foreign file there already needs an explanation.
	 *
	 * @param array<int, array<string, mixed>> $newEntries New entries.
	 * @return array<string, bool> Locations as keys.
	 */
	private function affectedContainers( array $newEntries ): array {
		$container = array();

		foreach ( $newEntries as $entry ) {
			foreach ( $this->entryIdentifiers( $entry ) as $identifier ) {
				$path = (string) $identifier;
				if ( $path === '' ) {
					continue;
				}

				if ( preg_match( '#wp-content/(plugins|themes)/([^/]+)#', $path, $hits ) === 1 ) {
					$container[ $hits[1] . ':' . $hits[2] ] = true;
				} else {
					$container[ 'path:' . $path ] = true;
				}

				break;
			}
		}

		return $container;
	}

	/**
	 * Checks whether at least one new entry is confirmed centrally.
	 *
	 * @param array<int, array<string, mixed>> $newEntries New entries.
	 * @return bool
	 */
	private function hasConfirmed( array $newEntries ): bool {
		foreach ( $newEntries as $entry ) {
			if ( ! empty( $entry['confirmed'] ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Checks whether at least one new finding is high or critical.
	 *
	 * @param array<int, array<string, mixed>> $newEntries New entries.
	 * @return bool
	 */
	private function hasHighOrCritical( array $newEntries ): bool {
		foreach ( $newEntries as $entry ) {
			$severity = $entry['severity'] ?? '';
			if ( $severity === 'high' || $severity === 'critical' ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Sends the priority mail. With a malware verdict of the central service it adds the step that keeps the evidence;
	 * without one it reads like the immediate mail: a signature hit alone proves no attack.
	 *
	 * @param array<string, mixed>             $scanResult Scan result.
	 * @param array<int, array<string, mixed>> $newEntries New entries.
	 * @param string                           $kind       Scan-Art.
	 * @param array<string, mixed>             $settings   Plugin-Settings.
	 */
	private function sendPriorityMail( array $scanResult, array $newEntries, string $kind, array $settings ): void {
		$this->sendAlertMail( $scanResult, $newEntries, $kind, $settings, $this->hasFeedConfirmed( $newEntries ) );
	}

	/**
	 * Sends the immediate mail for new high or critical findings.
	 *
	 * @param array<string, mixed>             $scanResult Scan result.
	 * @param array<int, array<string, mixed>> $newEntries New entries.
	 * @param string                           $kind       Scan-Art.
	 * @param array<string, mixed>             $settings   Plugin-Settings.
	 */
	private function sendImmediateMail( array $scanResult, array $newEntries, string $kind, array $settings ): void {
		$this->sendAlertMail( $scanResult, $newEntries, $kind, $settings, false );
	}

	/**
	 * Builds and sends the alert mail: a plain subject, what was found, how certain each finding is (confirmed by the
	 * central service, unconfirmed, unchecked because the scan stopped at the file) and the next steps for exactly these
	 * groups. No alarm words and no capitals: the reader decides with the facts.
	 *
	 * @param array<string, mixed>             $scanResult Scan result.
	 * @param array<int, array<string, mixed>> $newEntries New entries.
	 * @param string                           $kind       Scan-Art.
	 * @param array<string, mixed>             $settings   Plugin-Settings.
	 * @param bool                             $evidence   Whether to add the step that keeps the evidence (priority mail
	 *                                                     with a malware verdict).
	 */
	private function sendAlertMail( array $scanResult, array $newEntries, string $kind, array $settings, bool $evidence ): void {
		list( $subject, $body ) = $this->composeAlert( $scanResult, $newEntries, $kind, $evidence );

		$body .= self::SEPARATOR . "\n\n";
		$body .= $this->buildNewFindingsBlock( $newEntries );
		$body .= self::SEPARATOR . "\n\n";
		$body .= $this->buildReportBody( $scanResult, $kind );

		if ( $this->sendMail( $subject, $body, $settings ) ) {
			$this->ledger->markNotified( $this->fingerprintsOf( $newEntries ) );
		}
	}

	/**
	 * Subject and opening of the alert mail.
	 *
	 * @param array<string, mixed>             $scanResult Scan result.
	 * @param array<int, array<string, mixed>> $newEntries New entries.
	 * @param string                           $kind       Scan-Art.
	 * @param bool                             $evidence   Whether to add the step that keeps the evidence.
	 * @return array{0: string, 1: string}
	 */
	private function composeAlert( array $scanResult, array $newEntries, string $kind, bool $evidence ): array {
		$host   = $this->getHost();
		$db     = FindingsLedger::KIND_DB === $kind;
		$total  = count( $newEntries );
		$counts = $this->certainty( $scanResult, $newEntries, $kind );

		if ( $counts['confirmed'] > 0 ) {
			$subject = $db
				// translators: 1: host name of the website, 2: number of database entries.
				? sprintf( _n( '[%1$s] Malware Scanner: confirmed finding in %2$d database entry', '[%1$s] Malware Scanner: confirmed findings in %2$d database entries', $counts['confirmed'], 'reportedip-malware-scanner' ), $host, $counts['confirmed'] )
				// translators: 1: host name of the website, 2: number of files.
				: sprintf( _n( '[%1$s] Malware Scanner: confirmed finding in %2$d file', '[%1$s] Malware Scanner: confirmed findings in %2$d files', $counts['confirmed'], 'reportedip-malware-scanner' ), $host, $counts['confirmed'] );
		} elseif ( ! $db && $counts['unchecked'] === $total ) {
			// translators: 1: host name of the website, 2: number of files.
			$subject = sprintf( _n( '[%1$s] Malware Scanner: scan stopped at %2$d file', '[%1$s] Malware Scanner: scan stopped at %2$d files', $total, 'reportedip-malware-scanner' ), $host, $total );
		} else {
			$subject = $db
				// translators: 1: host name of the website, 2: number of database entries.
				? sprintf( _n( '[%1$s] Malware Scanner: %2$d database entry to review', '[%1$s] Malware Scanner: %2$d database entries to review', $total, 'reportedip-malware-scanner' ), $host, $total )
				// translators: 1: host name of the website, 2: number of files.
				: sprintf( _n( '[%1$s] Malware Scanner: %2$d file to review', '[%1$s] Malware Scanner: %2$d files to review', $total, 'reportedip-malware-scanner' ), $host, $total );
		}

		// translators: 1: host name of the website, 2: number of new findings.
		$body  = sprintf( _n( 'The latest scan of %1$s found %2$d new finding.', 'The latest scan of %1$s found %2$d new findings.', $total, 'reportedip-malware-scanner' ), $host, $total ) . "\n\n";
		$body .= __( 'How certain:', 'reportedip-malware-scanner' ) . "\n";
		if ( $counts['confirmed'] > 0 ) {
			// translators: %d: number of findings.
			$body .= '  - ' . sprintf( __( 'Confirmed: %d. The central review classified the content as malware.', 'reportedip-malware-scanner' ), $counts['confirmed'] ) . "\n";
		}
		if ( $counts['unconfirmed'] > 0 ) {
			// translators: %d: number of findings.
			$body .= '  - ' . sprintf( __( 'Unconfirmed: %d. A signature or heuristic matched. This can also be legitimate code.', 'reportedip-malware-scanner' ), $counts['unconfirmed'] ) . "\n";
		}
		if ( $counts['unchecked'] > 0 ) {
			// translators: %d: number of files.
			$body .= '  - ' . sprintf( __( 'Unchecked: %d. The scan stopped at the file, so its content was not checked.', 'reportedip-malware-scanner' ), $counts['unchecked'] ) . "\n";
		}

		$steps = array( $this->reviewHint() );
		if ( $counts['confirmed'] > 0 ) {
			if ( $evidence ) {
				$steps[] = __( 'Before you change anything, make a backup of the site in its current state. It shows how the content got there.', 'reportedip-malware-scanner' );
			}
			$steps[] = __( 'Clean up the confirmed findings: replace an affected file with a clean copy from its original source and remove content that does not belong to the site.', 'reportedip-malware-scanner' );
			$steps[] = __( 'Then change the passwords of the administrator accounts and of the FTP and database access.', 'reportedip-malware-scanner' );
		}
		if ( $counts['unconfirmed'] > 0 ) {
			$steps[] = __( 'For an unconfirmed finding, check whether it belongs to a plugin, theme or setting you use. If it is legitimate, allow it in the findings list so it is not reported again.', 'reportedip-malware-scanner' );
		}
		if ( $counts['unchecked'] > 0 ) {
			$steps[] = __( 'For an unchecked file, look at it yourself. The scan stopped there, often because the file is very large or ended the PHP process. The next scan skips it and continues.', 'reportedip-malware-scanner' );
		}

		$body .= "\n" . __( 'Next steps:', 'reportedip-malware-scanner' ) . "\n";
		foreach ( $steps as $index => $step ) {
			$body .= ( $index + 1 ) . '. ' . $step . "\n";
		}
		$body .= "\n" . __( 'Findings that were already reported are not mailed again.', 'reportedip-malware-scanner' ) . "\n\n";

		return array( $subject, $body );
	}

	/**
	 * Counts the new entries by certainty: confirmed carries a malware verdict of the central service, unchecked is a file
	 * the scan stopped at (its only match in the scan result is scan_aborted), everything else is unconfirmed.
	 *
	 * @param array<string, mixed>             $scanResult Scan result.
	 * @param array<int, array<string, mixed>> $newEntries New entries.
	 * @param string                           $kind       Scan-Art.
	 * @return array{confirmed: int, unconfirmed: int, unchecked: int}
	 */
	private function certainty( array $scanResult, array $newEntries, string $kind ): array {
		$aborted = array();
		if ( FindingsLedger::KIND_FILE === $kind ) {
			foreach ( (array) ( $scanResult['suspicious_files'] ?? array() ) as $file ) {
				if ( ! is_array( $file ) ) {
					continue;
				}
				$types = array_values( array_unique( array_column( array_filter( (array) ( $file['matches'] ?? array() ), 'is_array' ), 'type' ) ) );
				if ( array( 'scan_aborted' ) === $types ) {
					$aborted[ (string) ( $file['file'] ?? '' ) ] = true;
				}
			}
		}

		$counts = array(
			'confirmed'   => 0,
			'unconfirmed' => 0,
			'unchecked'   => 0,
		);
		foreach ( $newEntries as $entry ) {
			if ( $this->hasFeedConfirmed( array( $entry ) ) ) {
				++$counts['confirmed'];
			} elseif ( array() !== array_intersect_key( $aborted, array_flip( $this->entryIdentifiers( $entry ) ) ) ) {
				++$counts['unchecked'];
			} else {
				++$counts['unconfirmed'];
			}
		}

		return $counts;
	}

	/**
	 * Where the reader finds the findings: the dashboard of the host brand, plus the WP-CLI command when the host
	 * registered the commands in this request.
	 *
	 * @return string
	 */
	private function reviewHint(): string {
		$brand  = Runtime::host()->brandName();
		$prefix = Context::prefix();

		if ( $prefix === '' ) {
			// translators: %s: product or company name.
			return sprintf( __( 'Review the findings in the %s dashboard.', 'reportedip-malware-scanner' ), $brand );
		}

		// translators: 1: product or company name, 2: WP-CLI command prefix such as reportedip-scanner.
		return sprintf( __( 'Review the findings in the %1$s dashboard or with `wp %2$s findings list`.', 'reportedip-malware-scanner' ), $brand, $prefix );
	}

	/**
	 * Whether at least one new entry carries a malware verdict of the central service: a rejected verification, or a
	 * feed_confirmed_malware match whose later verification went unanswered.
	 *
	 * @param array<int, array<string, mixed>> $newEntries New entries.
	 * @return bool
	 */
	private function hasFeedConfirmed( array $newEntries ): bool {
		foreach ( $newEntries as $entry ) {
			if ( ( $entry['verify_status'] ?? '' ) === 'rejected' || ! empty( $entry['feed_confirmed'] ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Builds the "new findings" block (location plus severity per entry).
	 *
	 * @param array<int, array<string, mixed>> $newEntries New entries.
	 * @return string
	 */
	private function buildNewFindingsBlock( array $newEntries ): string {
		$block = __( 'New findings since the last check:', 'reportedip-malware-scanner' ) . "\n\n";

		foreach ( $newEntries as $entry ) {
			$severity = $this->severityLabel( (string) ( $entry['severity'] ?? 'medium' ) );
			$severity = function_exists( 'mb_strtolower' ) ? mb_strtolower( $severity, 'UTF-8' ) : strtolower( $severity );
			// translators: 1: location of the finding, 2: severity level such as critical or high.
			$block .= '  - ' . sprintf( __( '%1$s (severity: %2$s)', 'reportedip-malware-scanner' ), $this->formatIdentifiers( $entry ), $severity ) . "\n";
		}

		return $block . "\n";
	}

	/**
	 * Returns the existing report body matching the scan kind.
	 *
	 * @param array<string, mixed> $scanResult Scan result.
	 * @param string               $kind       Scan-Art.
	 * @return string
	 */
	private function buildReportBody( array $scanResult, string $kind ): string {
		if ( $kind === FindingsLedger::KIND_DB ) {
			return (string) $this->reportGenerator->generate_database_email_report( $scanResult );
		}

		return (string) $this->reportGenerator->generate_email_report( $scanResult );
	}

	/**
	 * Sends a plain text mail to all recipients.
	 *
	 * Recipients and headers follow the alert mail logic of the host: the brand support address plus an optionally
	 * configured extra address, content type text/plain; charset=UTF-8.
	 *
	 * @param string               $subject  Subject.
	 * @param string               $body     Plaintext-Body.
	 * @param array<string, mixed> $settings Plugin-Settings.
	 * @return bool True when at least one mail was accepted.
	 */
	private function sendMail( string $subject, string $body, array $settings ): bool {
		$toAddresses = Runtime::host()->notificationRecipients();
		$additional  = $this->setting( $settings, 'notification_email' );
		if ( ! empty( $additional ) ) {
			$additionalEmail = sanitize_email( (string) $additional );
			if ( is_email( $additionalEmail ) ) {
				$toAddresses[] = $additionalEmail;
			}
		}

		$headers = array(
			'Content-Type: text/plain; charset=UTF-8',
			'From: ' . get_bloginfo( 'name' ) . ' <wordpress@' . wp_parse_url( get_site_url(), PHP_URL_HOST ) . '>',
		);

		$sent = false;
		foreach ( array_unique( $toAddresses ) as $email ) {
			if ( wp_mail( $email, $subject, $body, $headers ) ) {
				$sent = true;
			}
		}

		return $sent;
	}

	/**
	 * Groups ledger entries by severity (most severe first).
	 *
	 * @param array<string, array<string, mixed>> $entries Entries keyed by fingerprint.
	 * @return array<string, array<int, array<string, mixed>>>
	 */
	private function groupBySeverity( array $entries ): array {
		$order   = array( 'critical', 'high', 'medium', 'low', 'info' );
		$grouped = array();

		foreach ( $order as $severity ) {
			$grouped[ $severity ] = array();
		}

		foreach ( $entries as $entry ) {
			$severity = (string) ( $entry['severity'] ?? 'medium' );
			if ( ! isset( $grouped[ $severity ] ) ) {
				$severity = 'medium';
			}
			$grouped[ $severity ][] = $entry;
		}

		return array_filter(
			$grouped,
			static function ( array $items ): bool {
				return count( $items ) > 0;
			}
		);
	}

	/**
	 * Display label of a severity level.
	 *
	 * @param string $severity Severity level.
	 * @return string
	 */
	private function severityLabel( string $severity ): string {
		$labels = array(
			'critical' => __( 'Critical', 'reportedip-malware-scanner' ),
			'high'     => __( 'High', 'reportedip-malware-scanner' ),
			'medium'   => __( 'Medium', 'reportedip-malware-scanner' ),
			'low'      => __( 'Low', 'reportedip-malware-scanner' ),
			'info'     => __( 'Info', 'reportedip-malware-scanner' ),
		);

		return $labels[ $severity ] ?? $severity;
	}

	/**
	 * Formats the locations of an entry as a comma separated list.
	 *
	 * @param array<string, mixed> $entry Ledger entry.
	 * @return string
	 */
	private function formatIdentifiers( array $entry ): string {
		$identifiers = $this->entryIdentifiers( $entry );
		if ( count( $identifiers ) === 0 ) {
			return __( 'unknown location', 'reportedip-malware-scanner' );
		}

		return implode( ', ', $identifiers );
	}

	/**
	 * Returns the locations of an entry as a string list.
	 *
	 * @param array<string, mixed> $entry Ledger entry.
	 * @return array<int, string>
	 */
	private function entryIdentifiers( array $entry ): array {
		$raw = $entry['path_or_identifiers'] ?? array();
		if ( ! is_array( $raw ) ) {
			return array();
		}

		return array_values( array_map( 'strval', $raw ) );
	}

	/**
	 * Extracts the fingerprints of an entry list.
	 *
	 * @param array<int, array<string, mixed>> $entries Entries.
	 * @return array<int, string>
	 */
	private function fingerprintsOf( array $entries ): array {
		$fingerprints = array();
		foreach ( $entries as $entry ) {
			$fingerprint = (string) ( $entry['fingerprint'] ?? '' );
			if ( $fingerprint !== '' ) {
				$fingerprints[] = $fingerprint;
			}
		}

		return $fingerprints;
	}

	/**
	 * Host name of the website for subject lines.
	 *
	 * @return string
	 */
	private function getHost(): string {
		$home = home_url();
		$host = wp_parse_url( $home, PHP_URL_HOST );

		if ( is_string( $host ) && $host !== '' ) {
			return $host;
		}

		return $home;
	}

	/**
	 * Reads one engine setting: the passed settings win, otherwise the host value.
	 *
	 * @param array<string, mixed> $settings Resolved settings.
	 * @param string               $key      Engine setting key (auto_email, notification_email).
	 * @return mixed
	 */
	private function setting( array $settings, string $key ) {
		return array_key_exists( $key, $settings ) ? $settings[ $key ] : Settings::get( $key );
	}

	/**
	 * Resolves the settings: a passed array wins, otherwise the provider.
	 *
	 * @param array<string, mixed> $settings Passed settings.
	 * @return array<string, mixed>
	 */
	private function resolveSettings( array $settings ): array {
		if ( count( $settings ) > 0 || $this->settingsProvider === null ) {
			return $settings;
		}

		$provided = call_user_func( $this->settingsProvider );

		return is_array( $provided ) ? $provided : array();
	}
}
