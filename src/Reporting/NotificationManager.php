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
 * - Rule 2 (checked first): attack escalation. Many new findings, a new critical finding or an uploads cluster lead to a
 * priority mail. It speaks of a suspected attack with action steps only when the central service confirmed at least one
 * finding as malware; otherwise it reads like the rule 1 mail.
 * - Rule 1: new high or critical findings lead to an immediate mail with a "new findings" block.
 * - Rule 3: only known findings lead to no mail.
 * - Rule 4: only new low or medium findings lead to no mail (they land in the weekly digest).
 *
 * All mails are plain text with a calm tone and no emojis; the texts are English with a German catalog.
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
	 * Skipped (return false) when the ledger has no open entries.
	 *
	 * @param array<string, mixed> $settings Plugin-Settings.
	 * @return bool True when a mail was sent.
	 */
	public function sendWeeklyDigest( array $settings ): bool {
		$settings    = $this->resolveSettings( $settings );
		$openEntries = $this->ledger->getOpenEntries();

		if ( count( $openEntries ) === 0 ) {
			return false;
		}

		$resolvedCount = count( $this->ledger->getResolvedThisWeek() );
		$host          = $this->getHost();

		// translators: %s: host name of the website.
		$subject = sprintf( __( 'Weekly overview of open findings: %s', 'reportedip-malware-scanner' ), $host );

		$body = '=== ' . __( 'Weekly overview of open findings', 'reportedip-malware-scanner' ) . " ===\n\n";
		// translators: %s: host name or address of the website.
		$body .= sprintf( __( 'Website: %s', 'reportedip-malware-scanner' ), $host ) . "\n";
		// translators: %d: number of open findings.
		$body .= sprintf( __( 'Open findings in total: %d', 'reportedip-malware-scanner' ), count( $openEntries ) ) . "\n";
		// translators: %d: number of findings resolved in the last 7 days.
		$body .= sprintf( __( 'Resolved in the last 7 days: %d', 'reportedip-malware-scanner' ), $resolvedCount ) . "\n";
		$body .= "\n" . self::SEPARATOR . "\n\n";

		foreach ( $this->groupBySeverity( $openEntries ) as $severity => $entries ) {
			$label = $this->severityLabel( $severity );
			$body .= '--- ' . ( function_exists( 'mb_strtoupper' ) ? mb_strtoupper( $label, 'UTF-8' ) : strtoupper( $label ) ) . ' (' . count( $entries ) . ") ---\n";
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
	 * Sends the priority mail on suspected attack.
	 *
	 * The attack wording with its password advice needs a malware verdict of the central service. Without one the
	 * escalation stays, but the mail reads like the immediate review mail: a signature hit alone proves no attack.
	 *
	 * @param array<string, mixed>             $scanResult Scan result.
	 * @param array<int, array<string, mixed>> $newEntries New entries.
	 * @param string                           $kind       Scan-Art.
	 * @param array<string, mixed>             $settings   Plugin-Settings.
	 */
	private function sendPriorityMail( array $scanResult, array $newEntries, string $kind, array $settings ): void {
		if ( ! $this->hasFeedConfirmed( $newEntries ) ) {
			$this->sendImmediateMail( $scanResult, $newEntries, $kind, $settings );
			return;
		}

		$host = $this->getHost();

		// translators: %s: host name of the website.
		$subject = sprintf( __( '[URGENT] Suspected attack: %s', 'reportedip-malware-scanner' ), $host );

		$body = __( 'Hello,', 'reportedip-malware-scanner' ) . "\n\n";
		// translators: %s: host name of the website.
		$body .= sprintf( __( 'During the latest security check of your website %s, several new suspicious findings were detected. The pattern of the findings points to a possible attack. Please stay calm. The following steps will clear things up quickly.', 'reportedip-malware-scanner' ), $host ) . "\n\n";
		$body .= __( 'Please do the following now:', 'reportedip-malware-scanner' ) . "\n\n";
		$body .= '1. ' . __( 'Change the passwords of all administrator accounts and of the FTP and database access.', 'reportedip-malware-scanner' ) . "\n";
		$body .= '2. ' . __( 'Do not delete any files or content yet. They are needed to analyse what happened.', 'reportedip-malware-scanner' ) . "\n";
		$body .= '3. ' . __( 'Create a full backup of the website so the current state is saved for the analysis.', 'reportedip-malware-scanner' ) . "\n";
		$body .= '4. ' . $this->reviewHint() . "\n\n";
		$body .= self::SEPARATOR . "\n\n";
		$body .= $this->buildNewFindingsBlock( $newEntries );
		$body .= self::SEPARATOR . "\n\n";
		$body .= $this->buildReportBody( $scanResult, $kind );

		if ( $this->sendMail( $subject, $body, $settings ) ) {
			$this->ledger->markNotified( $this->fingerprintsOf( $newEntries ) );
		}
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
		$host = $this->getHost();

		if ( $this->hasFeedConfirmed( $newEntries ) ) {
			/** At least one finding the central service confirmed as malware: clear warning. */
			// translators: %s: host name of the website.
			$subject = sprintf( __( '[Security warning] Confirmed malware: %s', 'reportedip-malware-scanner' ), $host );

			$body = __( 'Hello,', 'reportedip-malware-scanner' ) . "\n\n";
			// translators: %s: host name of the website.
			$body .= sprintf( __( 'During the latest security check of your website %s, at least one confirmed malware finding was detected. Please review the report soon. Findings that are already known will not be reported again.', 'reportedip-malware-scanner' ), $host ) . "\n\n";
		} else {
			/** Only unconfirmed high or critical findings: phrase it in a de-escalating way. */
			$subject = sprintf(
				// translators: 1: number of new findings, 2: site name.
				_n( '[Security report] %2$s: %1$d new finding to review', '[Security report] %2$s: %1$d new findings to review', count( $newEntries ), 'reportedip-malware-scanner' ),
				count( $newEntries ),
				get_bloginfo( 'name' )
			);

			$body = __( 'Hello,', 'reportedip-malware-scanner' ) . "\n\n";
			// translators: %s: host name of the website.
			$body .= sprintf( __( 'During the latest security check of your website %s, new findings were detected that need a review. They are not confirmed malware. Often they are false alarms from legitimate plugin functions. A review is still advisable. Findings that are already known will not be reported again.', 'reportedip-malware-scanner' ), $host ) . "\n\n";
		}

		$body .= $this->reviewHint() . "\n\n";
		$body .= $this->buildNewFindingsBlock( $newEntries );
		$body .= self::SEPARATOR . "\n\n";
		$body .= $this->buildReportBody( $scanResult, $kind );

		if ( $this->sendMail( $subject, $body, $settings ) ) {
			$this->ledger->markNotified( $this->fingerprintsOf( $newEntries ) );
		}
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
