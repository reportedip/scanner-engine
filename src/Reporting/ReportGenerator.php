<?php
/**
 * Report generator for scan results (HTML and mail formats).
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Reporting
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

namespace ReportedIP\Scanner\Engine\Reporting;

use ReportedIP\Scanner\Engine\ScanStatusEvaluator;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Generates reports from scan results.
 *
 * Generates formatted reports for scan results in HTML and mail formats, with widget summaries and detailed threat
 * analysis.
 *
 * The public API keeps the snake_case method names of the legacy class, so a class alias shim in the host stays backward
 * compatible.
 */
class ReportGenerator {

	/**
	 * @var WhitelistManager|null Whitelist manager (created lazily, injectable through the
	 *                            constructor for tests and the host).
	 */
	private $whitelist_manager;

	/**
	 * Whether the HTML goes into a file: without selection boxes and buttons, grouped findings open.
	 *
	 * @var bool
	 */
	private $static = false;

	/**
	 * @param WhitelistManager|null $whitelist_manager Optional manager (dependency injection).
	 */
	public function __construct( ?WhitelistManager $whitelist_manager = null ) {
		$this->whitelist_manager = $whitelist_manager;
	}

	/**
	 * Switches the HTML reports to the static form for a file, or back to the dashboard form.
	 *
	 * @param bool $enabled Static form.
	 * @return void
	 */
	public function set_static( bool $enabled ): void {
		$this->static = $enabled;
	}

	/**
	 * Markup of a control that only works in the dashboard; empty in the static form.
	 *
	 * @param string $html Control markup.
	 * @return string
	 */
	private function control( string $html ): string {
		return $this->static ? '' : $html;
	}

	/**
	 * Gets the whitelist manager lazily: the view still instantiates the generator without arguments.
	 *
	 * @return WhitelistManager
	 */
	private function get_whitelist_manager() {
		if ( $this->whitelist_manager === null ) {
			$this->whitelist_manager = new WhitelistManager();
		}

		return $this->whitelist_manager;
	}

	/**
	 * Generate complete HTML report
	 *
	 * @param array $scan_result Scan result data
	 * @return string HTML report
	 */
	public function generate_html_report( $scan_result ) {
		if ( empty( $scan_result ) ) {
			return '<p>' . esc_html__( 'No scan data available.', 'reportedip-malware-scanner' ) . '</p>';
		}

		/**
		 * Hide findings that are already approved: the report is regenerated from the STORED scan result, so without this filter
		 * freshly whitelisted findings would show up again when the report is reopened, until the next scan runs.
		 */
		if ( ! empty( $scan_result['suspicious_files'] ) && is_array( $scan_result['suspicious_files'] ) ) {
			$scan_result['suspicious_files'] = $this->filter_whitelisted_findings( $scan_result['suspicious_files'] );
		}

		$html  = '<div class="cl-malware-report">';
		$html .= $this->generate_summary_section( $scan_result );
		if ( ! empty( $scan_result['suspicious_files'] ) ) {
			$html .= $this->generate_threats_section( $scan_result['suspicious_files'] );
		}

		$html .= $this->generate_scan_details( $scan_result );
		$html .= '</div>';
		return $html;
	}

	/**
	 * Removes findings that were approved in the meantime and marks hash drift.
	 *
	 * A finding drops out when its stored scan hash or the current file hash is approved. If it stays although its path is
	 * on the user whitelist, the file changed since the approval and the finding gets the drift marker for the hint in the
	 * finding box.
	 *
	 * @param array<int, array<string, mixed>> $suspicious_files Findings from the scan result.
	 * @return array<int, array<string, mixed>> Filtered findings.
	 */
	private function filter_whitelisted_findings( $suspicious_files ) {
		$manager           = $this->get_whitelist_manager();
		$whitelisted_paths = $manager->get_user_whitelisted_paths();

		$kept = array();
		foreach ( $suspicious_files as $file ) {
			if ( ! is_array( $file ) ) {
				continue;
			}

			$stored_hash = isset( $file['hash'] ) ? (string) $file['hash'] : '';
			if ( $stored_hash !== '' && $manager->is_hash_whitelisted( $stored_hash ) ) {
				continue;
			}

			$relative     = isset( $file['file'] ) ? (string) $file['file'] : '';
			$absolute     = $relative !== '' ? ABSPATH . ltrim( $relative, '/\\' ) : '';
			$current_hash = ( $absolute !== '' && is_file( $absolute ) ) ? md5_file( $absolute ) : false;
			if ( $current_hash !== false && $manager->is_hash_whitelisted( $current_hash ) ) {
				continue;
			}

			$normalized = ltrim( wp_normalize_path( $relative ), '/' );
			if ( $normalized !== '' && isset( $whitelisted_paths[ $normalized ] ) ) {
				$file['whitelist_drift'] = true;
			}

			$kept[] = $file;
		}

		return $kept;
	}

	/**
	 * Generate summary section
	 *
	 * @param array $scan_result Scan result data
	 * @return string HTML summary
	 */
	private function generate_summary_section( $scan_result ) {
		$status        = isset( $scan_result['status'] ) ? $scan_result['status'] : 'unknown';
		$threat_count  = ! empty( $scan_result['suspicious_files'] ) ? count( $scan_result['suspicious_files'] ) : 0;
		$scanned_files = isset( $scan_result['scanned_files'] ) ? $scan_result['scanned_files'] : 0;
		$status_badge  = $this->format_status_badge( $status );
		$html          = '<div class="cl-report-summary cl-report-summary-' . $this->get_status_variant( $status ) . '">';
		$html         .= '<h3>' . esc_html__( 'Scan summary', 'reportedip-malware-scanner' ) . ' ' . $status_badge . '</h3>';
		$html         .= '<table class="cl-report-table">';
		$html         .= '<tr><td><strong>' . esc_html__( 'Status:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . esc_html( $this->status_label( $status ) ) . '</td></tr>';
		$html         .= '<tr><td><strong>' . esc_html__( 'Scanned files:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . number_format( $scanned_files ) . '</td></tr>';
		$html         .= '<tr><td><strong>' . esc_html__( 'Threats found:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . number_format( $threat_count ) . '</td></tr>';
		if ( isset( $scan_result['execution_time'] ) ) {
			$html .= '<tr><td><strong>' . esc_html__( 'Execution time:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . esc_html( $scan_result['execution_time'] ) . 's</td></tr>';
		}

		if ( isset( $scan_result['timestamp'] ) ) {
			$html .= '<tr><td><strong>' . esc_html__( 'Scan date:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . esc_html( $scan_result['timestamp'] ) . '</td></tr>';
		}

		$html .= '</table>';
		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate threats section with grouping and prioritization
	 *
	 * @param array $suspicious_files Array of suspicious files
	 * @return string HTML threats list
	 */
	private function generate_threats_section( $suspicious_files ) {
		$grouped = $this->group_threats_by_context( $suspicious_files );
		$html    = '<div class="cl-report-threats cl-report-section">';
		$html   .= '<h3>' . esc_html__( 'Detected threats', 'reportedip-malware-scanner' ) . '</h3>';
		$html   .= $this->control( $this->generate_whitelist_controls() );
		if ( ! empty( $grouped['critical'] ) ) {
			$html .= $this->generate_critical_threats_section( $grouped['critical'] );
		}

		if ( ! empty( $grouped['plugins'] ) ) {
			$html .= $this->generate_plugin_groups_section( $grouped['plugins'] );
		}

		if ( ! empty( $grouped['other'] ) ) {
			$html .= $this->generate_other_threats_section( $grouped['other'] );
		}

		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate whitelist controls
	 *
	 * @return string HTML whitelist controls
	 */
	private function generate_whitelist_controls() {
		$html  = '<div class="cl-whitelist-controls cl-report-controls">';
		$html .= '<p class="cl-report-controls-title"><strong>' . esc_html__( 'Whitelist management:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html__( 'Select files to mark them as false alarms.', 'reportedip-malware-scanner' ) . '</p>';
		$html .= '<div class="cl-report-actions">';
		$html .= '<button type="button" id="cl-select-all-threats" class="button cl-report-btn">' . esc_html__( 'Select all', 'reportedip-malware-scanner' ) . '</button>';
		$html .= '<button type="button" id="cl-deselect-all-threats" class="button cl-report-btn">' . esc_html__( 'Deselect all', 'reportedip-malware-scanner' ) . '</button>';
		$html .= '<button type="button" id="cl-add-to-whitelist-btn" class="button cl-report-btn cl-report-btn-primary" disabled>' . esc_html__( 'Add selection to whitelist', 'reportedip-malware-scanner' ) . '</button>';
		$html .= '<button type="button" id="cl-generate-export-btn" class="button cl-report-btn" disabled>' . esc_html__( 'Generate export list', 'reportedip-malware-scanner' ) . '</button>';
		$html .= '</div>';
		$html .= '<p class="cl-report-hint">' . esc_html__( 'Select trusted files and add them to the whitelist, or create a list to send to support.', 'reportedip-malware-scanner' ) . '</p>';
		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate single file threat box
	 *
	 * @param array $file File data with matches
	 * @return string HTML threat box
	 */
	private function generate_file_threat_box( $file ) {
		$file_path     = isset( $file['file'] ) ? $file['file'] : __( 'Unknown', 'reportedip-malware-scanner' );
		$file_hash     = isset( $file['hash'] ) ? $file['hash'] : '';
		$matches       = isset( $file['matches'] ) ? $file['matches'] : array();
		$severity      = $this->get_highest_severity( $matches );
		$file_basename = basename( $file_path );
		$signature_ids = array();
		foreach ( $matches as $match ) {
			if ( isset( $match['type'] ) ) {
				$signature_ids[] = $match['type'];
			}
		}
		$signatures_json = ! empty( $signature_ids ) ? esc_attr( wp_json_encode( array_unique( $signature_ids ) ) ) : '[]';

		/**
		 * Include the finding details (line plus code excerpt) in the JSON export, so an exported finding can be debugged
		 * without file access.
		 */
		$match_details = array();
		foreach ( $matches as $match ) {
			$match_details[] = array(
				'line'          => isset( $match['line'] ) ? (int) $match['line'] : 0,
				'severity'      => isset( $match['severity'] ) ? (string) $match['severity'] : 'medium',
				'description'   => isset( $match['description'] ) ? (string) $match['description'] : '',
				'customer_note' => isset( $match['customer_note'] ) ? (string) $match['customer_note'] : '',
				'code'          => isset( $match['context'] ) ? mb_substr( (string) $match['context'], 0, 500 ) : '',
			);
		}
		$matches_json = ! empty( $match_details ) ? esc_attr( wp_json_encode( $match_details ) ) : '[]';

		$html  = '<div class="cl-threat-box cl-report-finding' . $this->get_finding_class( $severity ) . '">';
		$html .= '<div class="cl-report-finding-head">';
		$html .= $this->control( '<input type="checkbox" class="cl-whitelist-checkbox cl-report-checkbox" data-filepath="' . esc_attr( $file_path ) . '" data-hash="' . esc_attr( $file_hash ) . '" data-filename="' . esc_attr( $file_basename ) . '" data-signatures=\'' . $signatures_json . '\' data-matches=\'' . $matches_json . '\'>' );
		$html .= '<div class="cl-report-finding-body">';
		$html .= '<h4>' . esc_html( $file_path ) . ' ' . $this->format_threat_severity( $severity ) . '</h4>';
		$html .= '</div>';
		$html .= '</div>';
		if ( isset( $file['size'] ) ) {
			$html .= '<p class="cl-report-meta">' . esc_html__( 'Size:', 'reportedip-malware-scanner' ) . ' ' . size_format( $file['size'] ) . '</p>';
		}

		if ( isset( $file['modified'] ) ) {
			$html .= '<p class="cl-report-meta">' . esc_html__( 'Modified:', 'reportedip-malware-scanner' ) . ' ' . esc_html( $file['modified'] ) . '</p>';
		}

		if ( isset( $file['hash'] ) && ! empty( $file['hash'] ) ) {
			$html .= '<p class="cl-report-meta">' . esc_html__( 'Hash (MD5):', 'reportedip-malware-scanner' ) . ' <code class="cl-report-inline-code">' . esc_html( $file['hash'] ) . '</code></p>';
		}

		if ( isset( $file['hash_verified'] ) && isset( $file['hash_source'] ) ) {
			$html .= $this->generate_hash_verification_badge( $file['hash_verified'], $file['hash_source'] );
		}

		if ( ! empty( $file['whitelist_drift'] ) ) {
			$html .= '<p class="cl-report-meta cl-report-whitelist-note">' . esc_html__( 'Note: This file was already on the whitelist but has changed since then (checksum differs). Please review it and approve it again if needed.', 'reportedip-malware-scanner' ) . '</p>';
		}

		$html .= '<div class="cl-threat-matches">';
		foreach ( $matches as $match ) {
			$html .= $this->generate_match_detail( $match );
		}
		$html .= '</div>';
		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate match detail
	 *
	 * @param array $hit Match data
	 * @return string HTML match detail
	 */
	private function generate_match_detail( $hit ) {
		$type        = isset( $hit['type'] ) ? $hit['type'] : 'unknown';
		$severity    = isset( $hit['severity'] ) ? $hit['severity'] : 'medium';
		$line        = isset( $hit['line'] ) ? $hit['line'] : 0;
		$description = isset( $hit['description'] ) ? $hit['description'] : __( 'Suspicious pattern detected.', 'reportedip-malware-scanner' );
		$context     = isset( $hit['context'] ) ? $hit['context'] : '';

		/**
		 * Feed confirmed malware carries the customer facing plain text written by the review server (customer_note or
		 * description). Show it clearly labelled and without duplication.
		 */
		$customer_note = isset( $hit['customer_note'] ) ? trim( (string) $hit['customer_note'] ) : '';
		if ( $customer_note === '' && $type === 'feed_confirmed_malware' ) {
			$customer_note = trim( (string) $description );
		}

		$html  = '<div class="cl-match cl-report-match">';
		$html .= '<div class="cl-report-match-head">';
		$html .= $this->format_threat_severity( $severity ) . ' ';
		if ( $type === 'feed_confirmed_malware' ) {
			$html .= '<strong>' . esc_html__( 'Centrally confirmed malware file', 'reportedip-malware-scanner' ) . '</strong>';
		} else {
			$html .= '<strong>' . esc_html( $description ) . '</strong>';
			// translators: %d: line number in the file.
			$html .= ' <span class="cl-report-match-line">' . sprintf( esc_html__( '(Line %d)', 'reportedip-malware-scanner' ), $line ) . '</span>';
		}
		$html .= '</div>';
		if ( $type === 'feed_confirmed_malware' && $customer_note !== '' ) {
			$html .= '<p class="cl-report-text"><strong>' . esc_html__( 'Note for you:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html( $customer_note )
				. ' <span class="cl-report-ai-note">' . esc_html__( '(automatically AI-generated, have our team check it if in doubt)', 'reportedip-malware-scanner' ) . '</span></p>';
		}
		if ( ! empty( $context ) ) {
			$html .= '<pre class="cl-report-code">' . esc_html( $context ) . '</pre>';
		}

		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate scan details section
	 *
	 * @param array $scan_result Scan result data
	 * @return string HTML scan details
	 */
	private function generate_scan_details( $scan_result ) {
		$html  = '<div class="cl-report-details">';
		$html .= '<h4>' . esc_html__( 'Scan details', 'reportedip-malware-scanner' ) . '</h4>';
		if ( ! empty( $scan_result['scan_paths'] ) ) {
			$html .= '<p><strong>' . esc_html__( 'Scanned paths:', 'reportedip-malware-scanner' ) . '</strong></p>';
			$html .= '<ul>';
			foreach ( $scan_result['scan_paths'] as $path ) {
				$html .= '<li>' . esc_html( $path ) . '</li>';
			}
			$html .= '</ul>';
		}

		if ( ! empty( $scan_result['options'] ) ) {
			$html .= '<p><strong>' . esc_html__( 'Scan options:', 'reportedip-malware-scanner' ) . '</strong></p>';
			$html .= '<ul>';
			$html .= '<li>' . esc_html__( 'Sensitivity:', 'reportedip-malware-scanner' ) . ' ' . esc_html( $scan_result['options']['sensitivity'] ) . '</li>';
			$html .= '<li>' . esc_html__( 'Scan uploads:', 'reportedip-malware-scanner' ) . ' ' . ( $scan_result['options']['scan_uploads'] ? esc_html__( 'Yes', 'reportedip-malware-scanner' ) : esc_html__( 'No', 'reportedip-malware-scanner' ) ) . '</li>';
			$html .= '</ul>';
		}

		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate widget summary
	 *
	 * @param array $scan_result Scan result data
	 * @param array $next_scan_info Next scan information (optional)
	 * @return string HTML widget summary
	 */
	public function generate_summary_widget( $scan_result, $next_scan_info = null ) {
		if ( empty( $scan_result ) ) {
			return '<p>' . esc_html__( 'No current scan available. Click "Start scan" to begin.', 'reportedip-malware-scanner' ) . '</p>';
		}

		$status        = isset( $scan_result['status'] ) ? $scan_result['status'] : 'unknown';
		$threat_count  = ! empty( $scan_result['suspicious_files'] ) ? count( $scan_result['suspicious_files'] ) : 0;
		$timestamp     = isset( $scan_result['timestamp'] ) ? $scan_result['timestamp'] : '';
		$scanned_files = isset( $scan_result['scanned_files'] ) ? $scan_result['scanned_files'] : 0;
		$visuals       = $this->status_visuals( $status );
		$status_icon   = $visuals['icon'];
		$status_color  = $visuals['color'];

		/**
		 * Separate counters: findings confirmed centrally or by signature versus unconfirmed findings to review.
		 */
		$confirmed_count = 0;
		if ( $threat_count > 0 ) {
			foreach ( $scan_result['suspicious_files'] as $sf ) {
				if ( is_array( $sf ) && ScanStatusEvaluator::isConfirmedFile( $sf ) ) {
					++$confirmed_count;
				}
			}
		}
		$review_count = $threat_count - $confirmed_count;

		$html  = '<div class="cl-widget-summary">';
		$html .= '<div class="cl-report-widget-status">';
		$html .= '<div class="cl-report-widget-icon" style="color: ' . $status_color . ';">' . $status_icon . '</div>';
		$html .= '<div class="cl-report-widget-info">';
		$html .= '<h3 style="color: ' . $status_color . ';">' . esc_html( $this->status_label( $status ) ) . '</h3>';
		$html .= '<p class="cl-report-widget-meta">' . esc_html__( 'Last scan:', 'reportedip-malware-scanner' ) . ' ' . esc_html( $timestamp ) . '</p>';
		if ( $scanned_files > 0 ) {
			$html .= '<p class="cl-report-widget-meta">' . esc_html__( 'Scanned files:', 'reportedip-malware-scanner' ) . ' ' . number_format( $scanned_files ) . '</p>';
		}

		$html .= '</div>';
		$html .= '</div>';
		if ( $status === 'timeout' ) {
			$html .= '<div class="cl-report-notice cl-report-notice-warning">';
			$html .= '<strong>' . esc_html__( 'Scan incomplete', 'reportedip-malware-scanner' ) . '</strong>';
			$html .= '<p>' . esc_html__( 'The last scan did not finish and will resume automatically.', 'reportedip-malware-scanner' ) . '</p>';
			$html .= '</div>';
		}

		if ( $threat_count > 0 ) {
			if ( $confirmed_count > 0 ) {
				$html .= '<div class="cl-report-notice cl-report-notice-danger">';
				// translators: %d: number of confirmed malware findings.
				$html .= '<strong>' . esc_html( sprintf( _n( '%d confirmed malware finding', '%d confirmed malware findings', $confirmed_count, 'reportedip-malware-scanner' ), $confirmed_count ) ) . '</strong>';
				$html .= '<p>' . esc_html__( 'Please review the full report soon.', 'reportedip-malware-scanner' ) . '</p>';
				$html .= '</div>';
			}
			if ( $review_count > 0 ) {
				$html .= '<div class="cl-report-notice cl-report-notice-warning">';
				// translators: %d: number of findings that need a review.
				$html .= '<strong>' . esc_html( sprintf( _n( '%d finding to review', '%d findings to review', $review_count, 'reportedip-malware-scanner' ), $review_count ) ) . '</strong>';
				$html .= '<p>' . esc_html__( 'No confirmed malware. These are often false alarms from legitimate plugin functions.', 'reportedip-malware-scanner' ) . '</p>';
				$html .= '</div>';
			}

			$rank = array(
				'low'      => 1,
				'medium'   => 2,
				'high'     => 3,
				'critical' => 4,
			);
			$sev  = array(
				'critical' => 0,
				'high'     => 0,
				'medium'   => 0,
				'low'      => 0,
			);
			foreach ( $scan_result['suspicious_files'] as $sf ) {
				$best     = 'low';
				$bestRank = 0;
				if ( ! empty( $sf['matches'] ) && is_array( $sf['matches'] ) ) {
					foreach ( $sf['matches'] as $m ) {
						$s = isset( $m['severity'] ) ? (string) $m['severity'] : 'medium';
						$r = isset( $rank[ $s ] ) ? $rank[ $s ] : 2;
						if ( $r > $bestRank ) {
							$bestRank = $r;
							$best     = $s;
						}
					}
				}
				++$sev[ $best ];
			}
			$html .= $this->summary_breakdown_html(
				array(
					array(
						'label' => __( 'Critical', 'reportedip-malware-scanner' ),
						'count' => $sev['critical'],
						'mod'   => 'critical',
					),
					array(
						'label' => __( 'High', 'reportedip-malware-scanner' ),
						'count' => $sev['high'],
						'mod'   => 'high',
					),
					array(
						'label' => __( 'Medium', 'reportedip-malware-scanner' ),
						'count' => $sev['medium'],
						'mod'   => 'medium',
					),
					array(
						'label' => __( 'Low', 'reportedip-malware-scanner' ),
						'count' => $sev['low'],
						'mod'   => 'low',
					),
				)
			);
		}

		if ( $next_scan_info && ! empty( $next_scan_info['next_scan_time'] ) ) {
			$html .= '<div class="cl-report-infobox">';
			$html .= '<p><strong>' . esc_html__( 'Next automatic scan:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html( $next_scan_info['next_scan_time'] ) . '</p>';
			$html .= '<p><strong>' . esc_html__( 'Scan frequency:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html( $next_scan_info['frequency_label'] ) . '</p>';
			$html .= '</div>';
		}

		$html .= '<div class="cl-report-note">';
		$html .= '<p>';
		$html .= '<strong>' . esc_html__( 'What is the malware scanner?', 'reportedip-malware-scanner' ) . '</strong><br>';
		$html .= esc_html__( 'The malware scanner automatically searches PHP files for suspicious patterns, obfuscated code and known malware signatures.', 'reportedip-malware-scanner' ) . ' ';
		$html .= esc_html__( 'When threats are found, notifications are sent to the admins automatically.', 'reportedip-malware-scanner' );
		$html .= '</p>';
		$html .= '</div>';
		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate progress widget for a running chunked file scan
	 *
	 * Markup style like generate_summary_widget(); the progress comes from the ScanState array of the ScanController.
	 *
	 * @param array<string, mixed> $state Scan state (scanned_files, total_files, phase)
	 * @return string HTML progress widget
	 */
	public function generate_progress_widget( array $state ) {
		$scanned = isset( $state['scanned_files'] ) ? (int) $state['scanned_files'] : 0;
		$total   = isset( $state['total_files'] ) ? (int) $state['total_files'] : 0;
		$phase   = isset( $state['phase'] ) ? (string) $state['phase'] : '';

		$phase_labels = array(
			'enumerating' => __( 'Collecting files', 'reportedip-malware-scanner' ),
			'scanning'    => __( 'Checking files', 'reportedip-malware-scanner' ),
			'verifying'   => __( 'Verifying findings', 'reportedip-malware-scanner' ),
			'finalizing'  => __( 'Compiling the result', 'reportedip-malware-scanner' ),
		);
		$phase_label  = isset( $phase_labels[ $phase ] ) ? $phase_labels[ $phase ] : __( 'Scan is running', 'reportedip-malware-scanner' );

		$html  = '<div class="cl-widget-summary cl-scan-progress">';
		$html .= '<div class="cl-report-widget-status">';
		$html .= '<div class="cl-report-widget-icon"><div class="cl-custom-spinner"></div></div>';
		$html .= '<div class="cl-report-widget-info">';
		$html .= '<h3 style="color: var(--cl-primary, #FF6800);">' . esc_html__( 'Scan running', 'reportedip-malware-scanner' ) . '</h3>';
		if ( $total > 0 ) {
			// translators: 1: number of files checked so far, 2: total number of files.
			$html .= '<p class="cl-report-widget-meta">' . sprintf( esc_html__( '%1$s of %2$s files checked', 'reportedip-malware-scanner' ), number_format( $scanned ), number_format( $total ) ) . '</p>';
		} else {
			$html .= '<p class="cl-report-widget-meta">' . esc_html( $phase_label ) . '</p>';
		}
		$html .= '<p class="cl-report-widget-meta">' . esc_html__( 'Current phase:', 'reportedip-malware-scanner' ) . ' ' . esc_html( $phase_label ) . '</p>';
		$html .= '</div>';
		$html .= '</div>';
		$html .= '<div class="cl-report-note">';
		$html .= '<p>' . esc_html__( 'The scan keeps running in small steps in the background. This view updates automatically.', 'reportedip-malware-scanner' ) . '</p>';
		$html .= '</div>';
		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate progress widget for a running chunked database scan
	 *
	 * @param array<string, mixed> $state Scan state (phase, categories)
	 * @return string HTML progress widget
	 */
	public function generate_database_progress_widget( array $state ) {
		$phase = isset( $state['phase'] ) ? (string) $state['phase'] : '';

		$phase_labels = array(
			'posts'      => __( 'Posts', 'reportedip-malware-scanner' ),
			'options'    => __( 'Options', 'reportedip-malware-scanner' ),
			'users'      => __( 'User accounts', 'reportedip-malware-scanner' ),
			'crons'      => __( 'Cron jobs', 'reportedip-malware-scanner' ),
			'verifying'  => __( 'Verification', 'reportedip-malware-scanner' ),
			'finalizing' => __( 'Wrapping up', 'reportedip-malware-scanner' ),
		);
		$phase_label  = isset( $phase_labels[ $phase ] ) ? $phase_labels[ $phase ] : __( 'Database', 'reportedip-malware-scanner' );

		$findings = 0;
		if ( isset( $state['categories'] ) && is_array( $state['categories'] ) ) {
			foreach ( $state['categories'] as $items ) {
				$findings += is_array( $items ) ? count( $items ) : 0;
			}
		}

		$html  = '<div class="cl-db-widget-summary cl-scan-progress">';
		$html .= '<div class="cl-report-widget-status">';
		$html .= '<div class="cl-report-widget-icon"><div class="cl-custom-spinner"></div></div>';
		$html .= '<div class="cl-report-widget-info">';
		$html .= '<h3 style="color: var(--cl-primary, #FF6800);">' . esc_html__( 'Database scan running', 'reportedip-malware-scanner' ) . '</h3>';
		$html .= '<p class="cl-report-widget-meta">' . esc_html__( 'Current category:', 'reportedip-malware-scanner' ) . ' ' . esc_html( $phase_label ) . '</p>';
		if ( $findings > 0 ) {
			$html .= '<p class="cl-report-widget-meta">' . esc_html__( 'Findings so far:', 'reportedip-malware-scanner' ) . ' ' . number_format( $findings ) . '</p>';
		}
		$html .= '</div>';
		$html .= '</div>';
		$html .= '<div class="cl-report-note">';
		$html .= '<p>' . esc_html__( 'The scan keeps running in small steps in the background. This view updates automatically.', 'reportedip-malware-scanner' ) . '</p>';
		$html .= '</div>';
		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate email report
	 *
	 * @param array $scan_result Scan result data
	 * @param array|null $high_critical_only Pre-filtered high/critical files (null = include all)
	 * @return string Plain text email report
	 */
	public function generate_email_report( $scan_result, $high_critical_only = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- kept for the legacy signature
		$plugin_name = $this->get_plugin_name();
		// translators: %s: company or brand name.
		$output        = sprintf( __( '=== %s security report ===', 'reportedip-malware-scanner' ), $plugin_name ) . "\n\n";
		$all_files     = ! empty( $scan_result['suspicious_files'] ) ? $scan_result['suspicious_files'] : array();
		$total_count   = count( $all_files );
		$scanned_files = isset( $scan_result['scanned_files'] ) ? $scan_result['scanned_files'] : 0;
		$timestamp     = isset( $scan_result['timestamp'] ) ? $scan_result['timestamp'] : '';
		// translators: %s: date and time of the scan.
		$output .= sprintf( __( 'Scan date: %s', 'reportedip-malware-scanner' ), $timestamp ) . "\n";
		// translators: %s: number of scanned files.
		$output .= sprintf( __( 'Scanned files: %s', 'reportedip-malware-scanner' ), number_format( $scanned_files ) ) . "\n";
		// translators: %d: total number of findings.
		$output .= sprintf( __( 'Total findings: %d', 'reportedip-malware-scanner' ), $total_count ) . "\n";
		if ( isset( $scan_result['execution_time'] ) ) {
			// translators: %s: execution time in seconds, for example 1.5s.
			$output .= sprintf( __( 'Execution time: %s', 'reportedip-malware-scanner' ), $scan_result['execution_time'] . 's' ) . "\n";
		}

		$output .= "\n" . str_repeat( '=', 50 ) . "\n\n";
		if ( ! empty( $all_files ) ) {
			/**
			 * Group the findings by trust level: confirmed (feed, central service, signature) versus to review (high/critical,
			 * unconfirmed) versus the rest.
			 */
			$confirmed_files    = array();
			$review_files       = array();
			$low_priority_files = array();
			foreach ( $all_files as $file ) {
				$highest = 'low';
				foreach ( $file['matches'] as $match ) {
					$sev = isset( $match['severity'] ) ? $match['severity'] : 'medium';
					if ( $sev === 'critical' ) {
						$highest = 'critical';
					} elseif ( $sev === 'high' && $highest !== 'critical' ) {
						$highest = 'high';
					} elseif ( $sev === 'medium' && $highest !== 'critical' && $highest !== 'high' ) {
						$highest = 'medium';
					}
				}

				if ( ScanStatusEvaluator::isConfirmedFile( $file ) ) {
					$confirmed_files[] = $file;
				} elseif ( $highest === 'critical' || $highest === 'high' ) {
					$review_files[] = $file;
				} else {
					$low_priority_files[] = $file;
				}
			}

			if ( ! empty( $confirmed_files ) ) {
				// translators: %d: number of confirmed findings.
				$output .= sprintf( __( 'Confirmed findings (%d):', 'reportedip-malware-scanner' ), count( $confirmed_files ) ) . "\n";
				$output .= __( 'These findings are confirmed by the central review or by clear signatures. They need to be cleaned up soon.', 'reportedip-malware-scanner' ) . "\n\n";
				foreach ( $confirmed_files as $i => $file ) {
					$output .= $this->format_email_file_entry( $file, $i + 1 );
				}
				$output .= "\n";
			}

			if ( ! empty( $review_files ) ) {
				// translators: %d: number of findings to review.
				$output .= sprintf( __( 'To review (%d):', 'reportedip-malware-scanner' ), count( $review_files ) ) . "\n";
				$output .= __( 'No confirmed malware. A manual review is recommended. These are often false alarms from legitimate plugin functions.', 'reportedip-malware-scanner' ) . "\n\n";
				foreach ( $review_files as $i => $file ) {
					$output .= $this->format_email_file_entry( $file, $i + 1 );
				}
				$output .= "\n";
			}

			/**
			 * Section 3, low priority: only a hint, no name list (the details are in the dashboard; a list of probable false
			 * positives in the mail would escalate needlessly).
			 */
			if ( ! empty( $low_priority_files ) ) {
				// translators: %d: number of low priority findings.
				$output .= sprintf( _n( '%d more finding with low priority is only visible in the dashboard.', '%d more findings with low priority are only visible in the dashboard.', count( $low_priority_files ), 'reportedip-malware-scanner' ), count( $low_priority_files ) ) . "\n\n";
			}

			$output .= str_repeat( '=', 50 ) . "\n\n";
			/**
			 * Recommendations only for confirmed findings (consistent with the status 'infected'), otherwise a de-escalating hint.
			 */
			if ( ! empty( $confirmed_files ) ) {
				$output .= __( 'Recommended steps:', 'reportedip-malware-scanner' ) . "\n";
				$output .= '1. ' . __( 'Review the confirmed findings soon.', 'reportedip-malware-scanner' ) . "\n";
				$output .= '2. ' . __( 'Compare the files with the original, for example from the WordPress.org repository.', 'reportedip-malware-scanner' ) . "\n";
				$output .= '3. ' . __( 'For confirmed malware: clean the files and change the passwords.', 'reportedip-malware-scanner' ) . "\n";
				$output .= '4. ' . __( 'You can find detailed results in the dashboard.', 'reportedip-malware-scanner' ) . "\n\n";
			} else {
				$output .= __( 'Note:', 'reportedip-malware-scanner' ) . "\n";
				$output .= __( 'A manual review is recommended. In many cases these are legitimate plugin functions that use suspicious patterns.', 'reportedip-malware-scanner' ) . "\n";
				$output .= __( 'You can find detailed results in the dashboard.', 'reportedip-malware-scanner' ) . "\n\n";
			}
		}

		// translators: %s: host name or address of the website.
		$output .= sprintf( __( 'Website: %s', 'reportedip-malware-scanner' ), get_site_url() ) . "\n";
		// translators: %s: company or brand name.
		$output .= sprintf( __( 'Sent by: %s', 'reportedip-malware-scanner' ), $plugin_name ) . "\n";
		return $output;
	}

	/**
	 * Format a single file entry for email report
	 *
	 * @param array $file File data
	 * @param int $index Entry index
	 * @return string Formatted entry
	 */
	private function format_email_file_entry( $file, $index ) {
		$output = "{$index}. " . $file['file'] . "\n";
		// translators: %s: file size, for example 12 KB.
		$output .= '   ' . sprintf( __( 'Size: %s', 'reportedip-malware-scanner' ), size_format( $file['size'] ) ) . "\n";
		// translators: %s: date and time the file was last modified.
		$output .= '   ' . sprintf( __( 'Modified: %s', 'reportedip-malware-scanner' ), $file['modified'] ) . "\n";
		if ( ! empty( $file['hash_verified'] ) ) {
			$source = isset( $file['hash_source'] ) ? $file['hash_source'] : 'unknown';
			// translators: %s: source of the checksum, for example wp_core.
			$output .= '   ' . sprintf( __( 'Hash: verified (%s)', 'reportedip-malware-scanner' ), $source ) . "\n";
		}

		/**
		 * Show the verdict of the central verification (batch verify): parity with the HTML report and the database mail.
		 */
		$verify_status = isset( $file['verify_status'] ) ? (string) $file['verify_status'] : '';
		if ( $verify_status === 'rejected' ) {
			$output .= '   ' . __( 'Central review: classified as malware', 'reportedip-malware-scanner' ) . "\n";
		} elseif ( $verify_status === 'pending' ) {
			$output .= '   ' . __( 'Central review: result pending', 'reportedip-malware-scanner' ) . "\n";
		}

		$output .= '   ' . __( 'Detections:', 'reportedip-malware-scanner' ) . "\n";
		foreach ( $file['matches'] as $match ) {
			$severity = $this->mail_severity( (string) $match['severity'] );
			if ( isset( $match['type'] ) && $match['type'] === 'feed_confirmed_malware' ) {
				$output       .= "     - [{$severity}] " . __( 'Centrally confirmed malware file', 'reportedip-malware-scanner' ) . "\n";
				$customer_note = isset( $match['customer_note'] ) ? trim( (string) $match['customer_note'] ) : '';
				if ( $customer_note !== '' ) {
					// translators: %s: customer-facing note, generated by AI.
					$output .= '       ' . sprintf( __( 'Note for you (automatically AI-generated): %s', 'reportedip-malware-scanner' ), $customer_note ) . "\n";
				}
				continue;
			}
			// translators: 1: severity such as high, 2: description of the detection, 3: line number.
			$output .= '     - ' . sprintf( __( '[%1$s] %2$s (line %3$s)', 'reportedip-malware-scanner' ), $severity, $match['description'], $match['line'] ) . "\n";
		}
		$output .= "\n";
		return $output;
	}

	/**
	 * Severity as the mails print it: the translated label in lower case, never an upper-case key.
	 *
	 * @param string $severity Severity level.
	 * @return string
	 */
	private function mail_severity( string $severity ): string {
		$labels = array(
			'low'      => __( 'Low', 'reportedip-malware-scanner' ),
			'medium'   => __( 'Medium', 'reportedip-malware-scanner' ),
			'high'     => __( 'High', 'reportedip-malware-scanner' ),
			'critical' => __( 'Critical', 'reportedip-malware-scanner' ),
		);
		$label  = $labels[ $severity ] ?? $severity;

		return function_exists( 'mb_strtolower' ) ? mb_strtolower( $label, 'UTF-8' ) : strtolower( $label );
	}

	/**
	 * Generate hash verification badge
	 *
	 * @param bool $verified Whether hash was verified
	 * @param string $source Verification source (wp_core, wp_plugin, none)
	 * @return string HTML badge
	 */
	private function generate_hash_verification_badge( $verified, $source ) {
		if ( $source === 'none' ) {
			$html  = '<div class="cl-report-verify cl-report-verify-none">';
			$html .= '<p class="cl-report-verify-title"><strong>' . esc_html__( 'Hash verification:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html__( 'No checksums available (not in the WordPress.org repository, or a custom plugin).', 'reportedip-malware-scanner' ) . '</p>';
			$html .= '</div>';
			return $html;
		}

		$source_label = $source === 'wp_core' ? __( 'WordPress core', 'reportedip-malware-scanner' ) : __( 'WordPress.org plugin repository', 'reportedip-malware-scanner' );
		if ( $verified ) {
			$html  = '<div class="cl-report-verify cl-report-verify-ok">';
			$html .= '<p class="cl-report-verify-title"><strong>✓ ' . esc_html__( 'Hash verified', 'reportedip-malware-scanner' ) . '</strong></p>';
			// translators: 1: source of the checksum, 2: the words "false alarms" in bold.
			$html .= '<p>' . sprintf( esc_html__( 'The file hash matches %1$s. The detections are most likely %2$s (legitimate functions in the original code).', 'reportedip-malware-scanner' ), esc_html( $source_label ), '<strong>' . esc_html__( 'false alarms', 'reportedip-malware-scanner' ) . '</strong>' ) . '</p>';
			$html .= '</div>';
		} else {
			$html  = '<div class="cl-report-verify cl-report-verify-fail">';
			$html .= '<p class="cl-report-verify-title"><strong>✗ ' . esc_html__( 'Hash does NOT match', 'reportedip-malware-scanner' ) . '</strong></p>';
			// translators: 1: the word "modified" in bold, 2: source of the checksum, 3: the sentence "Critical review required." in bold.
			$html .= '<p>' . sprintf( esc_html__( 'The file was %1$s and differs from %2$s. %3$s This could point to real malware.', 'reportedip-malware-scanner' ), '<strong>' . esc_html__( 'modified', 'reportedip-malware-scanner' ) . '</strong>', esc_html( $source_label ), '<strong>' . esc_html__( 'Critical review required.', 'reportedip-malware-scanner' ) . '</strong>' ) . '</p>';
			$html .= '</div>';
		}

		return $html;
	}

	/**
	 * Get brand name for report headers (White-Label support)
	 *
	 * The host supplies the white-label brand (HostInterface::brandName()).
	 *
	 * @return string Brand name
	 */
	private function get_plugin_name() {
		return \ReportedIP\Scanner\Engine\Runtime::host()->brandName();
	}

	/**
	 * Display label for a scan status.
	 *
	 * @param string $status Status value (clean|warning|infected|timeout|error)
	 * @return string Label
	 */
	private function status_label( $status ) {
		switch ( $status ) {
			case 'clean':
				return __( 'Clean', 'reportedip-malware-scanner' );
			case 'warning':
				return __( 'To review', 'reportedip-malware-scanner' );
			case 'infected':
				return __( 'Malware confirmed', 'reportedip-malware-scanner' );
			case 'timeout':
				return __( 'Scan incomplete', 'reportedip-malware-scanner' );
			case 'error':
				return __( 'Error', 'reportedip-malware-scanner' );
			default:
				return __( 'Unknown', 'reportedip-malware-scanner' );
		}
	}

	/**
	 * Icon and color for a scan status.
	 *
	 * Timeout and unknown appear yellow (incomplete, no finding); red is reserved for confirmed findings and real errors.
	 *
	 * @param string $status Status value
	 * @return array{icon: string, color: string}
	 */
	private function status_visuals( $status ) {
		if ( $status === 'clean' ) {
			return array(
				'icon'  => "\u{2713}",
				'color' => 'var(--cl-success, #22c55e)',
			);
		}

		if ( $status === 'infected' || $status === 'error' ) {
			return array(
				'icon'  => "\u{2716}",
				'color' => 'var(--cl-danger, #ef4444)',
			);
		}

		return array(
			'icon'  => "\u{26A0}",
			'color' => 'var(--cl-warning, #eab308)',
		);
	}

	/**
	 * Format status badge
	 *
	 * @param string $status Status value
	 * @return string HTML badge
	 */
	private function format_status_badge( $status ) {
		$known = array( 'clean', 'warning', 'infected', 'timeout', 'error' );
		$class = in_array( $status, $known, true ) ? ' cl-report-status-' . $status : '';
		$label = $this->upper_case( $this->status_label( $status ) );
		return '<span class="cl-report-status' . $class . '">' . esc_html( $label ) . '</span>';
	}

	/**
	 * Format threat severity badge
	 *
	 * @param string $severity Severity level
	 * @return string HTML badge
	 */
	public function format_threat_severity( $severity ) {
		$suffix = $this->get_severity_suffix( $severity );
		$class  = $suffix !== '' ? ' cl-report-severity-' . $suffix : '';
		$labels = array(
			'low'      => __( 'Low', 'reportedip-malware-scanner' ),
			'medium'   => __( 'Medium', 'reportedip-malware-scanner' ),
			'high'     => __( 'High', 'reportedip-malware-scanner' ),
			'critical' => __( 'Critical', 'reportedip-malware-scanner' ),
		);
		$label  = isset( $labels[ $severity ] ) ? $this->upper_case( $labels[ $severity ] ) : strtoupper( $severity );
		return '<span class="cl-report-severity' . $class . '">' . esc_html( $label ) . '</span>';
	}

	/**
	 * Upper-case a translated label, multibyte safe where mbstring exists
	 *
	 * @param string $text Label
	 * @return string Upper-case label
	 */
	private function upper_case( $text ) {
		return function_exists( 'mb_strtoupper' ) ? mb_strtoupper( $text, 'UTF-8' ) : strtoupper( $text );
	}

	/**
	 * Get status variant suffix for summary boxes (success/warning/danger)
	 *
	 * @param string $status Status value
	 * @return string Variant suffix
	 */
	private function get_status_variant( $status ) {
		if ( $status === 'clean' ) {
			return 'success';
		}

		/** Timeout and unknown are incomplete, no finding => warning. */
		if ( $status === 'warning' || $status === 'timeout' || $status === 'unknown' ) {
			return 'warning';
		}

		return 'danger';
	}

	/**
	 * Get validated severity suffix for CSS modifier classes
	 *
	 * @param string $severity Severity level
	 * @return string Severity suffix (low/medium/high/critical) or empty string
	 */
	private function get_severity_suffix( $severity ) {
		$known = array( 'low', 'medium', 'high', 'critical' );
		return in_array( $severity, $known, true ) ? $severity : '';
	}

	/**
	 * Get finding severity modifier class (with leading space)
	 *
	 * @param string $severity Severity level
	 * @return string Class suffix (e.g. " cl-report-finding-high") or empty string
	 */
	private function get_finding_class( $severity ) {
		$suffix = $this->get_severity_suffix( $severity );
		return $suffix !== '' ? ' cl-report-finding-' . $suffix : '';
	}

	/**
	 * Get highest severity from matches
	 *
	 * @param array $matches Match array
	 * @return string Highest severity
	 */
	private function get_highest_severity( $matches ) {
		$severity_levels = array(
			'low'      => 1,
			'medium'   => 2,
			'high'     => 3,
			'critical' => 4,
		);
		$max_severity    = 'low';
		$max_level       = 1;
		foreach ( $matches as $match ) {
			if ( isset( $match['severity'] ) && isset( $severity_levels[ $match['severity'] ] ) ) {
				if ( $severity_levels[ $match['severity'] ] > $max_level ) {
					$max_level    = $severity_levels[ $match['severity'] ];
					$max_severity = $match['severity'];
				}
			}
		}

		return $max_severity;
	}

	/**
	 * Group threats by context (critical, plugins, other)
	 *
	 * @param array $suspicious_files Array of suspicious files
	 * @return array Grouped threats
	 */
	private function group_threats_by_context( $suspicious_files ) {
		$grouped = array(
			'critical' => array(),
			'plugins'  => array(),
			'other'    => array(),
		);
		foreach ( $suspicious_files as $file ) {
			if ( $this->is_critical_threat( $file ) ) {
				$grouped['critical'][] = $file;
			} else {
				$plugin_slug = $this->extract_plugin_slug_from_path( $file['file'] );
				if ( $plugin_slug ) {
					if ( ! isset( $grouped['plugins'][ $plugin_slug ] ) ) {
						$grouped['plugins'][ $plugin_slug ] = array(
							'name'    => $this->format_plugin_name( $plugin_slug ),
							'slug'    => $plugin_slug,
							'threats' => array(),
							'count'   => 0,
						);
					}

					$grouped['plugins'][ $plugin_slug ]['threats'][] = $file;
					++$grouped['plugins'][ $plugin_slug ]['count'];
				} else {
					$grouped['other'][] = $file;
				}
			}
		}

		return $grouped;
	}

	/**
	 * Check if threat is critical
	 *
	 * @param array $file File data with matches
	 * @return bool True if critical
	 */
	private function is_critical_threat( $file ) {
		$file_path = isset( $file['file'] ) ? $file['file'] : '';
		$matches   = isset( $file['matches'] ) ? $file['matches'] : array();

		if (
			stripos( $file_path, 'wp-content/uploads' ) !== false &&
			( stripos( $file_path, '.php' ) !== false || stripos( $file_path, '.phtml' ) !== false )
		) {
			return true;
		}

		foreach ( $matches as $match ) {
			if ( isset( $match['severity'] ) && $match['severity'] === 'critical' ) {
				return true;
			}
			if ( isset( $match['type'] ) && $match['type'] === 'php_in_uploads' ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Extract plugin slug from file path
	 *
	 * @param string $file_path File path
	 * @return string|null Plugin slug or null
	 */
	private function extract_plugin_slug_from_path( $file_path ) {
		if ( preg_match( '#wp-content/plugins/([^/]+)/#', $file_path, $matches ) ) {
			return $matches[1];
		}

		return null;
	}

	/**
	 * Format plugin name from slug
	 *
	 * @param string $slug Plugin slug
	 * @return string Formatted name
	 */
	private function format_plugin_name( $slug ) {
		$name = str_replace( array( '-', '_' ), ' ', $slug );
		$name = ucwords( $name );
		return $name;
	}

	/**
	 * Generate critical threats section
	 *
	 * @param array $threats Critical threats
	 * @return string HTML section
	 */
	private function generate_critical_threats_section( $threats ) {
		$count = count( $threats );
		$html  = '<div class="cl-critical-section cl-report-critical-section">';
		// translators: %d: number of critical threats.
		$html .= '<h3>' . esc_html( sprintf( __( 'CRITICAL THREATS (%d): Immediate action required', 'reportedip-malware-scanner' ), $count ) ) . '</h3>';
		$html .= '<p><strong>' . esc_html__( 'These threats need your immediate attention.', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html__( 'They are in sensitive directories or match high-grade threat patterns.', 'reportedip-malware-scanner' ) . '</p>';
		$html .= '<div id="cl-threat-list-critical">';
		foreach ( $threats as $file ) {
			$html .= $this->generate_file_threat_box( $file );
		}
		$html .= '</div>';
		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate plugin groups section
	 *
	 * @param array $plugin_groups Plugin grouped threats
	 * @return string HTML section
	 */
	private function generate_plugin_groups_section( $plugin_groups ) {
		$total_count = 0;
		foreach ( $plugin_groups as $group ) {
			$total_count += $group['count'];
		}

		$html = '<div class="cl-plugin-detections-section cl-report-section">';
		// translators: %d: number of detections from known plugins.
		$html .= '<h3>' . esc_html( sprintf( __( 'Plugin detections (%d)', 'reportedip-malware-scanner' ), $total_count ) ) . '</h3>';
		$html .= '<p class="cl-report-section-intro">' . esc_html__( 'These detections come from known plugins and may be false alarms. Check each group carefully.', 'reportedip-malware-scanner' ) . '</p>';
		$html .= $this->control(
			'<div class="cl-report-groups-toolbar">'
			. '<button type="button" id="cl-expand-all-groups" class="button cl-report-btn">' . esc_html__( 'Expand all groups', 'reportedip-malware-scanner' ) . '</button>'
			. '<button type="button" id="cl-collapse-all-groups" class="button cl-report-btn">' . esc_html__( 'Collapse all groups', 'reportedip-malware-scanner' ) . '</button>'
			. '</div>'
		);
		foreach ( $plugin_groups as $plugin_slug => $group ) {
			$html .= $this->generate_plugin_group_box( $group );
		}

		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate single plugin group box
	 *
	 * @param array $group Plugin group data
	 * @return string HTML group box
	 */
	private function generate_plugin_group_box( $group ) {
		$slug    = $group['slug'];
		$name    = $group['name'];
		$count   = $group['count'];
		$threats = $group['threats'];
		$html    = '<div class="cl-plugin-group cl-report-group" data-plugin="' . esc_attr( $slug ) . '">';
		$html   .= '<div class="cl-plugin-header cl-report-group-head">';
		$html   .= '<div class="cl-report-group-title">';
		$html   .= '<strong>' . esc_html( $name ) . '</strong> ';
		// translators: %d: number of detections in the plugin group.
		$html .= '<span class="cl-badge cl-badge-info">' . esc_html( sprintf( _n( '%d detection', '%d detections', $count, 'reportedip-malware-scanner' ), $count ) ) . '</span> ';
		$html .= '<span class="cl-badge cl-badge-info">' . esc_html__( 'Known plugin', 'reportedip-malware-scanner' ) . '</span>';
		$html .= '</div>';
		$html .= $this->control(
			'<div class="cl-report-actions-compact">'
			. '<button type="button" class="button cl-toggle-plugin cl-report-btn cl-report-btn-sm" data-target="' . esc_attr( $slug ) . '">' . esc_html__( 'Expand', 'reportedip-malware-scanner' ) . '</button>'
			. '<button type="button" class="button cl-select-all-plugin cl-report-btn cl-report-btn-sm" data-plugin="' . esc_attr( $slug ) . '">' . esc_html__( 'Select all', 'reportedip-malware-scanner' ) . '</button>'
			. '<button type="button" class="button cl-whitelist-all-plugin cl-report-btn cl-report-btn-sm" data-plugin="' . esc_attr( $slug ) . '" data-count="' . $count . '">' . esc_html__( 'Approve all', 'reportedip-malware-scanner' ) . '</button>'
			. '</div>'
		);
		$html .= '</div>';
		$html .= '<div class="cl-plugin-content cl-report-group-body" data-plugin="' . esc_attr( $slug ) . '"' . $this->control( ' style="display: none;"' ) . '>';
		foreach ( $threats as $file ) {
			$html .= $this->generate_file_threat_box( $file );
		}
		$html .= '</div>';
		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate other threats section
	 *
	 * @param array $threats Other threats
	 * @return string HTML section
	 */
	private function generate_other_threats_section( $threats ) {
		$count = count( $threats );
		$html  = '<div class="cl-other-threats-section cl-report-section">';
		// translators: %d: number of other detections.
		$html .= '<h3>' . esc_html( sprintf( __( 'Other detections (%d)', 'reportedip-malware-scanner' ), $count ) ) . '</h3>';
		$html .= '<p class="cl-report-section-intro">' . esc_html__( 'These detections do not fall into the categories above.', 'reportedip-malware-scanner' ) . '</p>';
		$html .= '<div id="cl-threat-list-other">';
		foreach ( $threats as $file ) {
			$html .= $this->generate_file_threat_box( $file );
		}
		$html .= '</div>';
		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate database scan HTML report
	 *
	 * @param array $scan_result Database scan result
	 * @return string HTML report
	 */
	public function generate_database_report_html( $scan_result ) {
		if ( empty( $scan_result ) ) {
			return '<p>' . esc_html__( 'No database scan data available.', 'reportedip-malware-scanner' ) . '</p>';
		}

		$html = '<div class="cl-malware-db-report">';

		$html .= $this->generate_db_summary_section( $scan_result );

		$categories = isset( $scan_result['categories'] ) ? $scan_result['categories'] : array();

		$has_findings = ! empty( $categories['posts'] ) || ! empty( $categories['options'] ) ||
						! empty( $categories['users'] ) || ! empty( $categories['crons'] );

		if ( $has_findings ) {
			$html .= $this->control( $this->generate_db_whitelist_controls() );
		}

		if ( ! empty( $categories['posts'] ) ) {
			$html .= $this->generate_db_posts_section( $categories['posts'] );
		}

		if ( ! empty( $categories['options'] ) ) {
			$html .= $this->generate_db_options_section( $categories['options'] );
		}

		if ( ! empty( $categories['users'] ) ) {
			$html .= $this->generate_db_users_section( $categories['users'] );
		}

		if ( ! empty( $categories['crons'] ) ) {
			$html .= $this->generate_db_crons_section( $categories['crons'] );
		}

		$html .= '</div>';

		return $html;
	}

	/**
	 * Alias for generate_database_report_html() for backward compatibility
	 *
	 * @param array $scan_result Database scan result
	 * @return string HTML report
	 */
	public function generate_database_html_report( $scan_result ) {
		return $this->generate_database_report_html( $scan_result );
	}

	/**
	 * Generate database whitelist controls
	 *
	 * @return string HTML whitelist controls
	 */
	private function generate_db_whitelist_controls() {
		$html  = '<div class="cl-db-whitelist-controls cl-report-controls">';
		$html .= '<p class="cl-report-controls-title"><strong>' . esc_html__( 'Whitelist management:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html__( 'Select findings to mark them as false alarms.', 'reportedip-malware-scanner' ) . '</p>';
		$html .= '<div class="cl-report-actions">';
		$html .= '<button type="button" id="cl-db-select-all-findings" class="button cl-report-btn">' . esc_html__( 'Select all', 'reportedip-malware-scanner' ) . '</button>';
		$html .= '<button type="button" id="cl-db-deselect-all-findings" class="button cl-report-btn">' . esc_html__( 'Deselect all', 'reportedip-malware-scanner' ) . '</button>';
		$html .= '<button type="button" id="cl-add-to-db-whitelist-btn" class="button cl-report-btn cl-report-btn-primary" disabled>' . esc_html__( 'Add selection to whitelist', 'reportedip-malware-scanner' ) . '</button>';
		$html .= '<button type="button" id="cl-generate-db-export-btn" class="button cl-report-btn" disabled>' . esc_html__( 'Generate export list', 'reportedip-malware-scanner' ) . '</button>';
		$html .= '</div>';
		$html .= '<p class="cl-report-hint">' . esc_html__( 'Select trusted findings and add them to the whitelist, or create a list to send to support.', 'reportedip-malware-scanner' ) . '</p>';
		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate database summary section
	 *
	 * @param array $scan_result Scan result
	 * @return string HTML summary
	 */
	private function generate_db_summary_section( $scan_result ) {
		$status         = isset( $scan_result['status'] ) ? $scan_result['status'] : 'unknown';
		$total_findings = isset( $scan_result['total_findings'] ) ? $scan_result['total_findings'] : 0;
		$categories     = isset( $scan_result['categories'] ) ? $scan_result['categories'] : array();
		$status_badge   = $this->format_status_badge( $status );
		$html           = '<div class="cl-db-report-summary cl-report-summary cl-report-summary-' . $this->get_status_variant( $status ) . '">';
		$html          .= '<h3>' . esc_html__( 'Database scan summary', 'reportedip-malware-scanner' ) . ' ' . $status_badge . '</h3>';
		$html          .= '<table class="cl-report-table">';
		$html          .= '<tr><td><strong>' . esc_html__( 'Status:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . esc_html( $this->status_label( $status ) ) . '</td></tr>';
		$html          .= '<tr><td><strong>' . esc_html__( 'Problems found:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . number_format( $total_findings ) . '</td></tr>';
		if ( ! empty( $categories ) ) {
			$html .= '<tr><td><strong>' . esc_html__( 'Posts:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . count( $categories['posts'] ) . '</td></tr>';
			$html .= '<tr><td><strong>' . esc_html__( 'Options:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . count( $categories['options'] ) . '</td></tr>';
			$html .= '<tr><td><strong>' . esc_html__( 'Users:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . count( $categories['users'] ) . '</td></tr>';
			$html .= '<tr><td><strong>' . esc_html__( 'Cron jobs:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . count( $categories['crons'] ) . '</td></tr>';
		}

		if ( isset( $scan_result['timestamp'] ) ) {
			$html .= '<tr><td><strong>' . esc_html__( 'Scan date:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . esc_html( $scan_result['timestamp'] ) . '</td></tr>';
		}

		if ( isset( $scan_result['execution_time'] ) ) {
			$html .= '<tr><td><strong>' . esc_html__( 'Execution time:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . esc_html( $scan_result['execution_time'] ) . 's</td></tr>';
		}

		$html .= '</table>';
		$html .= '</div>';
		return $html;
	}

	/**
	 * Compact counter breakdown (severity/category) for the summary widgets.
	 *
	 * @param array<int, array{label:string, count:int, mod:string}> $items Entries.
	 * @return string HTML (empty when there are no non-zero entries).
	 */
	private function summary_breakdown_html( $items ) {
		$parts = array();
		foreach ( $items as $it ) {
			if ( empty( $it['count'] ) || (int) $it['count'] <= 0 ) {
				continue;
			}
			$parts[] = '<span class="cl-report-breakdown-item cl-report-breakdown-' . esc_attr( $it['mod'] ) . '">'
				. '<span class="cl-report-breakdown-count">' . (int) $it['count'] . '</span> '
				. esc_html( $it['label'] ) . '</span>';
		}

		if ( empty( $parts ) ) {
			return '';
		}

		return '<div class="cl-report-breakdown">' . implode( '', $parts ) . '</div>';
	}

	/**
	 * Renders the customer facing plain text of a database finding (feed confirmed malware, parity with the file path note
	 * "Note for you").
	 *
	 * @param array<string, mixed> $finding DB finding.
	 * @return string HTML (empty when no customer text exists).
	 */
	private function db_finding_customer_note( $finding ) {
		$note = isset( $finding['customer_note'] ) ? trim( (string) $finding['customer_note'] ) : '';
		if ( $note === '' ) {
			return '';
		}

		return '<p class="cl-report-text"><strong>' . esc_html__( 'Note for you:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html( $note )
			. ' <span class="cl-report-ai-note">' . esc_html__( '(automatically AI-generated, have our team check it if in doubt)', 'reportedip-malware-scanner' ) . '</span></p>';
	}

	/**
	 * Renders the customer facing plain text of a database finding as a text line (mail report).
	 *
	 * @param array<string, mixed> $finding DB finding.
	 * @return string Text line (empty when no customer text exists).
	 */
	private function db_finding_customer_note_text( $finding ) {
		$note = isset( $finding['customer_note'] ) ? trim( (string) $finding['customer_note'] ) : '';

		// translators: %s: customer-facing note, generated by AI.
		return $note === '' ? '' : '   ' . sprintf( __( 'Note for you (automatically AI-generated): %s', 'reportedip-malware-scanner' ), $note ) . "\n";
	}

	/**
	 * Generate posts section
	 *
	 * @param array $posts Post findings
	 * @return string HTML section
	 */
	private function generate_db_posts_section( $posts ) {
		$count = count( $posts );
		$html  = '<div class="cl-db-posts-section cl-report-section">';
		// translators: %d: number of suspicious posts.
		$html .= '<h3>' . esc_html( sprintf( __( 'Suspicious posts (%d)', 'reportedip-malware-scanner' ), $count ) ) . '</h3>';
		$html .= '<p class="cl-report-section-intro">' . esc_html__( 'Injected scripts or suspicious content found in posts.', 'reportedip-malware-scanner' ) . '</p>';
		foreach ( $posts as $finding ) {
			$severity = isset( $finding['severity'] ) ? $finding['severity'] : 'medium';
			$html    .= '<div class="cl-db-finding cl-report-finding' . $this->get_finding_class( $severity ) . '">';
			$html    .= '<div class="cl-report-finding-head">';
			$html    .= $this->control( '<input type="checkbox" class="cl-db-whitelist-checkbox cl-report-checkbox" data-finding-key="' . esc_attr( $finding['whitelist_key'] ) . '">' );
			$html    .= '<div class="cl-report-finding-body">';
			$html    .= '<h4>' . esc_html( $finding['post_title'] ) . ' ' . $this->format_threat_severity( $severity ) . '</h4>';
			// translators: 1: post ID, 2: post type, 3: post status.
			$html .= '<p class="cl-report-meta">' . sprintf( esc_html__( 'Post ID: %1$s | Type: %2$s | Status: %3$s', 'reportedip-malware-scanner' ), $finding['post_id'], esc_html( $finding['post_type'] ), esc_html( $finding['post_status'] ) ) . '</p>';
			$html .= '<p class="cl-report-meta">' . esc_html__( 'Last modified:', 'reportedip-malware-scanner' ) . ' ' . esc_html( $finding['post_modified'] ) . '</p>';
			$html .= '<p class="cl-report-text"><strong>' . esc_html__( 'Problem:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html( $finding['description'] ) . '</p>';
			$html .= $this->db_finding_customer_note( $finding );
			if ( isset( $finding['match_count'] ) && $finding['match_count'] > 0 ) {
				// translators: %d: number of times the pattern was found in the post.
				$html .= '<p class="cl-report-meta"><strong>' . esc_html__( 'Occurrences:', 'reportedip-malware-scanner' ) . '</strong> ' . sprintf( esc_html__( 'found %dx', 'reportedip-malware-scanner' ), $finding['match_count'] ) . '</p>';
			}

			if ( ! empty( $finding['context'] ) ) {
				$html .= '<div class="cl-report-context">';
				$html .= '<p class="cl-report-subbox-title">' . esc_html__( 'Location in the content:', 'reportedip-malware-scanner' ) . '</p>';
				$html .= '<pre class="cl-report-code cl-report-code-wrap">' . esc_html( $finding['context'] ) . '</pre>';
				$html .= '</div>';
			}

			$html .= '</div>';
			$html .= '</div>';
			$html .= '</div>';
		}

		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate options section
	 *
	 * @param array $options Option findings
	 * @return string HTML section
	 */
	private function generate_db_options_section( $options ) {
		$count = count( $options );
		$html  = '<div class="cl-db-options-section cl-report-section">';
		// translators: %d: number of suspicious options.
		$html .= '<h3>' . esc_html( sprintf( __( 'Suspicious options (%d)', 'reportedip-malware-scanner' ), $count ) ) . '</h3>';
		$html .= '<p class="cl-report-section-intro">' . esc_html__( 'Suspicious values found in WordPress options.', 'reportedip-malware-scanner' ) . '</p>';
		foreach ( $options as $finding ) {
			$severity = isset( $finding['severity'] ) ? $finding['severity'] : 'medium';
			$html    .= '<div class="cl-db-finding cl-report-finding' . $this->get_finding_class( $severity ) . '">';
			$html    .= '<div class="cl-report-finding-head">';
			$html    .= $this->control( '<input type="checkbox" class="cl-db-whitelist-checkbox cl-report-checkbox" data-finding-key="' . esc_attr( $finding['whitelist_key'] ) . '">' );
			$html    .= '<div class="cl-report-finding-body">';
			$html    .= '<h4>' . esc_html( $finding['option_name'] ) . ' ' . $this->format_threat_severity( $severity ) . '</h4>';
			$html    .= '<p class="cl-report-text"><strong>' . esc_html__( 'Problem:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html( $finding['description'] ) . '</p>';
			$html    .= $this->db_finding_customer_note( $finding );
			$html    .= '<div class="cl-report-value">';
			$html    .= esc_html( $finding['option_value_preview'] );
			$html    .= '</div>';
			$html    .= '</div>';
			$html    .= '</div>';
			$html    .= '</div>';
		}

		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate users section
	 *
	 * @param array $users User findings
	 * @return string HTML section
	 */
	private function generate_db_users_section( $users ) {
		$count = count( $users );
		$html  = '<div class="cl-db-users-section cl-report-section">';
		// translators: %d: number of new admin users.
		$html .= '<h3>' . esc_html( sprintf( __( 'New admin users (%d)', 'reportedip-malware-scanner' ), $count ) ) . '</h3>';
		$html .= '<p class="cl-report-section-intro">' . esc_html__( 'Recently created administrator accounts.', 'reportedip-malware-scanner' ) . '</p>';
		foreach ( $users as $finding ) {
			$severity = isset( $finding['severity'] ) ? $finding['severity'] : 'medium';
			$html    .= '<div class="cl-db-finding cl-report-finding' . $this->get_finding_class( $severity ) . '">';
			$html    .= '<div class="cl-report-finding-head">';
			$html    .= $this->control( '<input type="checkbox" class="cl-db-whitelist-checkbox cl-report-checkbox" data-finding-key="' . esc_attr( $finding['whitelist_key'] ) . '">' );
			$html    .= '<div class="cl-report-finding-body">';
			$html    .= '<h4>' . esc_html( $finding['user_login'] ) . ' ' . $this->format_threat_severity( $severity ) . '</h4>';
			$html    .= '<p class="cl-report-meta">' . esc_html__( 'User ID:', 'reportedip-malware-scanner' ) . ' ' . $finding['user_id'] . '</p>';
			$html    .= '<p class="cl-report-meta">' . esc_html__( 'Name:', 'reportedip-malware-scanner' ) . ' ' . esc_html( $finding['display_name'] ) . '</p>';
			$html    .= '<p class="cl-report-meta">' . esc_html__( 'Email:', 'reportedip-malware-scanner' ) . ' ' . esc_html( $finding['user_email'] ) . '</p>';
			$html    .= '<p class="cl-report-meta">' . esc_html__( 'Registered:', 'reportedip-malware-scanner' ) . ' ' . esc_html( $finding['user_registered'] ) . '</p>';
			$html    .= '<p class="cl-report-text"><strong>' . esc_html__( 'Note:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html( $finding['description'] ) . '</p>';
			$html    .= $this->db_finding_customer_note( $finding );
			$html    .= '</div>';
			$html    .= '</div>';
			$html    .= '</div>';
		}

		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate crons section
	 *
	 * @param array $crons Cron findings
	 * @return string HTML section
	 */
	private function generate_db_crons_section( $crons ) {
		$count = count( $crons );
		$html  = '<div class="cl-db-crons-section cl-report-section">';
		// translators: %d: number of suspicious cron jobs.
		$html .= '<h3>' . esc_html( sprintf( __( 'Suspicious cron jobs (%d)', 'reportedip-malware-scanner' ), $count ) ) . '</h3>';
		$html .= '<p class="cl-report-section-intro">' . esc_html__( 'Suspicious patterns found in scheduled tasks.', 'reportedip-malware-scanner' ) . '</p>';
		foreach ( $crons as $finding ) {
			$severity = isset( $finding['severity'] ) ? $finding['severity'] : 'medium';
			$html    .= '<div class="cl-db-finding cl-report-finding' . $this->get_finding_class( $severity ) . '">';
			$html    .= '<div class="cl-report-finding-head">';
			$html    .= $this->control( '<input type="checkbox" class="cl-db-whitelist-checkbox cl-report-checkbox" data-finding-key="' . esc_attr( $finding['whitelist_key'] ) . '">' );
			$html    .= '<div class="cl-report-finding-body">';
			$html    .= '<h4>' . esc_html( $finding['hook'] ) . ' ' . $this->format_threat_severity( $severity ) . '</h4>';
			$html    .= '<p class="cl-report-meta">' . esc_html__( 'Scheduled for:', 'reportedip-malware-scanner' ) . ' ' . esc_html( $finding['scheduled_time'] ) . '</p>';
			$html    .= '<p class="cl-report-text"><strong>' . esc_html__( 'Problem:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html( $finding['description'] ) . '</p>';
			$html    .= $this->db_finding_customer_note( $finding );
			$html    .= '<p class="cl-report-meta">' . esc_html__( 'Pattern found:', 'reportedip-malware-scanner' ) . ' <code class="cl-report-inline-code">' . esc_html( $finding['pattern_found'] ) . '</code></p>';
			if ( ! empty( $finding['cron_details'] ) ) {
				$details = $finding['cron_details'];
				$html   .= '<div class="cl-report-subbox">';
				$html   .= '<p class="cl-report-subbox-title">' . esc_html__( 'Cron details:', 'reportedip-malware-scanner' ) . '</p>';
				$html   .= '<table class="cl-report-detail-table">';
				if ( isset( $details['callback'] ) ) {
					$html .= '<tr><td><strong>' . esc_html__( 'Callback:', 'reportedip-malware-scanner' ) . '</strong></td><td><code class="cl-report-inline-code">' . esc_html( $details['callback'] ) . '</code></td></tr>';
				}

				if ( isset( $details['schedule'] ) ) {
					$html .= '<tr><td><strong>' . esc_html__( 'Schedule:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . esc_html( $details['schedule'] ) . '</td></tr>';
				}

				if ( isset( $details['interval'] ) ) {
					$html .= '<tr><td><strong>' . esc_html__( 'Interval:', 'reportedip-malware-scanner' ) . '</strong></td><td>' . esc_html( $details['interval'] );
					if ( isset( $details['interval_seconds'] ) ) {
						$html .= ' (' . number_format( $details['interval_seconds'] ) . 's)';
					}
					$html .= '</td></tr>';
				}

				if ( ! empty( $details['args'] ) ) {
					$html .= '<tr><td><strong>' . esc_html__( 'Arguments:', 'reportedip-malware-scanner' ) . '</strong></td><td><pre class="cl-report-code cl-report-code-sm">' . esc_html( print_r( $details['args'], true ) ) . '</pre></td></tr>'; // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r -- readable dump of the cron arguments in the report
				}

				$html .= '</table>';
				$html .= '</div>';
			}

			$html .= '</div>';
			$html .= '</div>';
			$html .= '</div>';
		}

		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate database summary widget
	 *
	 * @param array $scan_result Database scan result
	 * @param array $next_scan_info Next scan information (optional)
	 * @return string HTML widget summary
	 */
	public function generate_database_summary_widget( $scan_result, $next_scan_info = null ) {
		if ( empty( $scan_result ) ) {
			return '<p>' . esc_html__( 'No current database scan available. Click "Scan database now" to begin.', 'reportedip-malware-scanner' ) . '</p>';
		}

		$status         = isset( $scan_result['status'] ) ? $scan_result['status'] : 'unknown';
		$total_findings = isset( $scan_result['total_findings'] ) ? $scan_result['total_findings'] : 0;
		$timestamp      = isset( $scan_result['timestamp'] ) ? $scan_result['timestamp'] : '';
		$categories     = isset( $scan_result['categories'] ) ? $scan_result['categories'] : array();

		$scanned_items   = 0;
		$confirmed_count = 0;
		if ( ! empty( $categories ) ) {
			foreach ( $categories as $items ) {
				if ( ! is_array( $items ) ) {
					continue;
				}
				$scanned_items += count( $items );
				foreach ( $items as $finding ) {
					if ( is_array( $finding ) && ScanStatusEvaluator::isConfirmedDbFinding( $finding ) ) {
						++$confirmed_count;
					}
				}
			}
		}
		$review_count = max( 0, $total_findings - $confirmed_count );

		$visuals      = $this->status_visuals( $status );
		$status_icon  = $visuals['icon'];
		$status_color = $visuals['color'];
		$html         = '<div class="cl-db-widget-summary">';
		$html        .= '<div class="cl-report-widget-status">';
		$html        .= '<div class="cl-report-widget-icon" style="color: ' . $status_color . ';">' . $status_icon . '</div>';
		$html        .= '<div class="cl-report-widget-info">';
		$html        .= '<h3 style="color: ' . $status_color . ';">' . esc_html( $this->status_label( $status ) ) . '</h3>';
		$html        .= '<p class="cl-report-widget-meta">' . esc_html__( 'Last scan:', 'reportedip-malware-scanner' ) . ' ' . esc_html( $timestamp ) . '</p>';
		if ( $scanned_items > 0 ) {
			$html .= '<p class="cl-report-widget-meta">' . esc_html__( 'Checked entries:', 'reportedip-malware-scanner' ) . ' ' . number_format( $scanned_items ) . '</p>';
		}

		$html .= '</div>';
		$html .= '</div>';
		if ( $status === 'timeout' ) {
			$html .= '<div class="cl-report-notice cl-report-notice-warning">';
			$html .= '<strong>' . esc_html__( 'Scan incomplete', 'reportedip-malware-scanner' ) . '</strong>';
			$html .= '<p>' . esc_html__( 'The last scan did not finish and will resume automatically.', 'reportedip-malware-scanner' ) . '</p>';
			$html .= '</div>';
		}

		if ( $total_findings > 0 ) {
			if ( $confirmed_count > 0 ) {
				$html .= '<div class="cl-report-notice cl-report-notice-danger">';
				// translators: %d: number of confirmed malware findings.
				$html .= '<strong>' . esc_html( sprintf( _n( '%d confirmed malware finding', '%d confirmed malware findings', $confirmed_count, 'reportedip-malware-scanner' ), $confirmed_count ) ) . '</strong>';
				$html .= '<p>' . esc_html__( 'Please review the full report soon.', 'reportedip-malware-scanner' ) . '</p>';
				$html .= '</div>';
			}
			if ( $review_count > 0 ) {
				$html .= '<div class="cl-report-notice cl-report-notice-warning">';
				// translators: %d: number of findings that need a review.
				$html .= '<strong>' . esc_html( sprintf( _n( '%d finding to review', '%d findings to review', $review_count, 'reportedip-malware-scanner' ), $review_count ) ) . '</strong>';
				$html .= '<p>' . esc_html__( 'No confirmed malware. These are often legitimate plugin data.', 'reportedip-malware-scanner' ) . '</p>';
				$html .= '</div>';
			}

			$cat_labels = array(
				'posts'   => __( 'Posts', 'reportedip-malware-scanner' ),
				'options' => __( 'Options', 'reportedip-malware-scanner' ),
				'users'   => __( 'Users', 'reportedip-malware-scanner' ),
				'crons'   => __( 'Cron jobs', 'reportedip-malware-scanner' ),
			);
			$breakdown  = array();
			foreach ( $cat_labels as $key => $label ) {
				$c           = ( isset( $categories[ $key ] ) && is_array( $categories[ $key ] ) ) ? count( $categories[ $key ] ) : 0;
				$breakdown[] = array(
					'label' => $label,
					'count' => $c,
					'mod'   => 'medium',
				);
			}
			$html .= $this->summary_breakdown_html( $breakdown );
		}

		if ( $next_scan_info && ! empty( $next_scan_info['next_scan_time'] ) ) {
			$html .= '<div class="cl-report-infobox">';
			$html .= '<p><strong>' . esc_html__( 'Next automatic scan:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html( $next_scan_info['next_scan_time'] ) . '</p>';
			$html .= '<p><strong>' . esc_html__( 'Scan frequency:', 'reportedip-malware-scanner' ) . '</strong> ' . esc_html( $next_scan_info['frequency_label'] ) . '</p>';
			$html .= '</div>';
		}

		$html .= '<div class="cl-report-note">';
		$html .= '<p>';
		$html .= '<strong>' . esc_html__( 'What is the database scanner?', 'reportedip-malware-scanner' ) . '</strong><br>';
		$html .= esc_html__( 'The database scanner searches the WordPress database for suspicious content in posts, options, users and cron jobs.', 'reportedip-malware-scanner' ) . ' ';
		$html .= esc_html__( 'It detects injected scripts, suspicious functions and recently created admin accounts.', 'reportedip-malware-scanner' ) . ' ';
		$html .= esc_html__( 'For critical findings, notifications are sent automatically.', 'reportedip-malware-scanner' );
		$html .= '</p>';
		$html .= '</div>';
		$html .= '</div>';
		return $html;
	}

	/**
	 * Generate database email report
	 *
	 * @param array $scan_result Database scan result
	 * @param array|null $high_critical_categories Pre-filtered high/critical categories (null = include all)
	 * @return string Plain text email report
	 */
	public function generate_database_email_report( $scan_result, $high_critical_categories = null ) {
		$plugin_name = $this->get_plugin_name();
		// translators: %s: company or brand name.
		$output         = sprintf( __( '=== %s database security report ===', 'reportedip-malware-scanner' ), $plugin_name ) . "\n\n";
		$total_findings = isset( $scan_result['total_findings'] ) ? $scan_result['total_findings'] : 0;
		$timestamp      = isset( $scan_result['timestamp'] ) ? $scan_result['timestamp'] : '';
		$categories     = isset( $scan_result['categories'] ) ? $scan_result['categories'] : array();
		// translators: %s: date and time of the scan.
		$output .= sprintf( __( 'Scan date: %s', 'reportedip-malware-scanner' ), $timestamp ) . "\n";
		// translators: %d: total number of findings.
		$output  .= sprintf( __( 'Total findings: %d', 'reportedip-malware-scanner' ), $total_findings ) . "\n";
		$hc_count = 0;
		if ( $high_critical_categories !== null ) {
			foreach ( $high_critical_categories as $items ) {
				$hc_count += count( $items );
			}
			// translators: %d: number of high or critical findings.
			$output .= sprintf( __( 'Of these high or critical: %d', 'reportedip-malware-scanner' ), $hc_count ) . "\n";
		}

		// translators: %d: number of suspicious posts.
		$output .= '  - ' . sprintf( __( 'Posts: %d', 'reportedip-malware-scanner' ), count( $categories['posts'] ) ) . "\n";
		// translators: %d: number of suspicious options.
		$output .= '  - ' . sprintf( __( 'Options: %d', 'reportedip-malware-scanner' ), count( $categories['options'] ) ) . "\n";
		// translators: %d: number of new admin users.
		$output .= '  - ' . sprintf( __( 'Users: %d', 'reportedip-malware-scanner' ), count( $categories['users'] ) ) . "\n";
		// translators: %d: number of suspicious cron jobs.
		$output            .= '  - ' . sprintf( __( 'Cron jobs: %d', 'reportedip-malware-scanner' ), count( $categories['crons'] ) ) . "\n";
		$output            .= "\n" . str_repeat( '=', 50 ) . "\n\n";
		$display_categories = $high_critical_categories !== null ? $high_critical_categories : $categories;
		if ( ! empty( $display_categories['posts'] ) ) {
			// translators: %d: number of suspicious posts.
			$output .= sprintf( __( 'Posts with findings (%d):', 'reportedip-malware-scanner' ), count( $display_categories['posts'] ) ) . "\n\n";
			foreach ( $display_categories['posts'] as $i => $finding ) {
				$severity = $this->mail_severity( isset( $finding['severity'] ) ? (string) $finding['severity'] : 'medium' );
				// translators: 1: title or login of the item, 2: numeric ID.
				$output .= ( $i + 1 ) . ". [{$severity}] " . sprintf( __( '%1$s (ID: %2$s)', 'reportedip-malware-scanner' ), $finding['post_title'], $finding['post_id'] ) . "\n";
				// translators: %s: description of the problem.
				$output .= '   ' . sprintf( __( 'Problem: %s', 'reportedip-malware-scanner' ), $finding['description'] ) . "\n";
				$output .= $this->db_finding_customer_note_text( $finding );
				// translators: 1: post type, 2: post status.
				$output .= '   ' . sprintf( __( 'Type: %1$s | Status: %2$s', 'reportedip-malware-scanner' ), $finding['post_type'], $finding['post_status'] ) . "\n\n";
			}
		}

		if ( ! empty( $display_categories['options'] ) ) {
			// translators: %d: number of suspicious options.
			$output .= sprintf( __( 'Options with findings (%d):', 'reportedip-malware-scanner' ), count( $display_categories['options'] ) ) . "\n\n";
			foreach ( $display_categories['options'] as $i => $finding ) {
				$severity = $this->mail_severity( isset( $finding['severity'] ) ? (string) $finding['severity'] : 'medium' );
				$output  .= ( $i + 1 ) . ". [{$severity}] " . $finding['option_name'] . "\n";
				// translators: %s: description of the problem.
				$output .= '   ' . sprintf( __( 'Problem: %s', 'reportedip-malware-scanner' ), $finding['description'] ) . "\n";
				$output .= $this->db_finding_customer_note_text( $finding );
				$output .= "\n";
			}
		}

		if ( ! empty( $display_categories['users'] ) ) {
			// translators: %d: number of new admin users.
			$output .= sprintf( __( 'New administrator accounts (%d):', 'reportedip-malware-scanner' ), count( $display_categories['users'] ) ) . "\n\n";
			foreach ( $display_categories['users'] as $i => $finding ) {
				$severity = $this->mail_severity( isset( $finding['severity'] ) ? (string) $finding['severity'] : 'medium' );
				// translators: 1: title or login of the item, 2: numeric ID.
				$output .= ( $i + 1 ) . ". [{$severity}] " . sprintf( __( '%1$s (ID: %2$s)', 'reportedip-malware-scanner' ), $finding['user_login'], $finding['user_id'] ) . "\n";
				// translators: %s: email address.
				$output .= '   ' . sprintf( __( 'Email: %s', 'reportedip-malware-scanner' ), $finding['user_email'] ) . "\n";
				// translators: %s: registration date.
				$output .= '   ' . sprintf( __( 'Registered: %s', 'reportedip-malware-scanner' ), $finding['user_registered'] ) . "\n";
				$output .= $this->db_finding_customer_note_text( $finding );
				$output .= "\n";
			}
		}

		if ( ! empty( $display_categories['crons'] ) ) {
			// translators: %d: number of suspicious cron jobs.
			$output .= sprintf( __( 'Cron jobs with findings (%d):', 'reportedip-malware-scanner' ), count( $display_categories['crons'] ) ) . "\n\n";
			foreach ( $display_categories['crons'] as $i => $finding ) {
				$severity = $this->mail_severity( isset( $finding['severity'] ) ? (string) $finding['severity'] : 'medium' );
				$output  .= ( $i + 1 ) . ". [{$severity}] " . $finding['hook'] . "\n";
				// translators: %s: description of the problem.
				$output .= '   ' . sprintf( __( 'Problem: %s', 'reportedip-malware-scanner' ), $finding['description'] ) . "\n";
				$output .= $this->db_finding_customer_note_text( $finding );
				// translators: %s: pattern that triggered the finding.
				$output .= '   ' . sprintf( __( 'Pattern: %s', 'reportedip-malware-scanner' ), $finding['pattern_found'] ) . "\n\n";
			}
		}

		$output .= str_repeat( '=', 50 ) . "\n\n";
		/**
		 * Recommendations only for confirmed findings (consistent with the status 'infected'), otherwise a de-escalating hint.
		 */
		$has_confirmed = false;
		foreach ( $display_categories as $items ) {
			foreach ( $items as $item ) {
				if ( is_array( $item ) && ScanStatusEvaluator::isConfirmedDbFinding( $item ) ) {
					$has_confirmed = true;
					break 2;
				}
			}
		}

		if ( $has_confirmed ) {
			$output .= __( 'Recommended steps:', 'reportedip-malware-scanner' ) . "\n";
			$output .= '1. ' . __( 'Review the confirmed findings soon.', 'reportedip-malware-scanner' ) . "\n";
			$output .= '2. ' . __( 'Check unknown admin accounts.', 'reportedip-malware-scanner' ) . "\n";
			$output .= '3. ' . __( 'You can find detailed results in the dashboard.', 'reportedip-malware-scanner' ) . "\n\n";
		} else {
			$output .= __( 'Note:', 'reportedip-malware-scanner' ) . "\n";
			$output .= __( 'A manual review is recommended. In many cases these are legitimate plugin data or standard WordPress functions.', 'reportedip-malware-scanner' ) . "\n";
			$output .= __( 'You can find detailed results in the dashboard.', 'reportedip-malware-scanner' ) . "\n\n";
		}

		if ( $high_critical_categories !== null ) {
			$excluded_count = $total_findings - $hc_count;
			if ( $excluded_count > 0 ) {
				// translators: %d: number of low severity findings that are left out of the email.
				$output .= sprintf( _n( '%d finding with low severity is only shown in the dashboard and not reported by email.', '%d findings with low severity are only shown in the dashboard and not reported by email.', $excluded_count, 'reportedip-malware-scanner' ), $excluded_count ) . "\n\n";
			}
		}

		// translators: %s: host name or address of the website.
		$output .= sprintf( __( 'Website: %s', 'reportedip-malware-scanner' ), get_site_url() ) . "\n";
		// translators: %s: company or brand name.
		$output .= sprintf( __( 'Sent by: %s', 'reportedip-malware-scanner' ), $plugin_name ) . "\n";
		return $output;
	}
}
