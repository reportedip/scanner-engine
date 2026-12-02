<?php
/**
 * Health checks of the scanner setup.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Diagnostics
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Diagnostics;

use ReportedIP\Scanner\Engine\LocalTime;
use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\ScanState;
use ReportedIP\Scanner\Engine\Storage\StoragePaths;
use ReportedIP\Scanner\Engine\Verification\NullVerifier;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * Each check returns a row with id, status (ok, warn or fail), what it found and the next step. Used by the doctor
 * command and by status pages of the hosts. id and status are machine keys; detail and next are translated. Add-ons hand
 * in rows of their own through the filter reportedip_scanner_doctor_checks.
 */
final class Doctor {

	/**
	 * A planned event whose run is due for longer than this many seconds counts as overdue: WP-Cron does not run.
	 */
	private const OVERDUE_AFTER = HOUR_IN_SECONDS;

	/**
	 * A running scan without progress for longer hangs, even with its next chunk planned.
	 */
	private const STALLED_AFTER = 30 * MINUTE_IN_SECONDS;

	/**
	 * A running scan without a planned next chunk hangs after this much time since its last progress; the window covers
	 * the moment between WP-Cron taking the event and the chunk planning its successor.
	 */
	private const LOST_CHUNK_AFTER = 5 * MINUTE_IN_SECONDS;

	/**
	 * Probe for the reachability of wp.org.
	 */
	public const WPORG_PROBE = 'https://api.wordpress.org/core/version-check/1.7/';

	/**
	 * A last scan older than this many days warns.
	 */
	private const WARN_AFTER_DAYS = 8;

	/**
	 * A last scan older than this many days fails.
	 */
	private const FAIL_AFTER_DAYS = 30;

	/**
	 * Runs all checks.
	 *
	 * @param ScanController $controller    Controller of the host.
	 * @param string         $commandPrefix Prefix for the commands named as next step, for example "wp reportedip-scanner".
	 * @return list<array{id: string, status: string, detail: string, next: string}>
	 */
	public static function checks( ScanController $controller, string $commandPrefix = '' ): array {
		$rows = array(
			self::php(),
			self::storage(),
			self::wporg( $controller, $commandPrefix ),
			self::themes( $controller ),
			self::cron( $commandPrefix, $controller->getScanState() ),
			self::lastScan( $controller, $commandPrefix ),
			self::verifier( $controller ),
			self::openFindings( $commandPrefix ),
		);

		$extra = apply_filters( 'reportedip_scanner_doctor_checks', array(), $commandPrefix );
		foreach ( is_array( $extra ) ? $extra : array() as $row ) {
			$row = is_array( $row ) ? self::addOnRow( $row ) : null;
			if ( $row !== null && ! in_array( $row['id'], array_column( $rows, 'id' ), true ) ) {
				$rows[] = $row;
			}
		}

		return $rows;
	}

	/**
	 * Row of a rule feed for an add-on that keeps one, in the texts of the engine catalog: ok, warn or fail as the add-on
	 * rates it, how long ago the last successful update was, and the next step unless the row is ok.
	 *
	 * @since 1.0.1
	 *
	 * @param string   $status  ok, warn or fail.
	 * @param int|null $age     Seconds since the last successful update, null when none is recorded.
	 * @param bool     $hasData Whether the site holds feed data at all.
	 * @param string   $next    Next step, for example the result of command().
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	public static function feedRow( string $status, ?int $age, bool $hasData, string $next = '-' ): array {
		if ( ! $hasData ) {
			$detail = __( 'No rule feed data yet, scans wait until the first update has arrived', 'reportedip-malware-scanner' );
		} elseif ( $age === null ) {
			$detail = __( 'Rule feed data is present, but no successful update is recorded', 'reportedip-malware-scanner' );
		} else {
			/* translators: %s: time since the last successful update of the rule feed, for example 2 days */
			$detail = sprintf( __( 'Rule feed last updated %s ago', 'reportedip-malware-scanner' ), human_time_diff( time() - $age, time() ) );
		}

		return self::row( 'feed', $status, $detail, $status === 'ok' ? '-' : $next );
	}

	/**
	 * Whether the storage directory exists, or can be created, and is writable.
	 *
	 * @return bool
	 */
	public static function storageWritable(): bool {
		$dir = StoragePaths::baseDir();

		return ( is_dir( $dir ) || wp_mkdir_p( $dir ) ) && is_writable( $dir );
	}

	/**
	 * PHP version.
	 *
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private static function php(): array {
		$ok = version_compare( PHP_VERSION, '8.1', '>=' );

		return self::row(
			'php',
			$ok ? 'ok' : 'fail',
			/* translators: %s: PHP version, for example 8.2.1 */
			sprintf( __( 'PHP %s', 'reportedip-malware-scanner' ), PHP_VERSION ),
			$ok ? '-' : __( 'Upgrade PHP to 8.1 or newer.', 'reportedip-malware-scanner' )
		);
	}

	/**
	 * Storage directory.
	 *
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private static function storage(): array {
		$dir = StoragePaths::baseDir();

		if ( self::storageWritable() ) {
			/* translators: %s: path of the storage directory */
			return self::row( 'storage', 'ok', sprintf( __( '%s is writable', 'reportedip-malware-scanner' ), $dir ) );
		}

		return self::row(
			'storage',
			'fail',
			/* translators: %s: path of the storage directory */
			sprintf( __( '%s is not writable', 'reportedip-malware-scanner' ), $dir ),
			/* translators: %s: path of the storage directory */
			sprintf( __( 'Create %s and make it writable for the PHP user.', 'reportedip-malware-scanner' ), $dir )
		);
	}

	/**
	 * Reachability of wp.org, which serves the checksums, and the plugins whose folder holds another package than the
	 * wordpress.org plugin of their name (slug_mismatch, from the cached sets).
	 *
	 * A mismatch warns: the folder is not compared, so the operator has to make sure the plugin comes from its vendor.
	 *
	 * @param ScanController $controller    Controller of the host.
	 * @param string         $commandPrefix Command prefix.
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private static function wporg( ScanController $controller, string $commandPrefix ): array {
		$response = wp_remote_head( self::WPORG_PROBE, array( 'timeout' => 5 ) );
		$code     = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
		$manager  = $controller->getWhitelistManager();
		$others   = $manager instanceof WhitelistManager ? $manager->slug_mismatches() : array();
		/* translators: %s: comma separated plugin folders */
		$mismatch = array() === $others ? '' : '; ' . sprintf( __( 'not compared, another package than on wordpress.org under the same name: %s', 'reportedip-malware-scanner' ), implode( ', ', $others ) );

		if ( $code === 200 ) {
			if ( '' === $mismatch ) {
				return self::row( 'wporg', 'ok', __( 'api.wordpress.org answers', 'reportedip-malware-scanner' ) );
			}

			return self::row(
				'wporg',
				'warn',
				__( 'api.wordpress.org answers', 'reportedip-malware-scanner' ) . $mismatch,
				/* translators: %s: command that compares one plugin, for example wp reportedip-scanner checksums verify --plugin=example */
				sprintf( __( 'Make sure these plugins come from their vendor; %s names their PHP files that differ from wordpress.org.', 'reportedip-malware-scanner' ), trim( $commandPrefix . ' checksums verify --plugin=' . $others[0] ) )
			);
		}

		$reason = is_wp_error( $response ) ? $response->get_error_message() : 'HTTP ' . $code;

		return self::row(
			'wporg',
			'warn',
			/* translators: %s: reason of the failed request, for example HTTP 503 */
			sprintf( __( 'api.wordpress.org unreachable (%s), files without checksums stay unverified', 'reportedip-malware-scanner' ), $reason ) . $mismatch,
			__( 'Allow outgoing HTTPS to api.wordpress.org and downloads.wordpress.org.', 'reportedip-malware-scanner' )
		);
	}

	/**
	 * Scheduled scanner events; warns when the file or the database scan is missing, or when a planned event (both scans,
	 * the weekly overview, the feed sync of a host that plans one, the next chunk of a running scan) is due for more than
	 * OVERDUE_AFTER. The advice follows DISABLE_WP_CRON: without WP-Cron only the system cron job runs the events. A sub
	 * site that leaves the scheduled file scan to the main site (ScanController::defersFileScan()) does not need its
	 * own file scan event. The advice for a missing scan keeps the configured frequency.
	 *
	 * A running scan whose next chunk is not planned (the event got lost) or that made no progress for STALLED_AFTER counts
	 * as overdue too, with the time since its last progress.
	 *
	 * @param string    $commandPrefix Command prefix.
	 * @param ScanState $scanState     States of the running scans.
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private static function cron( string $commandPrefix, ScanState $scanState ): array {
		$planned  = array();
		$missing  = array();
		$deferred = ScanController::defersFileScan();
		$overdue = array();
		foreach ( array(
			'scan'    => __( 'file scan', 'reportedip-malware-scanner' ),
			'db_scan' => __( 'database scan', 'reportedip-malware-scanner' ),
			'digest'  => '',
			'feed'    => '',
		) as $event => $label ) {
			$hook = Runtime::host()->hookName( $event );
			$next = wp_next_scheduled( $hook );
			if ( $next === false && 'scan' === $event && $deferred ) {
				$planned[] = __( 'on the main site', 'reportedip-malware-scanner' );
				continue;
			}
			if ( $next === false ) {
				if ( $label !== '' ) {
					$missing[] = $label;
				}
				continue;
			}
			if ( $label !== '' ) {
				$planned[] = wp_date( 'Y-m-d H:i', (int) $next );
			}
			if ( (int) $next < time() - self::OVERDUE_AFTER ) {
				$overdue[] = $hook . ' (' . human_time_diff( (int) $next, time() ) . ')';
			}
		}

		/** Chunk events carry the scan ID as argument, which wp_next_scheduled() without arguments never finds. */
		$cron = _get_cron_array();
		foreach ( array( 'scan_chunk', 'db_scan_chunk' ) as $event ) {
			$hook = Runtime::host()->hookName( $event );
			$due  = array();
			foreach ( is_array( $cron ) ? $cron : array() as $time => $hooks ) {
				if ( is_array( $hooks ) && isset( $hooks[ $hook ] ) ) {
					$due[] = (int) $time;
				}
			}
			if ( $due !== array() && min( $due ) < time() - self::OVERDUE_AFTER ) {
				$overdue[] = $hook . ' (' . human_time_diff( min( $due ), time() ) . ')';
				continue;
			}

			$state = $scanState->loadState( $event === 'scan_chunk' ? ScanState::KIND_FILE : ScanState::KIND_DB );
			if ( $state === null ) {
				continue;
			}
			$updated = (int) ( $state['updated_at'] ?? 0 );
			$age     = time() - $updated;
			if ( $age > self::STALLED_AFTER || ( $age > self::LOST_CHUNK_AFTER && ! self::chunkPlanned( $cron, $hook, (string) $state['scan_id'] ) ) ) {
				$overdue[] = $hook . ' (' . human_time_diff( $updated, time() ) . ')';
			}
		}

		$found = array();
		if ( $missing !== array() ) {
			/* translators: %s: the scans without a planned run, for example file scan, database scan */
			$found[] = sprintf( __( 'Not scheduled: %s', 'reportedip-malware-scanner' ), implode( ', ', $missing ) );
		}
		if ( $overdue !== array() ) {
			/* translators: %s: the overdue cron events, each with the time since it was due, for example reportedip_scanner_scan (24 days) */
			$found[] = sprintf( __( 'Overdue: %s', 'reportedip-malware-scanner' ), implode( ', ', $overdue ) );
		}
		if ( $found !== array() ) {
			$advice = defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON
				? __( 'WP-Cron is switched off on this site (DISABLE_WP_CRON). Check that the system cron job runs wp cron event run --due-now every five minutes.', 'reportedip-malware-scanner' )
				: __( 'WP-Cron did not run these events. Open the site once, or have the server run wp cron event run --due-now every five minutes.', 'reportedip-malware-scanner' );

			return self::row( 'cron', 'warn', implode( '; ', $found ), $missing !== array() ? self::command( $commandPrefix, 'scan schedule' ) : $advice );
		}

		/* translators: 1: date and time of the next file scan, or the text on the main site, 2: date and time of the next database scan */
		return self::row( 'cron', 'ok', sprintf( __( 'Next file scan %1$s, next database scan %2$s', 'reportedip-malware-scanner' ), $planned[0], $planned[1] ) );
	}

	/**
	 * Whether the cron array holds the chunk event of this scan.
	 *
	 * @param mixed  $cron   Cron array.
	 * @param string $hook   Chunk hook.
	 * @param string $scanId Scan ID, the argument of the event.
	 * @return bool
	 */
	private static function chunkPlanned( $cron, string $hook, string $scanId ): bool {
		foreach ( is_array( $cron ) ? $cron : array() as $hooks ) {
			foreach ( is_array( $hooks ) && is_array( $hooks[ $hook ] ?? null ) ? $hooks[ $hook ] : array() as $event ) {
				if ( ( $event['args'] ?? null ) === array( $scanId ) ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * Age of the newest stored result of both scan kinds, and the packages the last file scan still waits for checksums of.
	 *
	 * @param ScanController $controller    Controller.
	 * @param string         $commandPrefix Command prefix.
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private static function lastScan( ScanController $controller, string $commandPrefix ): array {
		$newest  = 0;
		$status  = '';
		$pending = 0;
		foreach ( array( ScanState::KIND_FILE, ScanState::KIND_DB ) as $kind ) {
			$result = $controller->getStoredResult( $kind );
			if ( $kind === ScanState::KIND_FILE ) {
				$pending = (int) ( $result['verification']['checksums_pending'] ?? 0 );
			}
			$time = LocalTime::toTimestamp( (string) ( $result['timestamp'] ?? '' ) );
			if ( $time > $newest ) {
				$newest = $time;
				$status = (string) ( $result['status'] ?? '' );
			}
		}

		$run = self::command( $commandPrefix, 'scan run' );
		if ( $newest === 0 ) {
			return self::row( 'last_scan', 'warn', __( 'No scan result yet', 'reportedip-malware-scanner' ), $run );
		}

		$days = (int) floor( ( time() - $newest ) / DAY_IN_SECONDS );
		/* translators: 1: age of the last scan in days, 2: result status of the scan, for example clean */
		$detail = sprintf( _n( 'Last scan %1$d day ago, status %2$s', 'Last scan %1$d days ago, status %2$s', $days, 'reportedip-malware-scanner' ), $days, $status );
		if ( $pending > 0 ) {
			/* translators: %d: number of packages (plugins, themes) whose checksums the last file scan did not get yet */
			$detail .= '; ' . sprintf( _n( '%d package still waits for its checksums', '%d packages still wait for their checksums', $pending, 'reportedip-malware-scanner' ), $pending );
		}

		if ( $days > self::FAIL_AFTER_DAYS ) {
			return self::row( 'last_scan', 'fail', $detail, $run );
		}

		if ( $days > self::WARN_AFTER_DAYS ) {
			return self::row( 'last_scan', 'warn', $detail, $run );
		}

		return self::row( 'last_scan', 'ok', $detail );
	}

	/**
	 * Which verifier the host uses.
	 *
	 * @param ScanController $controller Controller.
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private static function verifier( ScanController $controller ): array {
		$verifier = $controller->getVerifier();
		$mode     = $verifier instanceof NullVerifier ? 'local' : 'cloud';

		if ( ! $verifier->isReady() ) {
			return self::row(
				'verifier',
				'warn',
				/* translators: 1: verification mode, local or cloud, 2: why the verifier is not ready */
				sprintf( __( '%1$s, not ready: %2$s', 'reportedip-malware-scanner' ), $mode, $verifier->readinessMessage() ),
				__( 'Scans stay suspended until the verifier is ready.', 'reportedip-malware-scanner' )
			);
		}

		return self::row(
			'verifier',
			'ok',
			$mode === 'local' ? __( 'local, no central verdicts, signature hits high or critical are mailed', 'reportedip-malware-scanner' ) : __( 'cloud, AI-assisted verification by the central service', 'reportedip-malware-scanner' )
		);
	}

	/**
	 * Whether theme files are compared with checksums: without a theme provider they are checked for findings only, with
	 * one the row counts the themes with a cached set (child themes and themes without a wordpress.org release have none).
	 *
	 * @param ScanController $controller Controller of the host.
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private static function themes( ScanController $controller ): array {
		$manager = $controller->getWhitelistManager();
		$state   = $manager instanceof WhitelistManager ? $manager->theme_checksum_state() : array( 'provider' => false );

		if ( empty( $state['provider'] ) ) {
			/** The host words this row (whitelabel) through the same filter as the line of checksums verify, context doctor. */
			$detail = apply_filters( 'reportedip_scanner_theme_checksums_note', __( 'Themes are checked for findings only; theme checksums need the Business plan', 'reportedip-malware-scanner' ), 'doctor' );

			return self::row( 'themes', 'ok', is_string( $detail ) && '' !== $detail ? $detail : __( 'Themes are checked for findings only; theme checksums need the Business plan', 'reportedip-malware-scanner' ) );
		}

		return self::row(
			'themes',
			'ok',
			/* translators: 1: themes with checksums at hand, 2: installed themes */
			sprintf( _n( 'Theme checksums on: %1$d of %2$d theme has its set at hand. A scan fetches the set when it flags a theme file; child and premium themes have none', 'Theme checksums on: %1$d of %2$d themes have their set at hand. A scan fetches the set when it flags a theme file; child and premium themes have none', (int) $state['themes'], 'reportedip-malware-scanner' ), (int) $state['compared'], (int) $state['themes'] )
		);
	}

	/**
	 * Open entries of the findings ledger: low entries alone stay ok, medium and high warn, critical fails.
	 *
	 * @param string $commandPrefix Command prefix.
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private static function openFindings( string $commandPrefix ): array {
		$open     = ( new FindingsLedger() )->getOpenEntries();
		$critical = count(
			array_filter(
				$open,
				static fn( array $entry ): bool => ( $entry['severity'] ?? '' ) === 'critical'
			)
		);

		if ( $open === array() ) {
			return self::row( 'open_findings', 'ok', __( 'No open findings', 'reportedip-malware-scanner' ) );
		}

		/** Only explicit low entries are hints; a missing or unknown severity still warns. */
		$low    = count( array_filter( $open, static fn( array $entry ): bool => ( $entry['severity'] ?? '' ) === 'low' ) );
		$status = $critical > 0 ? 'fail' : ( $low === count( $open ) ? 'ok' : 'warn' );

		return self::row(
			'open_findings',
			$status,
			/* translators: 1: number of open findings, 2: number of critical ones among them */
			sprintf( _n( '%1$d open finding, %2$d critical', '%1$d open findings, %2$d critical', count( $open ), 'reportedip-malware-scanner' ), count( $open ), $critical ),
			'ok' === $status ? '-' : self::command( $commandPrefix, 'findings list --status=open' )
		);
	}

	/**
	 * A row an add-on handed in, in the shape of the built-in rows; null when it lacks an ID or a detail or has an unknown
	 * status. An ok row has nothing to do.
	 *
	 * @param array<mixed> $row Row of the filter.
	 * @return array{id: string, status: string, detail: string, next: string}|null
	 */
	private static function addOnRow( array $row ): ?array {
		$id     = $row['id'] ?? '';
		$status = $row['status'] ?? '';
		$detail = $row['detail'] ?? '';
		$next   = $row['next'] ?? '-';
		if ( ! is_string( $id ) || $id === '' || ! in_array( $status, array( 'ok', 'warn', 'fail' ), true ) || ! is_string( $detail ) || $detail === '' || ! is_string( $next ) ) {
			return null;
		}

		return self::row( $id, $status, $detail, $status === 'ok' || $next === '' ? '-' : $next );
	}

	/**
	 * Builds a result row.
	 *
	 * @param string $id     Check id.
	 * @param string $status ok, warn or fail.
	 * @param string $detail What the check found.
	 * @param string $next   Next step, '-' when there is nothing to do.
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private static function row( string $id, string $status, string $detail, string $next = '-' ): array {
		return array(
			'id'     => $id,
			'status' => $status,
			'detail' => $detail,
			'next'   => $next,
		);
	}

	/**
	 * A command line with the host prefix, as the next step of a row; an add-on builds the next step of its rows with it.
	 *
	 * @param string $commandPrefix Command prefix.
	 * @param string $sub           Sub command with arguments.
	 * @return string
	 */
	public static function command( string $commandPrefix, string $sub ): string {
		/* translators: %s: WP-CLI command, for example wp reportedip-scanner scan run */
		return sprintf( __( 'Run: %s', 'reportedip-malware-scanner' ), trim( $commandPrefix . ' ' . $sub ) );
	}
}
