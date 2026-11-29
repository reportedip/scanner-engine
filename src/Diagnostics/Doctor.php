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

/**
 * Each check returns a row with id, status (ok, warn or fail), what it found and the next step. Used by the doctor
 * command and by status pages of the hosts. id and status are machine keys; detail and next are translated.
 */
final class Doctor {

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
		return array(
			self::php(),
			self::storage(),
			self::wporg(),
			self::cron( $commandPrefix ),
			self::lastScan( $controller, $commandPrefix ),
			self::verifier( $controller ),
			self::openFindings( $commandPrefix ),
		);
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
	 * Reachability of wp.org, which serves the checksums.
	 *
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private static function wporg(): array {
		$response = wp_remote_head( self::WPORG_PROBE, array( 'timeout' => 5 ) );
		$code     = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );

		if ( $code === 200 ) {
			return self::row( 'wporg', 'ok', __( 'api.wordpress.org answers', 'reportedip-malware-scanner' ) );
		}

		$reason = is_wp_error( $response ) ? $response->get_error_message() : 'HTTP ' . $code;

		return self::row(
			'wporg',
			'warn',
			/* translators: %s: reason of the failed request, for example HTTP 503 */
			sprintf( __( 'api.wordpress.org unreachable (%s), files without checksums stay unverified', 'reportedip-malware-scanner' ), $reason ),
			__( 'Allow outgoing HTTPS to api.wordpress.org and downloads.wordpress.org.', 'reportedip-malware-scanner' )
		);
	}

	/**
	 * Scheduled file and database scans; warns when either is missing.
	 *
	 * @param string $commandPrefix Command prefix.
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private static function cron( string $commandPrefix ): array {
		$planned = array();
		$missing = array();
		foreach ( array(
			'scan'    => __( 'file scan', 'reportedip-malware-scanner' ),
			'db_scan' => __( 'database scan', 'reportedip-malware-scanner' ),
		) as $event => $label ) {
			$next = wp_next_scheduled( Runtime::host()->hookName( $event ) );
			if ( $next === false ) {
				$missing[] = $label;
			} else {
				$planned[] = wp_date( 'Y-m-d H:i', (int) $next );
			}
		}

		if ( $missing !== array() ) {
			/* translators: %s: the scans without a planned run, for example file scan, database scan */
			return self::row( 'cron', 'warn', sprintf( __( 'Not scheduled: %s', 'reportedip-malware-scanner' ), implode( ', ', $missing ) ), self::command( $commandPrefix, 'scan schedule --frequency=weekly' ) );
		}

		/* translators: 1: date and time of the next file scan, 2: date and time of the next database scan */
		return self::row( 'cron', 'ok', sprintf( __( 'Next file scan %1$s, next database scan %2$s', 'reportedip-malware-scanner' ), $planned[0], $planned[1] ) );
	}

	/**
	 * Age of the newest stored result of both scan kinds.
	 *
	 * @param ScanController $controller    Controller.
	 * @param string         $commandPrefix Command prefix.
	 * @return array{id: string, status: string, detail: string, next: string}
	 */
	private static function lastScan( ScanController $controller, string $commandPrefix ): array {
		$newest = 0;
		$status = '';
		foreach ( array( ScanState::KIND_FILE, ScanState::KIND_DB ) as $kind ) {
			$result = $controller->getStoredResult( $kind );
			$time   = LocalTime::toTimestamp( (string) ( $result['timestamp'] ?? '' ) );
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
			$mode === 'local' ? __( 'local, no central verdicts, signature hits high or critical are mailed', 'reportedip-malware-scanner' ) : __( 'cloud, findings are verified by the central service', 'reportedip-malware-scanner' )
		);
	}

	/**
	 * Open entries of the findings ledger.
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

		return self::row(
			'open_findings',
			$critical > 0 ? 'fail' : 'warn',
			/* translators: 1: number of open findings, 2: number of critical ones among them */
			sprintf( _n( '%1$d open finding, %2$d critical', '%1$d open findings, %2$d critical', count( $open ), 'reportedip-malware-scanner' ), count( $open ), $critical ),
			self::command( $commandPrefix, 'findings list --status=open' )
		);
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
	 * A command line with the host prefix.
	 *
	 * @param string $commandPrefix Command prefix.
	 * @param string $sub           Sub command with arguments.
	 * @return string
	 */
	private static function command( string $commandPrefix, string $sub ): string {
		/* translators: %s: WP-CLI command, for example wp reportedip-scanner scan run */
		return sprintf( __( 'Run: %s', 'reportedip-malware-scanner' ), trim( $commandPrefix . ' ' . $sub ) );
	}
}
