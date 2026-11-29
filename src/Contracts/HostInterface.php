<?php
/**
 * Contract between the engine and the plugin that hosts it.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Contracts
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Contracts;

/**
 * Everything the engine needs from its host: settings, names, logging, brand and paths.
 */
interface HostInterface {

	/**
	 * Reads one scanner setting.
	 *
	 * Keys: frequency, notification_email, sensitivity, auto_email, scan_uploads, excluded_paths.
	 *
	 * @param string $key     Engine setting key.
	 * @param mixed  $fallback Value when the host has none stored.
	 * @return mixed
	 */
	public function setting( string $key, mixed $fallback = null ): mixed;

	/**
	 * Maps an engine option or transient key to the host's stored name.
	 *
	 * Options: chunked_enabled, cron_config_hash, cron_migrated, scans_migrated, scan_state_meta, feed_meta,
	 * verdict_epoch, guarded_storage_v3, feed_hashes_purged, verdict_warmup, custom_signatures, db_whitelist.
	 * Transients: last_scan, last_db_scan, scan_lock, db_scan_lock, core_checksums, verify_cache, verify_failures,
	 * lookup_failures, submit_dedup, submit_failures, submit_content_dedup, submit_content_failures,
	 * feed_health_notified.
	 *
	 * @param string $key Engine key.
	 * @return string
	 */
	public function optionName( string $key ): string;

	/**
	 * Maps an engine cron event or action to the host's hook name.
	 *
	 * Events: scan, db_scan, scan_chunk, db_scan_chunk, digest, feed. Action: schedule, fired by `scan schedule` with the
	 * frequency and the disabled flag; the host plans its jobs there, the engine schedules no recurring event itself.
	 *
	 * @param string $event Engine event.
	 * @return string
	 */
	public function hookName( string $event ): string;

	/**
	 * Writes a diagnostic message to the host log.
	 *
	 * @param string $message Message without prefix.
	 * @param string $level   debug, info, warning or error.
	 * @return void
	 */
	public function log( string $message, string $level = 'debug' ): void;

	/**
	 * Company or product name shown in reports and mails.
	 *
	 * @return string
	 */
	public function brandName(): string;

	/**
	 * Prefix for lines the engine writes to the PHP error log.
	 *
	 * @return string
	 */
	public function logPrefix(): string;

	/**
	 * Addresses that receive scanner alerts.
	 *
	 * @return list<string>
	 */
	public function notificationRecipients(): array;

	/**
	 * Folder name of the host plugin, excluded from scanning.
	 *
	 * @return string
	 */
	public function selfSlug(): string;

	/**
	 * Absolute storage directory for scan data, without trailing slash.
	 *
	 * @return string
	 */
	public function storageDir(): string;
}
