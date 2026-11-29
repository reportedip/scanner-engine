<?php
/**
 * Upgrades unguarded .json stores of existing installations to the guarded format once.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Storage
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Storage;

/**
 * Converts <name>.json into <name>.php with a guard. Unreadable old files are removed instead of adopted: their content
 * is worthless, but their retrievability is not.
 *
 * Without this step the guard would only protect newly written files, while years old scan reports on nginx hosts would
 * stay retrievable by URL.
 */
final class LegacyJsonMigrator {

	/**
	 * Option flag: the migration already ran.
	 *
	 * The version number in the key re-runs the migration when the storage format changes, so installations holding the
	 * previous version upgrade their stores on their own. v3 = encoded format (base64/deflate) against hoster antivirus
	 * false positives. Host option key, resolved through HostInterface::optionName().
	 */
	public const DONE_OPTION = 'guarded_storage_v3';

	/**
	 * Runtime stores below the storage base. Since v3 this includes the feed and signature directories, which held the
	 * plaintext regex signatures and free text fingerprints that triggered hoster antivirus scanners.
	 *
	 * @var array<int, string>
	 */
	private const DIRECTORIES = array( 'state', 'scans', 'db-scans', 'whitelist', 'db-whitelist', 'signatures' );

	/**
	 * Runs the migration once over all runtime stores.
	 *
	 * Idempotent and cheap: after the first run an option flag decides, no directory scan happens any more.
	 *
	 * @param string|null $baseDir Base directory (default: runtime storage).
	 * @return void
	 */
	public static function runOnce( ?string $baseDir = null ): void {
		if ( function_exists( 'get_option' ) && get_option( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( self::DONE_OPTION ) ) ) {
			return;
		}

		if ( $baseDir === null ) {
			if ( ! defined( 'WP_CONTENT_DIR' ) ) {
				return;
			}
			$baseDir = StoragePaths::baseDir();
		}

		$total = 0;
		foreach ( self::DIRECTORIES as $sub ) {
			$total += self::migrateDirectory( rtrim( $baseDir, '/\\' ) . '/' . $sub );
		}

		if ( $total > 0 ) {
			\ReportedIP\Scanner\Engine\Runtime::host()->log(
				sprintf(
					'Malware Scanner: %d unguarded stores migrated to the guarded format.',
					$total
				)
			);
		}

		if ( function_exists( 'update_option' ) ) {
			update_option( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( self::DONE_OPTION ), time(), false );
		}
	}

	/**
	 * Migrates all .json files of a directory.
	 *
	 * @param string $dir Absolute directory path.
	 * @return int Number of migrated files.
	 */
	public static function migrateDirectory( string $dir ): int {
		if ( $dir === '' || ! is_dir( $dir ) ) {
			return 0;
		}

		$dir      = rtrim( $dir, '/\\' );
		$migrated = 0;

		foreach ( (array) glob( $dir . '/*.json' ) as $old ) {
			if ( ! is_string( $old ) || ! is_file( $old ) ) {
				continue;
			}

			$raw = @file_get_contents( $old );
			if ( $raw === false ) {
				continue;
			}

			$data = GuardedJson::decode( $raw );
			if ( $data === null ) {
				/**
				 * Unusable content: remove instead of carrying it along, otherwise the useless file would stay retrievable.
				 */
				@unlink( $old );
				continue;
			}

			$content = GuardedJson::encode( $data );
			if ( $content === null ) {
				continue;
			}

			$fresh = dirname( $old ) . '/' . GuardedJson::guardedName( basename( $old ) );
			$stamp = @filemtime( $old );

			if ( @file_put_contents( $fresh, $content ) === false ) {
				continue;
			}

			/**
			 * Keep the modification date: the retention of the last ten reports sorts by it. Without it all reports would carry the
			 * same timestamp after the migration and the cleanup would delete arbitrarily, including the newest one.
			 */
			if ( $stamp !== false ) {
				@touch( $fresh, $stamp );
			}

			@unlink( $old );
			++$migrated;
		}

		/**
		 * Step 2 moves stores into the encoded v3 format. This covers plaintext guarded v2 files (guard plus plaintext JSON) as
		 * well as bare .php stores. Already encoded v3 files are skipped: a plain strncmp on the guard would wrongly rate v2 as
		 * done (both start with the guard). Files without a usable JSON part (for example the protective index.php) stay
		 * untouched, nothing is ever deleted here.
		 */
		foreach ( (array) glob( $dir . '/*.php' ) as $file ) {
			if ( ! is_string( $file ) || ! is_file( $file ) || basename( $file ) === 'index.php' ) {
				continue;
			}

			$raw = @file_get_contents( $file );
			if ( $raw === false || GuardedJson::isEncoded( $raw ) ) {
				continue;
			}

			$data = GuardedJson::decode( $raw );
			if ( $data === null ) {
				continue;
			}

			$content = GuardedJson::encode( $data );
			$stamp   = @filemtime( $file );
			if ( $content === null || @file_put_contents( $file, $content ) === false ) {
				continue;
			}
			if ( $stamp !== false ) {
				@touch( $file, $stamp );
			}

			++$migrated;
		}

		return $migrated;
	}
}
