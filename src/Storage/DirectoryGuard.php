<?php
/**
 * Central protection of the runtime directories against direct HTTP access.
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
 * Writes .htaccess (Apache 2.2 and 2.4) and an empty index.php into a directory. Legacy .htaccess files without the
 * 2.4 directive are upgraded on the next access.
 *
 * Replaces the scattered inline .htaccess writers of the individual classes. The former "Order deny,allow / Deny from
 * all" is Apache 2.2 syntax only: hosts without mod_access_compat (the default on current Apache 2.4) ignore it
 * silently, which left the scan state files publicly readable on a production host.
 */
final class DirectoryGuard {

	/**
	 * Protection content for both Apache generations. Nginx setups keep serving the files, only a server rule protects
	 * there; the JSON files therefore contain no secrets on purpose.
	 */
	public const HTACCESS_CONTENT = "# Scanner storage: access denied\n"
		. "<IfModule mod_authz_core.c>\n"
		. "\tRequire all denied\n"
		. "</IfModule>\n"
		. "<IfModule !mod_authz_core.c>\n"
		. "\tOrder deny,allow\n"
		. "\tDeny from all\n"
		. "</IfModule>\n";

	/**
	 * Protects a directory against direct HTTP access.
	 *
	 * Creates .htaccess and index.php; an existing .htaccess without "Require all denied" (legacy 2.2 version) is
	 * overwritten.
	 *
	 * @param string $dir Absolute directory path, with or without a trailing slash.
	 * @return void
	 */
	public static function protect( string $dir ): void {
		if ( $dir === '' || ! is_dir( $dir ) ) {
			return;
		}

		$dir = rtrim( $dir, '/\\' ) . '/';

		$htaccess = $dir . '.htaccess';
		if ( ! file_exists( $htaccess ) ) {
			@file_put_contents( $htaccess, self::HTACCESS_CONTENT );
		} else {
			$existing = @file_get_contents( $htaccess );
			if ( is_string( $existing ) && strpos( $existing, 'Require all denied' ) === false ) {
				@file_put_contents( $htaccess, self::HTACCESS_CONTENT );
			}
		}

		$index = $dir . 'index.php';
		if ( ! file_exists( $index ) ) {
			@file_put_contents( $index, "<?php\n// Silence is golden\n" );
		}
	}
}
