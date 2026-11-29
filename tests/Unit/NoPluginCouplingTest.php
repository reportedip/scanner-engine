<?php
/**
 * Guards both packages against references to the former host plugin.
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

use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;

/**
 * Scans every source file of the engine and, when present, the cloud package.
 */
final class NoPluginCouplingTest extends TestCase {

	/**
	 * Strings that only make sense inside the former host plugin, checked in every line of every source file.
	 *
	 * @var array<int, string>
	 */
	private const FORBIDDEN = array(
		'contexlabs_support',
		'CMSAdmins\\',
		'cmsadmins_debug_log',
		'BrandManager',
		'PluginPaths',
		'CMS_VERSION',
		'dirname(__DIR__, 4)',
		"get_option('cmsadmins",
		"get_option('contexlabs",
		"_transient('cmsadmins",
		"_transient('contexlabs",
		"'cmsadmins_",
		"'contexlabs_",
		'cmsadmins-maintenance',
		'contexlabs-malware-scanner',
		'admin.cms-admins.de',
		'ps@cms-admins.de',
		'cms-admins.de',
		'contexlabs.de',
	);

	/**
	 * No source file of either package contains a host plugin string.
	 *
	 * The cloud package is checked whenever it sits next to the engine (monorepo layout).
	 *
	 * @return void
	 */
	public function test_src_has_no_plugin_coupling(): void {
		$roots = array( dirname( __DIR__, 2 ) . '/src' );
		$cloud = dirname( __DIR__, 3 ) . '/scanner-cloud/src';
		if ( is_dir( $cloud ) ) {
			$roots[] = $cloud;
		}

		$hits  = array();
		$files = 0;
		foreach ( $roots as $root ) {
			$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, RecursiveDirectoryIterator::SKIP_DOTS ) );
			foreach ( $iterator as $file ) {
				if ( 'php' !== $file->getExtension() ) {
					continue;
				}
				++$files;
				$lines = (array) file( $file->getPathname() );
				foreach ( $lines as $number => $line ) {
					foreach ( self::FORBIDDEN as $needle ) {
						if ( false !== strpos( (string) $line, $needle ) ) {
							$hits[] = sprintf( '%s:%d contains %s', substr( $file->getPathname(), strlen( dirname( $root, 2 ) ) + 1 ), $number + 1, $needle );
						}
					}
				}
			}
		}

		self::assertGreaterThan( 0, $files );
		self::assertSame( array(), $hits, implode( "\n", $hits ) );
	}
}
