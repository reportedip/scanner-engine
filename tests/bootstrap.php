<?php
/**
 * PHPUnit bootstrap for unit tests (Brain Monkey, no WordPress test install needed).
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

require_once dirname( __DIR__ ) . '/vendor/autoload.php';

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', sys_get_temp_dir() . '/reportedip-scanner-engine-tests/wp/' );
}
if ( ! defined( 'WP_CONTENT_DIR' ) ) {
	define( 'WP_CONTENT_DIR', sys_get_temp_dir() . '/reportedip-scanner-engine-tests/wp/wp-content' );
}

foreach ( array(
	'MINUTE_IN_SECONDS' => 60,
	'HOUR_IN_SECONDS'   => 3600,
	'DAY_IN_SECONDS'    => 86400,
	'WEEK_IN_SECONDS'   => 604800,
	'MONTH_IN_SECONDS'  => 2592000,
	'YEAR_IN_SECONDS'   => 31536000,
) as $reportedip_constant => $reportedip_seconds ) {
	if ( ! defined( $reportedip_constant ) ) {
		define( $reportedip_constant, $reportedip_seconds );
	}
}
unset( $reportedip_constant, $reportedip_seconds );

if ( ! is_dir( WP_CONTENT_DIR ) ) {
	mkdir( WP_CONTENT_DIR, 0777, true );
}

require_once __DIR__ . '/stubs.php';
require_once __DIR__ . '/Support/FakeWpCli.php';
