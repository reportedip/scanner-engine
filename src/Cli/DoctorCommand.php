<?php
/**
 * WP-CLI command doctor.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Cli
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Cli;

use ReportedIP\Scanner\Engine\Diagnostics\Doctor;

/**
 * Prints the health checks of the scanner setup.
 */
final class DoctorCommand {

	/**
	 * Checks PHP, storage, wp.org, cron, the age of the last scan, the verifier and the open findings, then the rows of
	 * add-ons (with Scanner Pro the age of the rule feed).
	 *
	 * Every row names what it found and the next step. The cron row warns when a planned scanner event is due for more than
	 * an hour. Exits with 2 when the storage directory is not writable, because no scan can run then.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - yaml
	 *   - csv
	 *   - summary
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner doctor
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function __invoke( array $args, array $assoc_args ): void {
		$checks = Doctor::checks( Context::controller(), 'wp ' . Context::prefix() );

		Output::items(
			(string) ( $assoc_args['format'] ?? 'table' ),
			$checks,
			array( 'id', 'status', 'detail', 'next' ),
			array_column( $checks, 'status', 'id' )
		);

		foreach ( $checks as $check ) {
			if ( $check['id'] === 'storage' && $check['status'] === 'fail' ) {
				Output::halt( ExitCode::NOT_STARTED );
			}
		}
	}
}
