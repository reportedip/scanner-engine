<?php
/**
 * WP-CLI command group signatures custom.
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

use ReportedIP\Scanner\Engine\Signatures\SignatureDatabase;
use ReportedIP\Scanner\Engine\Signatures\SignatureLinter;

/**
 * Adds and removes the signatures of this site. Registered as `signatures custom`, so WP-CLI nests it below `signatures`.
 */
final class SignaturesCustomCommand {

	/**
	 * Adds a signature of your own.
	 *
	 * The pattern is a regular expression without delimiters, matched case insensitive against the content of a file. It has
	 * to compile and may not use lookarounds. Test it with `signatures test` before the next scan relies on it.
	 *
	 * ## OPTIONS
	 *
	 * <id>
	 * : Unique ID of the signature, letters, digits, dot, dash and underscore.
	 *
	 * --pattern=<regex>
	 * : Regular expression without delimiters.
	 *
	 * --severity=<severity>
	 * : How serious a match is.
	 * ---
	 * options:
	 *   - low
	 *   - medium
	 *   - high
	 *   - critical
	 * ---
	 *
	 * [--description=<text>]
	 * : What the signature finds.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner signatures custom add own_shell --pattern="evil_shell\(" --severity=high
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function add( array $args, array $assoc_args ): void {
		$id      = trim( (string) ( $args[0] ?? '' ) );
		$pattern = (string) ( $assoc_args['pattern'] ?? '' );
		if ( 1 !== preg_match( '/^[A-Za-z0-9_.-]{1,64}$/', $id ) ) {
			Output::refuse( 'Name an ID of up to 64 letters, digits, dots, dashes or underscores: `wp ' . Context::prefix() . ' signatures custom add <id> --pattern=<regex> --severity=<severity>`.' );
			return;
		}

		$signature = array(
			'id'          => $id,
			'pattern'     => $pattern,
			'description' => trim( (string) ( $assoc_args['description'] ?? '' ) ) ?: 'Custom signature ' . $id,
			'severity'    => (string) ( $assoc_args['severity'] ?? '' ),
			'category'    => 'custom',
		);

		$database = new SignatureDatabase();
		$problem  = $database->validate_signature( $signature );
		if ( true !== $problem ) {
			Output::refuse( sprintf( 'The signature is not valid: %s. --pattern needs a regex that compiles, --severity is low, medium, high or critical.', $problem ) );
			return;
		}
		foreach ( SignatureLinter::LOOKAROUNDS as $lookaround ) {
			if ( false !== strpos( $pattern, $lookaround ) ) {
				Output::refuse( sprintf( 'The pattern uses the lookaround %s, custom signatures do not allow lookarounds.', $lookaround ) );
				return;
			}
		}
		if ( null !== $database->get_signature_by_id( $id ) ) {
			Output::refuse( sprintf( 'A signature with the ID %s exists. `wp %s signatures list` shows the IDs.', $id, Context::prefix() ) );
			return;
		}

		if ( ! $database->add_custom_signature( $signature ) ) {
			Output::refuse( 'The signature could not be saved.' );
			return;
		}

		Output::success( sprintf( 'Added the custom signature %s. The next scan uses it.', $id ) );
	}

	/**
	 * Removes a signature of your own. Bundled and feed signatures cannot be removed.
	 *
	 * ## OPTIONS
	 *
	 * <id>
	 * : ID of the custom signature.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner signatures custom remove own_shell
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function remove( array $args, array $assoc_args ): void {
		unset( $assoc_args );

		$id       = trim( (string) ( $args[0] ?? '' ) );
		$database = new SignatureDatabase();
		$found    = false;
		foreach ( $database->get_all_signatures() as $signature ) {
			$found = $found || ( ! empty( $signature['custom'] ) && ( $signature['id'] ?? null ) === $id );
		}
		if ( ! $found ) {
			Output::refuse( sprintf( 'No custom signature with the ID "%s". `wp %s signatures list` shows the sources.', $id, Context::prefix() ) );
			return;
		}

		if ( ! $database->remove_custom_signature( $id ) ) {
			Output::refuse( 'The signature could not be removed.' );
			return;
		}

		Output::success( sprintf( 'Removed the custom signature %s.', $id ) );
	}
}
