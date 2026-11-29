<?php
/**
 * WP-CLI command group settings.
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

use ReportedIP\Scanner\Engine\Contracts\SettingsWriterInterface;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\Settings;

/**
 * Shows and changes the scanner settings. Keys and allowed values come from Settings::spec().
 */
final class SettingsCommand {

	/**
	 * Accepted spellings of a bool.
	 */
	private const BOOLS = array(
		'true'  => true,
		'1'     => true,
		'yes'   => true,
		'on'    => true,
		'false' => false,
		'0'     => false,
		'no'    => false,
		'off'   => false,
	);

	/**
	 * Lists every setting with its value and its default.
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
	 *     wp reportedip-scanner settings list
	 *
	 * @subcommand list
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function list_( array $args, array $assoc_args ): void {
		unset( $args );

		$rows = array();
		foreach ( array_keys( Settings::spec() ) as $key ) {
			$rows[] = array(
				'key'     => $key,
				'value'   => $this->show( $key, Settings::get( $key ) ),
				'default' => $this->show( $key, Settings::DEFAULTS[ $key ] ?? null ),
			);
		}

		Output::items( (string) ( $assoc_args['format'] ?? 'table' ), $rows, array( 'key', 'value', 'default' ), array_column( $rows, 'value', 'key' ) );
	}

	/**
	 * Prints the value of one setting.
	 *
	 * ## OPTIONS
	 *
	 * <key>
	 * : Setting key, `settings list` shows them.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner settings get sensitivity
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function get( array $args, array $assoc_args ): void {
		unset( $assoc_args );

		$key = trim( (string) ( $args[0] ?? '' ) );
		if ( ! isset( Settings::spec()[ $key ] ) ) {
			Output::refuse( $this->unknown( $key ) );
			return;
		}

		Output::line( $this->show( $key, Settings::get( $key ) ) );
	}

	/**
	 * Changes one setting.
	 *
	 * Unknown keys and invalid values exit with 2 and name the allowed values. Only a host that allows it stores the value,
	 * for any other host the command refuses with exit 2.
	 *
	 * ## OPTIONS
	 *
	 * <key>
	 * : Setting key, `settings list` shows them.
	 *
	 * <value>
	 * : New value. A bool is true or false, a list is comma separated, an empty value clears an address or a list.
	 *
	 * ## EXAMPLES
	 *
	 *     wp reportedip-scanner settings set sensitivity high
	 *     wp reportedip-scanner settings set excluded_paths "wp-content/cache,wp-content/backups"
	 *
	 * @param array<int, string>   $args       Positional arguments.
	 * @param array<string, mixed> $assoc_args Associative arguments.
	 * @return void
	 */
	public function set( array $args, array $assoc_args ): void {
		unset( $assoc_args );

		$key = trim( (string) ( $args[0] ?? '' ) );
		if ( ! isset( Settings::spec()[ $key ] ) ) {
			Output::refuse( $this->unknown( $key ) );
			return;
		}
		if ( ! isset( $args[1] ) ) {
			Output::refuse( sprintf( 'Name the value: `wp %s settings set %s <value>`. Allowed values: %s.', Context::prefix(), $key, $this->allowed( $key ) ) );
			return;
		}

		$raw   = trim( (string) $args[1] );
		$value = $this->parse( $key, $raw );
		if ( null === $value ) {
			Output::refuse( sprintf( '"%s" is not valid for %s. Allowed values: %s.', $raw, $key, $this->allowed( $key ) ) );
			return;
		}

		$host = Runtime::host();
		if ( ! $host instanceof SettingsWriterInterface ) {
			Output::refuse( 'This host does not allow settings changes from the command line' );
			return;
		}
		if ( ! $host->saveSetting( $key, $value ) ) {
			Output::refuse( sprintf( 'The setting %s could not be stored.', $key ) );
			return;
		}

		Output::success( sprintf( 'Set %s to %s.', $key, $this->show( $key, $value ) ) );
	}

	/**
	 * Converts the text of the command line to the value of a setting.
	 *
	 * @param string $key Setting key.
	 * @param string $raw Trimmed text.
	 * @return mixed The value, null when the text is not allowed for the key.
	 */
	private function parse( string $key, string $raw ): mixed {
		$spec = Settings::spec()[ $key ];

		switch ( $spec['kind'] ) {
			case 'bool':
				return self::BOOLS[ strtolower( $raw ) ] ?? null;
			case 'choice':
				return in_array( $raw, $spec['choices'] ?? array(), true ) ? $raw : null;
			case 'email':
				return '' === $raw || is_email( $raw ) ? $raw : null;
			default:
				return array_values( array_filter( array_map( 'trim', explode( ',', $raw ) ), static fn( string $path ): bool => '' !== $path ) );
		}
	}

	/**
	 * The allowed values of a key as text for a message.
	 *
	 * @param string $key Setting key.
	 * @return string
	 */
	private function allowed( string $key ): string {
		$spec = Settings::spec()[ $key ];

		switch ( $spec['kind'] ) {
			case 'bool':
				return 'true, false';
			case 'choice':
				return implode( ', ', $spec['choices'] ?? array() );
			case 'email':
				return 'an email address, or an empty value to clear it';
			default:
				return 'comma separated paths, or an empty value to clear the list';
		}
	}

	/**
	 * A value as the command prints it.
	 *
	 * @param string $key   Setting key.
	 * @param mixed  $value Value.
	 * @return string
	 */
	private function show( string $key, mixed $value ): string {
		if ( 'bool' === ( Settings::spec()[ $key ]['kind'] ?? '' ) ) {
			return $value ? 'true' : 'false';
		}

		return is_array( $value ) ? implode( ',', array_map( 'strval', $value ) ) : (string) $value;
	}

	/**
	 * Message for a key that is no setting.
	 *
	 * @param string $key Key as typed.
	 * @return string
	 */
	private function unknown( string $key ): string {
		return sprintf( 'Unknown setting "%s". Settings: %s.', $key, implode( ', ', array_keys( Settings::spec() ) ) );
	}
}
