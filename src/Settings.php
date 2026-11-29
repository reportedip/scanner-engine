<?php
/**
 * Engine setting defaults.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine;

/**
 * Reads settings through the host and falls back to the defaults of a fresh install.
 */
final class Settings {

	/**
	 * Values used when the host has nothing stored.
	 *
	 * @var array<string, mixed>
	 */
	public const DEFAULTS = array(
		'frequency'          => 'weekly',
		'notification_email' => '',
		'sensitivity'        => 'standard',
		'auto_email'         => true,
		'scan_uploads'       => true,
		'excluded_paths'     => array(),
	);

	/**
	 * Kind and allowed values of every key in DEFAULTS, for the CLI and any other writer of settings.
	 *
	 * Kinds: bool, choice (values in choices), email (empty clears it) and list (comma separated on the command line).
	 *
	 * @return array<string, array{kind: string, choices?: array<int, string>}>
	 */
	public static function spec(): array {
		return array(
			'frequency'          => array(
				'kind'    => 'choice',
				'choices' => array( 'daily', 'weekly' ),
			),
			'notification_email' => array( 'kind' => 'email' ),
			'sensitivity'        => array(
				'kind'    => 'choice',
				'choices' => array( 'standard', 'high' ),
			),
			'auto_email'         => array( 'kind' => 'bool' ),
			'scan_uploads'       => array( 'kind' => 'bool' ),
			'excluded_paths'     => array( 'kind' => 'list' ),
		);
	}

	/**
	 * Returns the host value of a setting or its default.
	 *
	 * @param string $key Setting key.
	 * @return mixed
	 */
	public static function get( string $key ): mixed {
		return Runtime::host()->setting( $key, self::DEFAULTS[ $key ] ?? null );
	}
}
