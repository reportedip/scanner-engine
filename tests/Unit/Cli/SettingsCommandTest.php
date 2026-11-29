<?php
/**
 * Tests for the settings command group.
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

namespace ReportedIP\Scanner\Engine\Tests\Unit\Cli;

use Brain\Monkey\Functions;
use ReportedIP\Scanner\Engine\Cli\ExitCode;
use ReportedIP\Scanner\Engine\Cli\SettingsCommand;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\Settings;
use ReportedIP\Scanner\Engine\Tests\Support\CliTestCase;
use ReportedIP\Scanner\Engine\Tests\Support\FakeHost;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWritableHost;

/**
 * Covers list and get, the validation of set and the host that does or does not write.
 */
final class SettingsCommandTest extends CliTestCase {

	/**
	 * Runs a settings subcommand and returns the exit code.
	 *
	 * @param string             $method list_, get or set.
	 * @param array<int, string> $args   Positional arguments.
	 * @return int
	 */
	private function execute( string $method, array $args = array() ): int {
		return $this->exitCode(
			static function () use ( $method, $args ): void {
				( new SettingsCommand() )->$method( $args, array() );
			}
		);
	}

	/**
	 * Registers a host that stores settings.
	 *
	 * @return FakeWritableHost
	 */
	private function writableHost(): FakeWritableHost {
		$host = new FakeWritableHost( array(), $this->storageDir );
		Runtime::setHost( $host );

		return $host;
	}

	/**
	 * Every key of the defaults has a spec, so the command can neither miss a setting nor accept a stray key.
	 *
	 * @return void
	 */
	public function test_spec_covers_every_default(): void {
		self::assertSame( array_keys( Settings::DEFAULTS ), array_keys( Settings::spec() ) );
	}

	/**
	 * A key that is no setting exits with 2 and names the settings.
	 *
	 * @return void
	 */
	public function test_settings_set_rejects_unknown_key(): void {
		$host = $this->writableHost();

		self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'set', array( 'colour', 'blue' ) ) );
		self::assertStringContainsString( 'Unknown setting "colour"', $this->output() );
		self::assertStringContainsString( 'sensitivity', $this->output() );
		self::assertSame( array(), $host->saved );
		self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'get', array( 'colour' ) ) );
	}

	/**
	 * A value outside the choices exits with 2 and lists the choices, for a host that could write.
	 *
	 * @return void
	 */
	public function test_settings_set_rejects_invalid_sensitivity(): void {
		$host = $this->writableHost();

		self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'set', array( 'sensitivity', 'paranoid' ) ) );
		self::assertStringContainsString( 'Allowed values: standard, high', $this->output() );
		self::assertSame( array(), $host->saved );

		FakeWpCli::reset();
		self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'set', array( 'auto_email', 'maybe' ) ) );
		self::assertStringContainsString( 'Allowed values: true, false', $this->output() );

		FakeWpCli::reset();
		Functions\when( 'is_email' )->justReturn( false );
		self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'set', array( 'notification_email', 'not-an-address' ) ) );
		self::assertStringContainsString( 'an email address', $this->output() );

		FakeWpCli::reset();
		self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'set', array( 'frequency' ) ) );
		self::assertStringContainsString( 'daily, weekly', $this->output() );
	}

	/**
	 * A host that does not implement the writer is left alone, with exit 2 and the reason.
	 *
	 * @return void
	 */
	public function test_settings_set_refuses_without_writer(): void {
		self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'set', array( 'sensitivity', 'high' ) ) );
		self::assertStringContainsString( 'This host does not allow settings changes from the command line', $this->output() );
	}

	/**
	 * Valid values reach the writer in the type of the setting: choice as text, bool as bool, list as list, email as text.
	 *
	 * @return void
	 */
	public function test_settings_set_writes_through_writer(): void {
		$host = $this->writableHost();
		Functions\when( 'is_email' )->returnArg();

		foreach (
			array(
				array( 'sensitivity', 'high' ),
				array( 'auto_email', 'off' ),
				array( 'scan_uploads', 'YES' ),
				array( 'excluded_paths', ' wp-content/cache , ,wp-content/backups ' ),
				array( 'notification_email', 'ops@example.test' ),
			) as $args
		) {
			self::assertSame( ExitCode::CLEAN, $this->execute( 'set', $args ), implode( ' ', $args ) );
		}

		self::assertSame(
			array(
				'sensitivity'        => 'high',
				'auto_email'         => false,
				'scan_uploads'       => true,
				'excluded_paths'     => array( 'wp-content/cache', 'wp-content/backups' ),
				'notification_email' => 'ops@example.test',
			),
			$host->saved
		);
		self::assertStringContainsString( 'Set sensitivity to high.', $this->output() );

		$host->accept = false;
		FakeWpCli::reset();
		self::assertSame( ExitCode::NOT_STARTED, $this->execute( 'set', array( 'frequency', 'daily' ) ) );
		self::assertStringContainsString( 'could not be stored', $this->output() );
	}

	/**
	 * The list shows value and default per key, get prints the bare value.
	 *
	 * @return void
	 */
	public function test_settings_list_and_get_show_values(): void {
		Runtime::setHost(
			new FakeHost(
				array(
					'sensitivity'    => 'high',
					'excluded_paths' => array( 'a', 'b' ),
					'auto_email'     => 0,
				),
				$this->storageDir
			)
		);

		self::assertSame( ExitCode::CLEAN, $this->execute( 'list_' ) );

		$table = FakeWpCli::$tables[0];
		self::assertSame( array( 'key', 'value', 'default' ), $table['fields'] );
		$rows = array_column( $table['items'], null, 'key' );
		self::assertSame( array_keys( Settings::DEFAULTS ), array_keys( $rows ) );
		self::assertSame( 'high', $rows['sensitivity']['value'] );
		self::assertSame( 'standard', $rows['sensitivity']['default'] );
		self::assertSame( 'a,b', $rows['excluded_paths']['value'] );
		self::assertSame( 'false', $rows['auto_email']['value'] );
		self::assertSame( 'true', $rows['auto_email']['default'] );

		FakeWpCli::reset();
		self::assertSame( ExitCode::CLEAN, $this->execute( 'get', array( 'sensitivity' ) ) );
		self::assertSame( 'high', $this->output() );
	}
}
