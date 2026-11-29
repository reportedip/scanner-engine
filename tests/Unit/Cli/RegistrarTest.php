<?php
/**
 * Tests for the registration of the scanner commands.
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

use Brain\Monkey\Filters;
use ReportedIP\Scanner\Engine\Cli\ChecksumsCommand;
use ReportedIP\Scanner\Engine\Cli\Context;
use ReportedIP\Scanner\Engine\Cli\DbWhitelistCommand;
use ReportedIP\Scanner\Engine\Cli\DoctorCommand;
use ReportedIP\Scanner\Engine\Cli\FindingsCommand;
use ReportedIP\Scanner\Engine\Cli\Output;
use ReportedIP\Scanner\Engine\Cli\Registrar;
use ReportedIP\Scanner\Engine\Cli\ReportCommand;
use ReportedIP\Scanner\Engine\Cli\ScanCommand;
use ReportedIP\Scanner\Engine\Cli\SettingsCommand;
use ReportedIP\Scanner\Engine\Cli\SignaturesCommand;
use ReportedIP\Scanner\Engine\Cli\SignaturesCustomCommand;
use ReportedIP\Scanner\Engine\Cli\StorageCommand;
use ReportedIP\Scanner\Engine\Cli\WhitelistCommand;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\Tests\Support\CliTestCase;
use ReportedIP\Scanner\Engine\Tests\Support\FakeWpCli;

/**
 * Covers the guard outside WP-CLI and the command filter.
 */
final class RegistrarTest extends CliTestCase {

	/**
	 * Command names the engine registers on its own.
	 *
	 * @var array<int, string>
	 */
	private const DEFAULT_GROUPS = array(
		'scanner-test scan',
		'scanner-test doctor',
		'scanner-test findings',
		'scanner-test whitelist',
		'scanner-test db-whitelist',
		'scanner-test report',
		'scanner-test checksums',
		'scanner-test signatures',
		'scanner-test signatures custom',
		'scanner-test storage',
		'scanner-test settings',
	);

	/**
	 * Registers under the test prefix with a controller that is never built.
	 *
	 * @return void
	 */
	private function register(): void {
		Registrar::register(
			'scanner-test',
			static function (): ScanController {
				return new ScanController( null, null );
			}
		);
	}

	/**
	 * Lets the filter replace the command map.
	 *
	 * @param callable $change Receives and returns the map.
	 * @return void
	 */
	private function filterCommands( callable $change ): void {
		Filters\expectApplied( Registrar::COMMANDS_FILTER )->once()->andReturnUsing( $change );
	}

	/**
	 * Without a loaded WP-CLI class register() neither filters nor registers anything, it only remembers the prefix.
	 *
	 * @return void
	 */
	public function test_register_is_a_noop_without_wp_cli(): void {
		Output::useFacade( 'ReportedIP\Scanner\Engine\Tests\Missing\WpCli' );
		Filters\expectApplied( Registrar::COMMANDS_FILTER )->never();

		$this->register();

		self::assertSame( array(), FakeWpCli::$commands );
		self::assertSame( array(), FakeWpCli::$output );
		self::assertSame( 'scanner-test', Context::prefix(), 'mails sent outside WP-CLI still know the command prefix' );
	}

	/**
	 * The filter can add a group and remove one of the engine.
	 *
	 * @return void
	 */
	public function test_filter_can_add_and_remove_commands(): void {
		$this->filterCommands(
			static function ( array $commands ): array {
				unset( $commands['doctor'] );
				$commands['extra'] = DoctorCommand::class;
				return $commands;
			}
		);

		$this->register();

		self::assertSame(
			array(
				'scanner-test scan'              => ScanCommand::class,
				'scanner-test findings'          => FindingsCommand::class,
				'scanner-test whitelist'         => WhitelistCommand::class,
				'scanner-test db-whitelist'      => DbWhitelistCommand::class,
				'scanner-test report'            => ReportCommand::class,
				'scanner-test checksums'         => ChecksumsCommand::class,
				'scanner-test signatures'        => SignaturesCommand::class,
				'scanner-test signatures custom' => SignaturesCustomCommand::class,
				'scanner-test storage'           => StorageCommand::class,
				'scanner-test settings'          => SettingsCommand::class,
				'scanner-test extra'             => DoctorCommand::class,
			),
			FakeWpCli::$commands
		);
		self::assertSame( array(), FakeWpCli::$output );
	}

	/**
	 * Entries that name no existing class are skipped, each with a warning that names filter and key.
	 *
	 * @return void
	 */
	public function test_filter_entries_without_a_class_are_skipped_with_a_warning(): void {
		$this->filterCommands(
			static function ( array $commands ): array {
				$commands['missing'] = 'ReportedIP\Scanner\Engine\Tests\Missing\Command';
				$commands['number']  = 42;
				return $commands;
			}
		);

		$this->register();

		self::assertSame( self::DEFAULT_GROUPS, array_keys( FakeWpCli::$commands ) );
		self::assertCount( 2, FakeWpCli::$output );
		foreach ( array( 'missing', 'number' ) as $index => $key ) {
			self::assertSame( 'warning', FakeWpCli::$output[ $index ][0] );
			self::assertStringContainsString( 'reportedip_scanner_cli_commands', FakeWpCli::$output[ $index ][1] );
			self::assertStringContainsString( '"' . $key . '"', FakeWpCli::$output[ $index ][1] );
		}
	}

	/**
	 * Without a filter every group of the engine is registered under the host prefix.
	 *
	 * @return void
	 */
	public function test_register_adds_every_engine_group(): void {
		$this->register();

		self::assertSame( self::DEFAULT_GROUPS, array_keys( FakeWpCli::$commands ) );
		self::assertSame( FindingsCommand::class, FakeWpCli::$commands['scanner-test findings'] );
		self::assertSame( WhitelistCommand::class, FakeWpCli::$commands['scanner-test whitelist'] );
		self::assertSame( DbWhitelistCommand::class, FakeWpCli::$commands['scanner-test db-whitelist'] );
		self::assertSame( ReportCommand::class, FakeWpCli::$commands['scanner-test report'] );
	}
}
