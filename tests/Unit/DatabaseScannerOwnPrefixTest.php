<?php
/**
 * Tests for the host trust rules of the database scan: own prefixes and trusted admin domains.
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

use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use ReflectionProperty;
use ReportedIP\Scanner\Engine\Database\DatabaseScanner;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * The engine skips only what the host owns and trusts nothing by default.
 *
 * The FakeHost resolves every option and hook to test_<key>.
 */
final class DatabaseScannerOwnPrefixTest extends TestCase {

	/**
	 * Option value that passes the decode-and-execute precision check.
	 */
	private const PAYLOAD = '<?php eval(base64_decode($_POST["x"]));';

	/**
	 * Stored cron option.
	 *
	 * @var array<int, array<string, array<string, array<string, mixed>>>>
	 */
	private array $cron = array();

	/**
	 * Stubs the WordPress functions the scanner touches.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		Functions\when( 'wp_generate_password' )->justReturn( 'abcd1234' );
		Functions\when( 'home_url' )->justReturn( 'https://kunde.example' );
		Functions\when( 'get_site_url' )->justReturn( 'https://kunde.example' );
		Functions\when( 'wp_parse_url' )->alias( 'parse_url' );
		Functions\when( 'wp_get_schedules' )->justReturn( array() );
		Functions\when( '_get_cron_array' )->justReturn( array() );
		Functions\when( 'maybe_serialize' )->alias(
			static function ( $data ) {
				return is_array( $data ) || is_object( $data ) ? serialize( $data ) : $data;
			}
		);
		Functions\when( 'get_option' )->alias(
			function ( $name, $fallback = false ) {
				return 'cron' === $name ? $this->cron : $fallback;
			}
		);
	}

	/**
	 * Removes registered hook callbacks.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		unset( $GLOBALS['wp_filter'] );
		parent::tearDown();
	}

	/**
	 * The engine's own option and transient rows are skipped, an unrelated option is flagged.
	 *
	 * @return void
	 */
	public function test_own_options_are_skipped_and_unrelated_option_is_flagged(): void {
		$scanner  = $this->scanner();
		$patterns = $scanner->get_option_patterns();

		foreach ( array( 'test_custom_signatures', 'test_db_whitelist', '_transient_test_last_scan' ) as $own ) {
			self::assertNull( $scanner->inspect_option_row( $this->option( $own ), 'eval', $patterns['eval'] ), $own );
		}

		$finding = $scanner->inspect_option_row( $this->option( 'evil_cache' ), 'eval', $patterns['eval'] );
		self::assertIsArray( $finding );
		self::assertSame( 'evil_cache', $finding['option_name'] );
	}

	/**
	 * The engine's own cron hooks are skipped; other hooks, including cl_ ones, are checked.
	 *
	 * @return void
	 */
	public function test_own_cron_hooks_are_skipped_and_other_hooks_are_checked(): void {
		$this->cron = array(
			1700000000 => array(
				'test_scan'        => $this->job(),
				'test_feed'        => $this->job(),
				'cl_cleanup'       => $this->job(),
				'unrelated_worker' => $this->job(),
			),
		);

		self::assertSame( array( 'cl_cleanup', 'unrelated_worker' ), $this->flaggedHooks() );
	}

	/**
	 * A pattern word inside a hook name or an argument is no call: only eval( and the like count.
	 *
	 * @return void
	 */
	public function test_pattern_words_without_a_call_are_not_flagged(): void {
		$harmless   = array(
			'hash' => array(
				'schedule' => 'hourly',
				'args'     => array( 'retrieval', 'execute_backup', 'system check' ),
			),
		);
		$this->cron = array(
			1700000000 => array(
				'mainwp_child_system_monitor_cron' => $harmless,
				'evaluate_reports'                 => $harmless,
				'injected_worker'                  => $this->job(),
			),
		);

		self::assertSame( array( 'injected_worker' ), $this->flaggedHooks() );
	}

	/**
	 * A hook whose callback carries an own prefix counts as the host's own cron.
	 *
	 * @return void
	 */
	public function test_callback_with_own_prefix_is_not_reported(): void {
		$GLOBALS['wp_filter'] = array(
			'unrelated_worker' => (object) array(
				'callbacks' => array( 10 => array( array( 'function' => 'test_feed_runner' ) ) ),
			),
		);
		$this->cron           = array( 1700000000 => array( 'unrelated_worker' => $this->job() ) );

		self::assertSame( array(), $this->flaggedHooks() );
	}

	/**
	 * Prefixes added through the filter are honoured for options and crons.
	 *
	 * @return void
	 */
	public function test_own_prefix_filter_is_honoured(): void {
		Filters\expectApplied( 'reportedip_scanner_own_prefixes' )->andReturnUsing(
			static function ( array $prefixes ): array {
				return array_merge( $prefixes, array( 'acme_', 'cl_' ) );
			}
		);
		$scanner  = $this->scanner();
		$patterns = $scanner->get_option_patterns();

		self::assertNull( $scanner->inspect_option_row( $this->option( 'acme_settings' ), 'eval', $patterns['eval'] ) );

		$this->cron = array(
			1700000000 => array(
				'cl_cleanup'       => $this->job(),
				'unrelated_worker' => $this->job(),
			),
		);
		self::assertSame( array( 'unrelated_worker' ), $this->flaggedHooks( $scanner ) );
	}

	/**
	 * New admins are reported unless their domain is trusted through the filter, by exact domain only.
	 *
	 * @return void
	 */
	public function test_trusted_admin_domains_come_from_the_filter(): void {
		$users = array(
			$this->admin( 3, 'team@agency.example' ),
			$this->admin( 2, 'team@evil-agency.example' ),
		);

		self::assertSame( array( 3, 2 ), $this->reportedUserIds( $users ) );

		Filters\expectApplied( 'reportedip_scanner_trusted_admin_domains' )->andReturn( array( 'agency.example' ) );

		self::assertSame( array( 2 ), $this->reportedUserIds( $users ) );
	}

	/**
	 * The account the installation of a new site creates is no finding; the same ID written into a site that has older
	 * accounts is one, and so is an unreadable users table.
	 *
	 * @return void
	 */
	public function test_the_founding_admin_is_not_reported(): void {
		$users = array( $this->admin( 1, 'owner@example.com' ), $this->admin( 2, 'second@example.com' ) );

		self::assertSame( array( 2 ), $this->reportedUserIds( $users, '0' ) );
		self::assertSame( array( 1, 2 ), $this->reportedUserIds( $users, '1' ) );
		self::assertSame( array( 1, 2 ), $this->reportedUserIds( $users, null ) );
	}

	/**
	 * The name check for backdoor transients reaches options named like that: the wildcards of the pattern stay
	 * wildcards, only its literal parts are escaped.
	 *
	 * @return void
	 */
	public function test_backdoor_transient_name_check_finds_the_option(): void {
		$wpdb = new class() {
			/**
			 * Options table.
			 *
			 * @var string
			 */
			public string $options = 'wp_options';

			/**
			 * Stored option rows.
			 *
			 * @var array<int, object>
			 */
			public array $rows = array();

			/**
			 * LIKE argument of the last query.
			 *
			 * @var string
			 */
			private string $like = '';

			/**
			 * Escapes the LIKE wildcards like wpdb.
			 *
			 * @param string $text Text.
			 * @return string
			 */
			public function esc_like( string $text ): string {
				return addcslashes( $text, '_%\\' );
			}

			/**
			 * Remembers the LIKE argument.
			 *
			 * @param string $query Query.
			 * @param mixed  ...$args Arguments: after_id, like, limit.
			 * @return string
			 */
			public function prepare( string $query, ...$args ): string {
				$this->like = (string) $args[1];
				return $query;
			}

			/**
			 * Rows whose name matches the remembered LIKE.
			 *
			 * @return array<int, object>
			 */
			public function get_results(): array {
				$regex = '';
				$like  = $this->like;
				for ( $i = 0, $n = strlen( $like ); $i < $n; $i++ ) {
					if ( '\\' === $like[ $i ] ) {
						$regex .= preg_quote( $like[ ++$i ], '/' );
					} else {
						$regex .= '%' === $like[ $i ] ? '.*' : ( '_' === $like[ $i ] ? '.' : preg_quote( $like[ $i ], '/' ) );
					}
				}

				return array_values( array_filter( $this->rows, static fn( object $row ): bool => 1 === preg_match( '/^' . $regex . '$/i', $row->option_name ) ) );
			}
		};

		$wpdb->rows = array( $this->option( '_transient_backdoor_cache' ), $this->option( '_transient_feed_cache' ) );

		$scanner  = $this->scanner( $wpdb );
		$patterns = $scanner->get_option_patterns();
		$rows     = $scanner->fetch_options_batch( $patterns['backdoor_transient'], 0 );

		self::assertSame( array( '_transient_backdoor_cache' ), array_column( $rows, 'option_name' ) );
	}

	/**
	 * Builds a scanner with a whitelist double that trusts nothing.
	 *
	 * @param object|null $wpdb Database double.
	 * @return DatabaseScanner
	 */
	private function scanner( ?object $wpdb = null ): DatabaseScanner {
		$scanner = new DatabaseScanner();

		$whitelist = new class() {
			/**
			 * Nothing is whitelisted.
			 *
			 * @return bool
			 */
			public function is_whitelisted(): bool {
				return false;
			}

			/**
			 * Nothing is default-whitelisted.
			 *
			 * @return bool
			 */
			public function is_default_whitelisted(): bool {
				return false;
			}

			/**
			 * No fingerprint is approved.
			 *
			 * @return bool
			 */
			public function isContentFingerprintApproved(): bool {
				return false;
			}

			/**
			 * No fingerprint is known malware.
			 *
			 * @return bool
			 */
			public function isKnownMalwareContentFingerprint(): bool {
				return false;
			}
		};

		$property = new ReflectionProperty( DatabaseScanner::class, 'whitelist_manager' );
		$property->setValue( $scanner, $whitelist );

		if ( null !== $wpdb ) {
			$property = new ReflectionProperty( DatabaseScanner::class, 'wpdb' );
			$property->setValue( $scanner, $wpdb );
		}

		return $scanner;
	}

	/**
	 * Option row with a suspicious value.
	 *
	 * @param string $name Option name.
	 * @return object
	 */
	private function option( string $name ): object {
		return (object) array(
			'option_id'    => 7,
			'option_name'  => $name,
			'option_value' => self::PAYLOAD,
		);
	}

	/**
	 * Cron entry whose arguments contain eval.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	private function job(): array {
		return array(
			'hash' => array(
				'schedule' => false,
				'args'     => array( 'eval(1)' ),
			),
		);
	}

	/**
	 * Hooks reported by the cron check.
	 *
	 * @param DatabaseScanner|null $scanner Scanner, a fresh one when null.
	 * @return array<int, string>
	 */
	private function flaggedHooks( ?DatabaseScanner $scanner = null ): array {
		$scanner = $scanner ?? $this->scanner();

		return array_column( $scanner->check_suspicious_crons(), 'hook' );
	}

	/**
	 * Administrator row.
	 *
	 * @param int    $id    User ID.
	 * @param string $email Mail address.
	 * @return object
	 */
	private function admin( int $id, string $email ): object {
		return (object) array(
			'ID'              => $id,
			'user_login'      => 'admin' . $id,
			'user_email'      => $email,
			'user_registered' => '2026-11-27 10:00:00',
			'display_name'    => 'Admin ' . $id,
		);
	}

	/**
	 * User IDs reported by the new-admin check.
	 *
	 * @param array<int, object> $users Rows the database returns.
	 * @param string|null        $older Number of accounts older than the asked one, null for a failed query.
	 * @return array<int, int>
	 */
	private function reportedUserIds( array $users, ?string $older = '0' ): array {
		$wpdb = new class( $users ) {
			/**
			 * Users table.
			 *
			 * @var string
			 */
			public $users = 'wp_users';

			/**
			 * User meta table.
			 *
			 * @var string
			 */
			public $usermeta = 'wp_usermeta';

			/**
			 * Table prefix.
			 *
			 * @var string
			 */
			public $prefix = 'wp_';

			/**
			 * Rows returned by get_results().
			 *
			 * @var array<int, object>
			 */
			private $rows;

			/**
			 * Stores the rows.
			 *
			 * @param array<int, object> $rows Rows.
			 */
			public function __construct( array $rows ) {
				$this->rows = $rows;
			}

			/**
			 * Returns the query unchanged.
			 *
			 * @param string $query Query.
			 * @return string
			 */
			public function prepare( $query ) {
				return $query;
			}

			/**
			 * Returns the stored rows.
			 *
			 * @return array<int, object>
			 */
			public function get_results() {
				return $this->rows;
			}

			/**
			 * Number of accounts registered before the asked one.
			 *
			 * @var string|null
			 */
			public $older = '0';

			/**
			 * Returns the number of older accounts.
			 *
			 * @return string|null
			 */
			public function get_var() {
				return $this->older;
			}
		};
		$wpdb->older = $older;

		return array_column( $this->scanner( $wpdb )->check_recent_admin_users(), 'user_id' );
	}
}
