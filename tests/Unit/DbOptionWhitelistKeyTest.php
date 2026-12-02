<?php
/**
 * Tests for the whitelist key of option findings.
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

use Brain\Monkey\Functions;
use ReflectionClass;
use ReflectionProperty;
use ReportedIP\Scanner\Engine\Database\DatabaseScanner;
use ReportedIP\Scanner\Engine\Database\DbWhitelistManager;
use ReportedIP\Scanner\Engine\Storage\GuardedArrayStore;
use ReportedIP\Scanner\Engine\Storage\GuardedJson;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * An option finding is approved by the option name, so the approval survives a transient that is written again under a
 * new option_id. Approvals stored by option_id still count and move to the name when the whitelist loads.
 */
final class DbOptionWhitelistKeyTest extends TestCase {

	private const PAYLOAD = '<?php eval(base64_decode($_POST["x"]));';

	/** @var string */
	private $dir;

	/**
	 * Temp directory and the WordPress stubs of the whitelist store.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		$this->dir = sys_get_temp_dir() . '/cl-dbkey-' . uniqid( '', true );
		mkdir( $this->dir, 0777, true );

		Functions\when( 'get_option' )->justReturn( array() );
		Functions\when( 'wp_generate_password' )->justReturn( 'abcd1234' );
		Functions\when( 'home_url' )->justReturn( 'https://kunde.example' );
		Functions\when( 'get_site_url' )->justReturn( 'https://kunde.example' );
		Functions\when( 'wp_parse_url' )->alias( 'parse_url' );
	}

	/**
	 * Removes the temp directory and the fake database.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		foreach ( (array) glob( $this->dir . '/*' ) as $file ) {
			@unlink( (string) $file );
		}
		@rmdir( $this->dir );
		unset( $GLOBALS['wpdb'] );
		parent::tearDown();
	}

	/**
	 * Option row.
	 *
	 * @param int    $id   Option id.
	 * @param string $name Option name.
	 * @return object
	 */
	private function option( int $id, string $name ): object {
		return (object) array(
			'option_id'    => $id,
			'option_name'  => $name,
			'option_value' => self::PAYLOAD,
		);
	}

	/**
	 * Scanner whose whitelist approves exactly the given keys.
	 *
	 * @param array<int, string> $keys Approved keys.
	 * @return DatabaseScanner
	 */
	private function scanner( array $keys ): DatabaseScanner {
		$scanner   = new DatabaseScanner();
		$whitelist = new class( $keys ) {
			/** @var array<int, string> */
			private $keys;

			/** @param array<int, string> $keys Approved keys. */
			public function __construct( array $keys ) {
				$this->keys = $keys;
			}

			/** @param string $key Finding key. */
			public function is_whitelisted( $key ): bool {
				return in_array( $key, $this->keys, true );
			}

			/** Nothing is approved by default or by fingerprint. */
			public function is_default_whitelisted(): bool {
				return false;
			}

			/** Nothing is approved by default or by fingerprint. */
			public function isContentFingerprintApproved(): bool {
				return false;
			}

			/** Nothing is approved by default or by fingerprint. */
			public function isKnownMalwareContentFingerprint(): bool {
				return false;
			}
		};
		( new ReflectionProperty( DatabaseScanner::class, 'whitelist_manager' ) )->setValue( $scanner, $whitelist );

		return $scanner;
	}

	/**
	 * The finding carries the name key and the name key approves it. A key of another option does not, and neither does a key
	 * whose name part equals the option_id (an option named only with digits).
	 *
	 * @return void
	 */
	public function test_option_finding_is_approved_by_name(): void {
		$patterns = ( new DatabaseScanner() )->get_option_patterns();
		$row      = $this->option( 48609301, '_transient_feed_full_2038' );

		$finding = $this->scanner( array( 'option_other_eval' ) )->inspect_option_row( $row, 'eval', $patterns['eval'] );
		self::assertIsArray( $finding );
		self::assertSame( 'option__transient_feed_full_2038_eval', $finding['whitelist_key'] );

		self::assertNull( $this->scanner( array( 'option__transient_feed_full_2038_eval' ) )->inspect_option_row( $this->option( 51000000, '_transient_feed_full_2038' ), 'eval', $patterns['eval'] ), 'new option_id, same name' );
		self::assertIsArray( $this->scanner( array( 'option_48609301_eval' ) )->inspect_option_row( $row, 'eval', $patterns['eval'] ), 'a key of the option named 48609301' );
	}

	/**
	 * The first load moves each id key to the name of its option and drops an id key whose option is gone, once: later loads
	 * ask the database nothing and leave a key of an option named only with digits as it is. A failed query migrates
	 * nothing and keeps the keys for the next load.
	 *
	 * @return void
	 */
	public function test_id_keys_move_to_the_option_name_on_load(): void {
		$GLOBALS['wpdb'] = new class() {
			/** @var string */
			public $options = 'wp_options';

			/** @var array<int, int> */
			public $asked = array();

			/** @var int */
			public $queries = 0;

			/** @var bool */
			public $fail = false;

			/**
			 * Keeps the ids of the query.
			 *
			 * @param string $query Query.
			 * @param mixed  ...$args Ids.
			 * @return string
			 */
			public function prepare( string $query, ...$args ): string {
				$this->asked = array_map( 'intval', is_array( $args[0] ?? null ) ? $args[0] : $args );
				return $query;
			}

			/** @return array<int, object>|null */
			public function get_results(): ?array {
				++$this->queries;
				if ( $this->fail ) {
					return null;
				}
				$rows = array( 48609301 => '_transient_feed_full_2038' );

				return array_values(
					array_map(
						static fn( int $id ): object => (object) array(
							'option_id'   => (string) $id,
							'option_name' => $rows[ $id ],
						),
						array_values( array_filter( $this->asked, static fn( int $id ): bool => isset( $rows[ $id ] ) ) )
					)
				);
			}
		};

		$file  = $this->dir . '/user-db-whitelist.php';
		$entry = array(
			'added_at' => '2026-12-01 20:00:00',
			'added_by' => 1,
			'reason'   => 'feed cache',
		);
		( new GuardedArrayStore( $file ) )->save(
			array(
				'option_48609301_eval'          => $entry,
				'option_48609301_base64_decode' => $entry,
				'option_777_eval'               => $entry,
				'post_5_eval'                   => $entry,
			)
		);

		$options = array();
		Functions\when( 'get_option' )->alias(
			static function ( $name, $fallback = false ) use ( &$options ) {
				return $options[ $name ] ?? $fallback;
			}
		);
		Functions\when( 'update_option' )->alias(
			static function ( $name, $value ) use ( &$options ): bool {
				$options[ $name ] = $value;
				return true;
			}
		);
		$manager = function () use ( $file ): DbWhitelistManager {
			$ref = new ReflectionClass( DbWhitelistManager::class );
			/** @var DbWhitelistManager $manager */
			$manager = $ref->newInstanceWithoutConstructor();
			foreach (
				array(
					'user_whitelist_file' => $file,
					'user_store'          => new GuardedArrayStore( $file ),
					'data_dir'            => $this->dir,
					'whitelist_option'    => 'test_db_whitelist',
				) as $prop => $value
			) {
				$ref->getProperty( $prop )->setValue( $manager, $value );
			}

			return $manager;
		};

		$GLOBALS['wpdb']->fail = true;
		self::assertArrayHasKey( 'option_48609301_eval', $manager()->get_whitelist(), 'a failed query migrates nothing' );

		$GLOBALS['wpdb']->fail = false;
		$expected              = array( 'post_5_eval', 'option__transient_feed_full_2038_eval', 'option__transient_feed_full_2038_base64_decode' );
		self::assertSame( $expected, array_keys( $manager()->get_whitelist() ) );
		self::assertSame( $expected, array_keys( (array) GuardedJson::decode( (string) file_get_contents( $file ) ) ), 'stored' );
		self::assertSame( 'feed cache', $manager()->get_whitelist()['option__transient_feed_full_2038_eval']['reason'] );

		( new GuardedArrayStore( $file ) )->save( array( 'option_123_eval' => $entry ) );
		$queries = $GLOBALS['wpdb']->queries;
		self::assertSame( array( 'option_123_eval' ), array_keys( $manager()->get_whitelist() ), 'a key of the option named 123 stays' );
		self::assertSame( $queries, $GLOBALS['wpdb']->queries, 'migrated once' );
	}
}
