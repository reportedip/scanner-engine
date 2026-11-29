<?php
/**
 * Base test case for the findings, whitelist and report commands.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Tests\Support
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Tests\Support;

use Brain\Monkey\Functions;
use ReportedIP\Scanner\Engine\Cli\Registrar;
use ReportedIP\Scanner\Engine\Contracts\VerdictProviderInterface;
use ReportedIP\Scanner\Engine\Contracts\WhitelistFeedInterface;
use ReportedIP\Scanner\Engine\Database\DbWhitelistManager;
use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;
use ReportedIP\Scanner\Engine\Runtime;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * Builds a controller around the real ledger and whitelist managers on the temp storage and lets the test hand in the
 * stored scan results.
 */
abstract class FindingsCliTestCase extends CliTestCase {

	/**
	 * Files created below ABSPATH, removed after the test.
	 *
	 * @var list<string>
	 */
	private array $created = array();

	/**
	 * Stubs the WordPress calls of the whitelist managers and the report generator.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		parent::setUp();

		Functions\when( 'wp_normalize_path' )->alias(
			static fn( $path ): string => str_replace( '\\', '/', (string) $path )
		);
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'get_site_url' )->justReturn( 'https://example.test' );
		Functions\when( 'wp_json_encode' )->alias( 'json_encode' );
		Functions\when( 'esc_html' )->returnArg();
		Functions\when( 'esc_attr' )->returnArg();
		Functions\when( 'size_format' )->alias( static fn( $bytes ): string => $bytes . ' B' );
	}

	/**
	 * Removes the files created below ABSPATH.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		foreach ( $this->created as $file ) {
			@unlink( $file );
		}

		parent::tearDown();
	}

	/**
	 * Builds a controller with the stored results and registers the CLI on it.
	 *
	 * @param array<string, mixed>|null $file     Stored file result.
	 * @param array<string, mixed>|null $db       Stored database result.
	 * @param VerdictProviderInterface|null $verdicts Verdicts for hashes and content fingerprints.
	 * @param WhitelistFeedInterface|null   $feed     Feed of both whitelist managers.
	 * @return ScanController
	 */
	protected function register( ?array $file = null, ?array $db = null, ?VerdictProviderInterface $verdicts = null, ?WhitelistFeedInterface $feed = null ): ScanController {
		$whitelist   = new WhitelistManager( $feed );
		$dbWhitelist = new DbWhitelistManager( $feed );
		if ( null !== $verdicts ) {
			$whitelist->set_verdict_cache( $verdicts );
			$dbWhitelist->set_verdict_cache( $verdicts );
		}

		$engine = new class( $file ) {

			/**
			 * Builds the double.
			 *
			 * @param array<string, mixed>|null $result Stored file result.
			 */
			public function __construct( private ?array $result ) {
			}

			/**
			 * Last stored result.
			 *
			 * @return array<string, mixed>|false
			 */
			public function get_last_scan_results() {
				return $this->result ?? false;
			}
		};

		$scanner = new class( $db, $dbWhitelist ) {

			/**
			 * Builds the double.
			 *
			 * @param array<string, mixed>|null $result      Stored database result.
			 * @param DbWhitelistManager        $whitelist   Database whitelist manager.
			 */
			public function __construct( private ?array $result, private DbWhitelistManager $whitelist ) {
			}

			/**
			 * Last stored result.
			 *
			 * @return array<string, mixed>|false
			 */
			public function get_last_db_scan_results() {
				return $this->result ?? false;
			}

			/**
			 * Database whitelist manager.
			 *
			 * @return DbWhitelistManager
			 */
			public function get_whitelist_manager(): DbWhitelistManager {
				return $this->whitelist;
			}
		};

		$controller = new ScanController( $engine, $scanner, $whitelist );
		Registrar::register( 'scanner-test', static fn(): ScanController => $controller );

		return $controller;
	}

	/**
	 * A suspicious file in the stored result shape.
	 *
	 * @param string $path     Path relative to ABSPATH.
	 * @param string $hash     MD5 hash of the content.
	 * @param string $severity Severity of the single match.
	 * @return array<string, mixed>
	 */
	protected function suspiciousFile( string $path = 'wp-content/plugins/demo/evil.php', string $hash = '', string $severity = 'high' ): array {
		return array(
			'file'          => $path,
			'hash'          => '' === $hash ? md5( $path ) : $hash,
			'size'          => 120,
			'modified'      => '2026-11-01 10:00:00',
			'verify_status' => 'unverified',
			'matches'       => array(
				array(
					'type'        => 'eval_base64',
					'severity'    => $severity,
					'line'        => 7,
					'description' => 'eval of base64 data',
				),
			),
		);
	}

	/**
	 * A stored file result around the given suspicious files.
	 *
	 * @param array<int, array<string, mixed>> $files  Suspicious files.
	 * @param string                           $scanId Scan ID.
	 * @return array<string, mixed>
	 */
	protected function fileResult( array $files, string $scanId = 'scan_2026_11_28_101500_abcd1234' ): array {
		return array(
			'timestamp'        => '2026-11-28 10:15:00',
			'scan_id'          => $scanId,
			'status'           => array() === $files ? 'clean' : 'warning',
			'scanned_files'    => 120,
			'execution_time'   => 3.2,
			'suspicious_files' => $files,
		);
	}

	/**
	 * A database finding of the options category.
	 *
	 * @param string $name        Option name.
	 * @param string $fingerprint Content fingerprint, 32 hex characters.
	 * @param int    $optionId    Option ID.
	 * @return array<string, mixed>
	 */
	protected function optionFinding( string $name = 'widget_text', string $fingerprint = '', int $optionId = 42 ): array {
		return array(
			'option_id'           => $optionId,
			'option_name'         => $name,
			'severity'            => 'high',
			'description'         => 'injected script',
			'pattern'             => 'script_tag',
			'whitelist_key'       => 'option_' . $optionId . '_script_tag',
			'content_fingerprint' => '' === $fingerprint ? md5( $name ) : $fingerprint,
			'verify_status'       => 'unverified',
		);
	}

	/**
	 * A stored database result around the given option findings.
	 *
	 * @param array<int, array<string, mixed>> $options Option findings.
	 * @return array<string, mixed>
	 */
	protected function dbResult( array $options ): array {
		return array(
			'timestamp'      => '2026-11-28 10:20:00',
			'scan_id'        => 'db_scan_1796000000_abcd1234',
			'status'         => array() === $options ? 'clean' : 'warning',
			'total_findings' => count( $options ),
			'categories'     => array(
				'posts'   => array(),
				'options' => $options,
				'users'   => array(),
				'crons'   => array(),
			),
		);
	}

	/**
	 * Writes the findings of the scan into the ledger the way the host does, so they show up as open.
	 *
	 * @param array<int, array<string, mixed>> $files    Suspicious files of the file scan.
	 * @param array<int, array<string, mixed>> $options  Option findings of the database scan.
	 * @return FindingsLedger
	 */
	protected function seedLedger( array $files, array $options = array() ): FindingsLedger {
		$ledger = new FindingsLedger();

		$items = array();
		foreach ( $files as $file ) {
			$items[] = array(
				'fingerprint'   => FindingsLedger::fileFingerprint( $file['file'], $file['hash'], array_column( $file['matches'], 'type' ) ),
				'kind'          => FindingsLedger::KIND_FILE,
				'severity'      => $file['matches'][0]['severity'],
				'identifier'    => $file['file'],
				'verify_status' => $file['verify_status'],
			);
		}
		$ledger->reconcile( $items, FindingsLedger::KIND_FILE );

		$items = array();
		foreach ( $options as $finding ) {
			$items[] = array(
				'fingerprint'   => FindingsLedger::dbFingerprint( $finding['content_fingerprint'] ),
				'kind'          => FindingsLedger::KIND_DB,
				'severity'      => $finding['severity'],
				'identifier'    => 'option:' . $finding['option_name'],
				'verify_status' => $finding['verify_status'],
			);
		}
		$ledger->reconcile( $items, FindingsLedger::KIND_DB );

		return $ledger;
	}

	/**
	 * Fingerprint the ledger uses for a suspicious file.
	 *
	 * @param array<string, mixed> $file Suspicious file.
	 * @return string
	 */
	protected function fileId( array $file ): string {
		return FindingsLedger::fileFingerprint( $file['file'], $file['hash'], array_column( $file['matches'], 'type' ) );
	}

	/**
	 * Creates a real file below ABSPATH and removes it after the test.
	 *
	 * @param string $relative Path relative to ABSPATH.
	 * @param string $content  Content.
	 * @return string MD5 hash of the content.
	 */
	protected function createFile( string $relative, string $content ): string {
		$path = ABSPATH . $relative;
		if ( ! is_dir( dirname( $path ) ) ) {
			mkdir( dirname( $path ), 0777, true );
		}
		file_put_contents( $path, $content );
		$this->created[] = $path;

		return md5( $content );
	}

	/**
	 * Points the engine at a second, empty storage directory, as another site would have.
	 *
	 * @return void
	 */
	protected function useEmptyStorage(): void {
		$dir = $this->fixtureDir . '/storage-other';
		mkdir( $dir, 0777, true );
		Runtime::setHost( new FakeHost( array(), $dir ) );
	}
}
