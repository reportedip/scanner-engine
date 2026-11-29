<?php
/**
 * Tests for the FindingsLedger (dedup store of the malware scanner).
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

use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;
use ReportedIP\Scanner\Engine\Storage\GuardedJson;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Tests for the FindingsLedger (dedup store of the malware scanner).
 *
 * Covers entry creation, fingerprint stability, identifier merge, resolve and prune, and the reappearance of resolved
 * findings without a re-alert.
 */
final class FindingsLedgerTest extends TestCase {

	/** @var string */
	private $baseDir;

	protected function setUp(): void {
		parent::setUp();
		$this->baseDir = sys_get_temp_dir() . '/cl-ledger-test-' . uniqid( '', true );
	}

	protected function tearDown(): void {
		$this->removeDir( $this->baseDir );
		parent::tearDown();
	}

	private function removeDir( string $dir ): void {
		if ( ! is_dir( $dir ) ) {
			return;
		}
		$items = scandir( $dir );
		if ( $items === false ) {
			return;
		}
		foreach ( $items as $item ) {
			if ( $item === '.' || $item === '..' ) {
				continue;
			}
			$path = $dir . '/' . $item;
			if ( is_dir( $path ) ) {
				$this->removeDir( $path );
			} else {
				@unlink( $path );
			}
		}
		@rmdir( $dir );
	}

	/**
	 * @param array<string, mixed> $overrides
	 * @return array<string, mixed>
	 */
	private function fileFinding( array $overrides = array() ): array {
		return array_merge(
			array(
				'fingerprint'   => FindingsLedger::fileFingerprint( 'wp-content/evil.php', 'abc123', array( 'sig_a' ) ),
				'kind'          => 'file',
				'severity'      => 'high',
				'identifier'    => 'wp-content/evil.php',
				'verify_status' => 'unknown',
			),
			$overrides
		);
	}

	/**
	 * Reads the ledger file raw (for persistence assertions).
	 *
	 * @return array<string, mixed>
	 */
	private function readLedgerFile(): array {
		/** The store is guarded as .php (GuardedJson), so it cannot be fetched by URL on nginx hosts. */
		$path = $this->baseDir . '/state/findings-ledger.php';
		self::assertFileExists( $path );
		self::assertFileDoesNotExist(
			$this->baseDir . '/state/findings-ledger.json',
			'The unguarded old version must not come back'
		);

		$decoded = GuardedJson::decode( (string) file_get_contents( $path ) );
		self::assertIsArray( $decoded );

		return $decoded;
	}

	/**
	 * New findings create entries with notified at null.
	 *
	 * @return void
	 */
	public function test_new_findings_create_entries_with_notified_at_null(): void {
		$ledger = new FindingsLedger( $this->baseDir );

		$diff = $ledger->reconcile(
			array(
				$this->fileFinding(),
				$this->fileFinding(
					array(
						'fingerprint' => 'file:' . md5( 'anderer' ),
						'identifier'  => 'wp-content/uploads/x.php',
						'severity'    => 'critical',
					)
				),
			),
			'file'
		);

		self::assertCount( 2, $diff['new'] );
		self::assertSame( 0, $diff['known'] );
		self::assertSame( 0, $diff['resolved'] );

		foreach ( $diff['new'] as $entry ) {
			self::assertSame( 'open', $entry['status'] );
			self::assertSame( 0, $entry['notified_at'] );
			self::assertGreaterThan( 0, $entry['first_seen'] );
			self::assertSame( $entry['first_seen'], $entry['last_seen'] );
		}

		$raw = $this->readLedgerFile();
		self::assertCount( 2, $raw['entries'] );
		self::assertFileExists( $this->baseDir . '/state/.htaccess' );
		self::assertFileExists( $this->baseDir . '/state/index.php' );
	}

	/**
	 * Confirmed is persisted and defaults to false.
	 *
	 * @return void
	 */
	public function test_confirmed_is_persisted_and_defaults_to_false(): void {
		$ledger = new FindingsLedger( $this->baseDir );

		$diff = $ledger->reconcile(
			array(
				$this->fileFinding( array( 'confirmed' => true ) ),
				$this->fileFinding(
					array(
						'fingerprint' => 'file:' . md5( 'unbestaetigt' ),
						'identifier'  => 'wp-content/uploads/x.php',
					/** No confirmed key: legacy data or heuristic => false. */
					)
				),
			),
			'file'
		);

		self::assertCount( 2, $diff['new'] );

		$byIdentifier = array();
		foreach ( $diff['new'] as $entry ) {
			$byIdentifier[ $entry['path_or_identifiers'][0] ] = $entry;
		}

		self::assertTrue( $byIdentifier['wp-content/evil.php']['confirmed'] );
		self::assertFalse( $byIdentifier['wp-content/uploads/x.php']['confirmed'] );

		$raw             = $this->readLedgerFile();
		$stored          = array_values( $raw['entries'] );
		$confirmedValues = array();
		foreach ( $stored as $entry ) {
			$confirmedValues[ $entry['path_or_identifiers'][0] ] = $entry['confirmed'];
		}
		self::assertTrue( $confirmedValues['wp-content/evil.php'] );
		self::assertFalse( $confirmedValues['wp-content/uploads/x.php'] );
	}

	/**
	 * Confirmed or merge across locations of the same group.
	 *
	 * @return void
	 */
	public function test_confirmed_or_merge_across_locations_of_the_same_group(): void {
		$ledger      = new FindingsLedger( $this->baseDir );
		$fingerprint = FindingsLedger::dbFingerprint( md5( 'injiziertes script' ) );

		$diff = $ledger->reconcile(
			array(
				array(
					'fingerprint'   => $fingerprint,
					'kind'          => 'db',
					'severity'      => 'high',
					'identifier'    => 'post:123',
					'verify_status' => 'unknown',
					'confirmed'     => false,
				),
				array(
					'fingerprint'   => $fingerprint,
					'kind'          => 'db',
					'severity'      => 'high',
					'identifier'    => 'post:456',
					'verify_status' => 'unknown',
					'confirmed'     => true,
				),
			),
			'db'
		);

		self::assertCount( 1, $diff['new'] );
		self::assertTrue(
			$diff['new'][0]['confirmed'],
			'One confirmed location must confirm the whole group (OR merge).'
		);
	}

	/**
	 * File fingerprint is stable for unsorted signature ids.
	 *
	 * @return void
	 */
	public function test_file_fingerprint_is_stable_for_unsorted_signature_ids(): void {
		$a = FindingsLedger::fileFingerprint( 'a.php', 'deadbeef', array( 'sig_b', 'sig_a', 'sig_c' ) );
		$b = FindingsLedger::fileFingerprint( 'a.php', 'deadbeef', array( 'sig_c', 'sig_a', 'sig_b' ) );

		self::assertSame( $a, $b );
		self::assertStringStartsWith( 'file:', $a );

		/** A different hash or path => a different fingerprint. */
		self::assertNotSame( $a, FindingsLedger::fileFingerprint( 'a.php', 'feedface', array( 'sig_a', 'sig_b', 'sig_c' ) ) );
		self::assertNotSame( $a, FindingsLedger::fileFingerprint( 'b.php', 'deadbeef', array( 'sig_a', 'sig_b', 'sig_c' ) ) );
	}

	/**
	 * Db fingerprint carries the dbv2 prefix.
	 *
	 * @return void
	 */
	public function test_db_fingerprint_carries_the_dbv2_prefix(): void {
		$contentFingerprint = md5( 'normalisierter inhalt' );

		self::assertSame( 'dbv2:' . $contentFingerprint, FindingsLedger::dbFingerprint( $contentFingerprint ) );
		self::assertSame(
			'dbv2:' . $contentFingerprint,
			FindingsLedger::dbFingerprint( strtoupper( $contentFingerprint ) )
		);
	}

	/**
	 * Same content in two posts yields one entry with two locations.
	 *
	 * @return void
	 */
	public function test_same_content_in_two_posts_yields_one_entry_with_two_locations(): void {
		$ledger      = new FindingsLedger( $this->baseDir );
		$fingerprint = FindingsLedger::dbFingerprint( md5( 'injiziertes script' ) );

		$diff = $ledger->reconcile(
			array(
				array(
					'fingerprint'   => $fingerprint,
					'kind'          => 'db',
					'severity'      => 'high',
					'identifier'    => 'post:123',
					'verify_status' => 'unknown',
				),
				array(
					'fingerprint'   => $fingerprint,
					'kind'          => 'db',
					'severity'      => 'high',
					'identifier'    => 'post:456',
					'verify_status' => 'unknown',
				),
			),
			'db'
		);

		self::assertCount( 1, $diff['new'] );
		self::assertSame( $fingerprint, $diff['new'][0]['fingerprint'] );
		self::assertSame( array( 'post:123', 'post:456' ), $diff['new'][0]['path_or_identifiers'] );
	}

	/**
	 * Vanished open findings become resolved.
	 *
	 * @return void
	 */
	public function test_vanished_open_findings_become_resolved(): void {
		$ledger = new FindingsLedger( $this->baseDir );
		$ledger->reconcile( array( $this->fileFinding() ), 'file' );

		/** Clean follow-up scan: the finding no longer shows up. */
		$diff = ( new FindingsLedger( $this->baseDir ) )->reconcile( array(), 'file' );

		self::assertCount( 0, $diff['new'] );
		self::assertSame( 1, $diff['resolved'] );

		$reader = new FindingsLedger( $this->baseDir );
		self::assertCount( 0, $reader->getOpenEntries() );
		self::assertCount( 1, $reader->getResolvedThisWeek() );
	}

	/**
	 * Resolve is limited to the scan kind.
	 *
	 * @return void
	 */
	public function test_resolve_is_limited_to_the_scan_kind(): void {
		$ledger = new FindingsLedger( $this->baseDir );
		$ledger->reconcile( array( $this->fileFinding() ), 'file' );
		$ledger->reconcile(
			array(
				array(
					'fingerprint'   => FindingsLedger::dbFingerprint( md5( 'db-inhalt' ) ),
					'kind'          => 'db',
					'severity'      => 'medium',
					'identifier'    => 'option:evil',
					'verify_status' => 'unknown',
				),
			),
			'db'
		);

		/** An empty DB scan must NOT close the open file finding. */
		$diff = $ledger->reconcile( array(), 'db' );

		self::assertSame( 1, $diff['resolved'] );
		$open = $ledger->getOpenEntries();
		self::assertCount( 1, $open );
		self::assertSame( 'file', array_values( $open )[0]['kind'] );
	}

	/**
	 * Resolved entries older than 90 days are pruned.
	 *
	 * @return void
	 */
	public function test_resolved_entries_older_than_90_days_are_pruned(): void {
		/** Prepare the ledger file directly with an old resolved entry. */
		$old = time() - ( 91 * 86400 );
		mkdir( $this->baseDir . '/state', 0777, true );
		file_put_contents(
			$this->baseDir . '/state/findings-ledger.json',
			json_encode(
				array(
					'version' => 1,
					'entries' => array(
						'file:' . md5( 'alt' )    => array(
							'kind'                => 'file',
							'severity'            => 'high',
							'path_or_identifiers' => array( 'wp-content/alt.php' ),
							'first_seen'          => $old - 100,
							'last_seen'           => $old,
							'notified_at'         => $old,
							'status'              => 'resolved',
							'verify_status'       => 'unknown',
							'resolved_at'         => $old,
						),
						'file:' . md5( 'frisch' ) => array(
							'kind'                => 'file',
							'severity'            => 'high',
							'path_or_identifiers' => array( 'wp-content/frisch.php' ),
							'first_seen'          => time() - 200,
							'last_seen'           => time() - 100,
							'notified_at'         => 0,
							'status'              => 'resolved',
							'verify_status'       => 'unknown',
							'resolved_at'         => time() - 100,
						),
					),
				)
			)
		);

		( new FindingsLedger( $this->baseDir ) )->reconcile( array(), 'file' );

		$raw = $this->readLedgerFile();
		self::assertArrayNotHasKey( 'file:' . md5( 'alt' ), $raw['entries'] );
		self::assertArrayHasKey( 'file:' . md5( 'frisch' ), $raw['entries'] );
	}

	/**
	 * Reappearing resolved finding keeps notified at and is not new.
	 *
	 * @return void
	 */
	public function test_reappearing_resolved_finding_keeps_notified_at_and_is_not_new(): void {
		$ledger  = new FindingsLedger( $this->baseDir );
		$finding = $this->fileFinding();

		$diff = $ledger->reconcile( array( $finding ), 'file' );
		$ledger->markNotified( array( $finding['fingerprint'] ) );

		/** The finding disappears ... */
		$ledger->reconcile( array(), 'file' );

		/** ... and shows up again: no re-alert, notified_at stays. */
		$diff = $ledger->reconcile( array( $finding ), 'file' );

		self::assertCount( 0, $diff['new'] );
		self::assertSame( 1, $diff['known'] );

		$open = $ledger->getOpenEntries();
		self::assertArrayHasKey( $finding['fingerprint'], $open );
		self::assertSame( 'open', $open[ $finding['fingerprint'] ]['status'] );
		self::assertGreaterThan( 0, $open[ $finding['fingerprint'] ]['notified_at'] );
	}

	/**
	 * Mark notified sets a persisted timestamp.
	 *
	 * @return void
	 */
	public function test_mark_notified_sets_a_persisted_timestamp(): void {
		$ledger  = new FindingsLedger( $this->baseDir );
		$finding = $this->fileFinding();
		$ledger->reconcile( array( $finding ), 'file' );

		$ledger->markNotified( array( $finding['fingerprint'] ) );

		$raw = $this->readLedgerFile();
		self::assertGreaterThan( 0, $raw['entries'][ $finding['fingerprint'] ]['notified_at'] );

		/** Second scan with the same finding: known, not new. */
		$diff = ( new FindingsLedger( $this->baseDir ) )->reconcile( array( $finding ), 'file' );
		self::assertCount( 0, $diff['new'] );
		self::assertSame( 1, $diff['known'] );
	}

	/**
	 * Mark whitelisted hides the entry from open entries.
	 *
	 * @return void
	 */
	public function test_mark_whitelisted_hides_the_entry_from_open_entries(): void {
		$ledger  = new FindingsLedger( $this->baseDir );
		$finding = $this->fileFinding();
		$ledger->reconcile( array( $finding ), 'file' );

		$ledger->markWhitelisted( $finding['fingerprint'] );

		self::assertCount( 0, $ledger->getOpenEntries() );

		/** A whitelisted entry does not show up as new on a repeated scan either. */
		$diff = $ledger->reconcile( array( $finding ), 'file' );
		self::assertCount( 0, $diff['new'] );
		self::assertSame( 1, $diff['known'] );
	}

	/**
	 * Mark resolved and reopen switch the status by hand, stamp resolved at and report unknown ids.
	 *
	 * @return void
	 */
	public function test_mark_resolved_and_reopen_change_the_status_by_hand(): void {
		$ledger  = new FindingsLedger( $this->baseDir );
		$finding = $this->fileFinding();
		$ledger->reconcile( array( $finding ), 'file' );
		$id = $finding['fingerprint'];

		self::assertTrue( $ledger->markResolved( $id ) );
		self::assertSame( array(), ( new FindingsLedger( $this->baseDir ) )->getOpenEntries() );
		self::assertGreaterThan( 0, ( new FindingsLedger( $this->baseDir ) )->getEntries()[ $id ]['resolved_at'] );
		self::assertArrayHasKey( $id, ( new FindingsLedger( $this->baseDir ) )->getResolvedThisWeek() );

		self::assertTrue( $ledger->reopen( $id ) );
		$entry = ( new FindingsLedger( $this->baseDir ) )->getEntries()[ $id ];
		self::assertSame( 'open', $entry['status'] );
		self::assertSame( 0, $entry['resolved_at'] );

		self::assertFalse( $ledger->markResolved( 'file:unknown' ) );
		self::assertFalse( $ledger->reopen( 'file:unknown' ) );
	}
	/**
	 * query() keeps the entries that match every given filter and orders them most severe first, the newest first within a
	 * severity; an empty filter value matches everything.
	 *
	 * @return void
	 */
	public function test_query_filters_and_orders_most_severe_first(): void {
		$ledger = new FindingsLedger( $this->baseDir );
		$medium = $this->fileFinding(
			array(
				'fingerprint' => FindingsLedger::fileFingerprint( 'a.php', 'a', array( 'sig' ) ),
				'severity'    => 'medium',
				'identifier'  => 'a.php',
			)
		);
		$high   = $this->fileFinding(
			array(
				'fingerprint' => FindingsLedger::fileFingerprint( 'b.php', 'b', array( 'sig' ) ),
				'severity'    => 'high',
				'identifier'  => 'b.php',
			)
		);
		$db     = $this->fileFinding(
			array(
				'fingerprint' => FindingsLedger::dbFingerprint( str_repeat( 'c', 32 ) ),
				'kind'        => 'db',
				'severity'    => 'critical',
				'identifier'  => 'option:widget_text',
			)
		);
		$ledger->reconcile( array( $medium, $high ), 'file' );
		$ledger->reconcile( array( $db ), 'db' );
		$ledger->markResolved( $high['fingerprint'] );

		self::assertSame( array( $db['fingerprint'], $high['fingerprint'], $medium['fingerprint'] ), array_keys( $ledger->query() ) );
		self::assertSame( array( $db['fingerprint'], $medium['fingerprint'] ), array_keys( $ledger->query( array( 'status' => 'open' ) ) ) );
		self::assertSame( array( $high['fingerprint'], $medium['fingerprint'] ), array_keys( $ledger->query( array( 'kind' => 'file', 'severity' => '' ) ) ) );
		self::assertSame( array( $medium['fingerprint'] ), array_keys( $ledger->query( array( 'severity' => 'medium', 'status' => 'open' ) ) ) );
		self::assertSame( array(), $ledger->query( array( 'status' => 'whitelisted' ) ) );
	}
}
