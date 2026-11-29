<?php
/**
 * Findings ledger, the persistent dedup store of the malware scanner.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Reporting
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Reporting;

use ReportedIP\Scanner\Engine\Findings\FindingShape;

/**
 * Persistent dedup store for scan findings.
 *
 * Keeps a record of all findings ever reported (file and database scan) so that notifications can be deduplicated: a
 * finding is reported only on its first appearance, vanished findings are marked as resolved and removed from the ledger
 * after 90 days.
 *
 * The key is a content or file fingerprint (see fileFingerprint() and dbFingerprint()), so the same injected code in
 * several posts yields exactly one entry with several locations.
 *
 * Storage: guarded file under <base>/state/findings-ledger.php, written atomically (tmp + rename). The directory is
 * created lazily and protected against direct access with .htaccess plus index.php.
 */
class FindingsLedger {

	public const STATUS_OPEN        = 'open';
	public const STATUS_RESOLVED    = 'resolved';
	public const STATUS_WHITELISTED = 'whitelisted';

	public const KIND_FILE = 'file';
	public const KIND_DB   = 'db';

	/**
	 * Resolved entries are removed after 90 days.
	 */
	private const PRUNE_RESOLVED_AFTER = 90 * 86400;

	/**
	 * Time window for getResolvedThisWeek().
	 */
	private const RESOLVED_WEEK_WINDOW = 7 * 86400;

	/**
	 * Base directory of the scanner storage (without a trailing slash).
	 *
	 * @var string
	 */
	private $baseDir;

	/**
	 * Absolute path of the ledger file.
	 *
	 * @var string
	 */
	private $filePath;

	/**
	 * @var string Unguarded predecessor store (only for reading and cleanup now).
	 */
	private $legacyFilePath;

	/**
	 * Loaded entries, keyed by fingerprint. Null = not loaded yet.
	 *
	 * @var array<string, array<string, mixed>>|null
	 */
	private $entries = null;

	/**
	 * @param string|null $baseDir Base directory for the scanner storage.
	 *                             Default: StoragePaths::baseDir().
	 */
	public function __construct( ?string $baseDir = null ) {
		if ( $baseDir === null ) {
			$baseDir = \ReportedIP\Scanner\Engine\Storage\StoragePaths::baseDir();
		}
		$this->baseDir = rtrim( $baseDir, '/\\' );
		/**
		 * Guarded store (.php with exit); the old .json stays readable as a fallback for existing installations.
		 */
		$this->filePath       = $this->baseDir . '/state/findings-ledger.php';
		$this->legacyFilePath = $this->baseDir . '/state/findings-ledger.json';
	}

	/**
	 * Fingerprint for a file finding.
	 *
	 * The signature IDs are sorted so that the match order of the scanner does not create a new fingerprint (and thus no
	 * double alert).
	 *
	 * @param string                  $path         Relative or absolute file path.
	 * @param string                  $fileHash     MD5 hash of the file content.
	 * @param array<int, string|int>  $signatureIds IDs of the matched signatures.
	 * @return string Fingerprint with the prefix "file:".
	 */
	public static function fileFingerprint( string $path, string $fileHash, array $signatureIds ): string {
		$ids = array_map( 'strval', array_values( $signatureIds ) );
		sort( $ids, SORT_STRING );

		return 'file:' . md5( $path . '|' . $fileHash . '|' . implode( ',', $ids ) );
	}

	/**
	 * Fingerprint for a database finding (content fingerprint).
	 *
	 * @param string $contentFingerprint 32 character hex fingerprint of the normalized content.
	 * @return string Fingerprint with the prefix "dbv2:".
	 */
	public static function dbFingerprint( string $contentFingerprint ): string {
		return 'dbv2:' . strtolower( $contentFingerprint );
	}

	/**
	 * Reconciles the findings of the current scan with the ledger.
	 *
	 * - Known findings: last_seen updated, new locations appended without duplicates.
	 * - Resolved findings that show up again: status back to "open", notified_at is kept (no new alert).
	 * - Unknown findings: new entry (first_seen = now, notified_at = 0).
	 * - Open entries of the same kind that no longer show up: "resolved".
	 * - Resolved entries older than 90 days are removed.
	 *
	 * @param array<int, array<string, mixed>> $currentFindings List of items with the keys
	 *                                                          fingerprint, kind, severity,
	 *                                                          identifier, verify_status,
	 *                                                          confirmed, feed_confirmed.
	 * @param string|null                      $kind            Optional: scan kind ("file"|"db").
	 *                                                          Limits the resolved marking
	 *                                                          to entries of this kind, which matters
	 *                                                          for a clean scan (empty findings
	 *                                                          list). Without it the kind is
	 *                                                          derived from the findings.
	 * @return array{new: array<int, array<string, mixed>>, known: int, resolved: int}
	 */
	public function reconcile( array $currentFindings, ?string $kind = null ): array {
		$entries = $this->load();
		$now     = time();

		/**
		 * Group the inputs by fingerprint: the same content in several posts yields one entry with several locations.
		 */
		$grouped = $this->groupFindings( $currentFindings );

		$seenKinds = array();
		if ( $kind !== null ) {
			$seenKinds[ $kind ] = true;
		}

		foreach ( $grouped as $fingerprint => $finding ) {
			$seenKinds[ $finding['kind'] ] = true;

			if ( isset( $entries[ $fingerprint ] ) ) {
				$entry = $entries[ $fingerprint ];

				$entry['last_seen']      = $now;
				$entry['severity']       = $finding['severity'];
				$entry['verify_status']  = $finding['verify_status'];
				$entry['confirmed']      = ! empty( $finding['confirmed'] );
				$entry['feed_confirmed'] = ! empty( $finding['feed_confirmed'] );

				$identifiers                  = array_merge(
					$this->identifiersOf( $entry ),
					$finding['identifiers']
				);
				$entry['path_or_identifiers'] = array_values( array_unique( $identifiers ) );

				/**
				 * A resolved finding that shows up again is reopened but keeps notified_at: a notification was already sent.
				 */
				if ( ( $entry['status'] ?? self::STATUS_OPEN ) === self::STATUS_RESOLVED ) {
					$entry['status']      = self::STATUS_OPEN;
					$entry['resolved_at'] = 0;
				}

				$entries[ $fingerprint ] = $entry;
				continue;
			}

			$entries[ $fingerprint ] = array(
				'kind'                => $finding['kind'],
				'severity'            => $finding['severity'],
				'path_or_identifiers' => $finding['identifiers'],
				'first_seen'          => $now,
				'last_seen'           => $now,
				'notified_at'         => 0,
				'status'              => self::STATUS_OPEN,
				'verify_status'       => $finding['verify_status'],
				'confirmed'           => ! empty( $finding['confirmed'] ),
				'feed_confirmed'      => ! empty( $finding['feed_confirmed'] ),
				'resolved_at'         => 0,
			);
		}

		$resolvedCount = 0;
		foreach ( $entries as $fingerprint => $entry ) {
			if ( isset( $grouped[ $fingerprint ] ) ) {
				continue;
			}
			if ( ( $entry['status'] ?? self::STATUS_OPEN ) !== self::STATUS_OPEN ) {
				continue;
			}
			if ( ! isset( $seenKinds[ $entry['kind'] ?? '' ] ) ) {
				continue;
			}
			$entries[ $fingerprint ]['status']      = self::STATUS_RESOLVED;
			$entries[ $fingerprint ]['resolved_at'] = $now;
			++$resolvedCount;
		}

		foreach ( $entries as $fingerprint => $entry ) {
			$resolvedAt = (int) ( $entry['resolved_at'] ?? 0 );
			if (
				( $entry['status'] ?? '' ) === self::STATUS_RESOLVED
				&& $resolvedAt > 0
				&& $resolvedAt < ( $now - self::PRUNE_RESOLVED_AFTER )
			) {
				unset( $entries[ $fingerprint ] );
			}
		}

		$this->entries = $entries;
		$this->persist();

		/**
		 * Diff summary: "new" = open entries of the current scan that were never reported (notified_at == 0, not whitelisted).
		 */
		$new   = array();
		$known = 0;
		foreach ( array_keys( $grouped ) as $fingerprint ) {
			$entry = $entries[ $fingerprint ] ?? null;
			if ( $entry === null ) {
				continue;
			}
			if (
				( $entry['status'] ?? '' ) === self::STATUS_OPEN
				&& (int) ( $entry['notified_at'] ?? 0 ) === 0
			) {
				$new[] = array_merge( array( 'fingerprint' => $fingerprint ), $entry );
				continue;
			}
			++$known;
		}

		return array(
			'new'      => $new,
			'known'    => $known,
			'resolved' => $resolvedCount,
		);
	}

	/**
	 * Marks the given fingerprints as notified.
	 *
	 * @param array<int, string> $fingerprints Fingerprints of the mailed findings.
	 */
	public function markNotified( array $fingerprints ): void {
		$entries = $this->load();
		$now     = time();
		$changed = false;

		foreach ( $fingerprints as $fingerprint ) {
			if ( isset( $entries[ $fingerprint ] ) ) {
				$entries[ $fingerprint ]['notified_at'] = $now;
				$changed                                = true;
			}
		}

		if ( $changed ) {
			$this->entries = $entries;
			$this->persist();
		}
	}

	/**
	 * Marks a finding as whitelisted (never reported again).
	 *
	 * @param string $fingerprint Fingerprint of the finding.
	 */
	public function markWhitelisted( string $fingerprint ): void {
		$entries = $this->load();

		if ( ! isset( $entries[ $fingerprint ] ) ) {
			return;
		}

		$entries[ $fingerprint ]['status'] = self::STATUS_WHITELISTED;
		$this->entries                     = $entries;
		$this->persist();
	}

	/**
	 * Marks a finding as resolved by hand; a later scan that still flags it reopens it.
	 *
	 * @param string $fingerprint Fingerprint of the finding.
	 * @return bool False when the ledger has no such entry.
	 */
	public function markResolved( string $fingerprint ): bool {
		return $this->setStatus( $fingerprint, self::STATUS_RESOLVED, time() );
	}

	/**
	 * Sets a resolved or whitelisted finding back to open.
	 *
	 * @param string $fingerprint Fingerprint of the finding.
	 * @return bool False when the ledger has no such entry.
	 */
	public function reopen( string $fingerprint ): bool {
		return $this->setStatus( $fingerprint, self::STATUS_OPEN, 0 );
	}

	/**
	 * Returns all entries of every status, keyed by fingerprint.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public function getEntries(): array {
		return $this->load();
	}

	/**
	 * Entries that match every filter, most severe first and the newest first within a severity.
	 *
	 * @param array<string, string> $filters Exact values for the entry fields status, severity and kind; an empty value matches
	 *                                       every entry.
	 * @return array<string, array<string, mixed>> Entries keyed by fingerprint.
	 */
	public function query( array $filters = array() ): array {
		$entries = array_filter(
			$this->load(),
			static function ( array $entry ) use ( $filters ): bool {
				foreach ( array( 'status', 'severity', 'kind' ) as $field ) {
					$wanted = (string) ( $filters[ $field ] ?? '' );
					if ( $wanted !== '' && (string) ( $entry[ $field ] ?? '' ) !== $wanted ) {
						return false;
					}
				}

				return true;
			}
		);
		uasort(
			$entries,
			static fn( array $a, array $b ): int => array( FindingShape::SEVERITY_RANK[ $b['severity'] ?? '' ] ?? 0, (int) ( $b['last_seen'] ?? 0 ) )
				<=> array( FindingShape::SEVERITY_RANK[ $a['severity'] ?? '' ] ?? 0, (int) ( $a['last_seen'] ?? 0 ) )
		);

		return $entries;
	}

	/**
	 * Returns all open entries, keyed by fingerprint.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public function getOpenEntries(): array {
		$open = array();
		foreach ( $this->load() as $fingerprint => $entry ) {
			if ( ( $entry['status'] ?? '' ) === self::STATUS_OPEN ) {
				$open[ $fingerprint ] = $entry;
			}
		}

		return $open;
	}

	/**
	 * Returns all entries that were resolved in the last 7 days.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public function getResolvedThisWeek(): array {
		$cutoff   = time() - self::RESOLVED_WEEK_WINDOW;
		$resolved = array();

		foreach ( $this->load() as $fingerprint => $entry ) {
			if (
				( $entry['status'] ?? '' ) === self::STATUS_RESOLVED
				&& (int) ( $entry['resolved_at'] ?? 0 ) >= $cutoff
			) {
				$resolved[ $fingerprint ] = $entry;
			}
		}

		return $resolved;
	}

	/**
	 * Writes a status and the resolve time of one entry.
	 *
	 * @param string $fingerprint Fingerprint of the finding.
	 * @param string $status      One of the STATUS_ constants.
	 * @param int    $resolvedAt  Unix time, 0 for an entry that is not resolved.
	 * @return bool False when the ledger has no such entry.
	 */
	private function setStatus( string $fingerprint, string $status, int $resolvedAt ): bool {
		$entries = $this->load();
		if ( ! isset( $entries[ $fingerprint ] ) ) {
			return false;
		}

		$entries[ $fingerprint ]['status']      = $status;
		$entries[ $fingerprint ]['resolved_at'] = $resolvedAt;
		$this->entries                          = $entries;
		$this->persist();

		return true;
	}

	/**
	 * Groups the scan findings by fingerprint (merges locations, the highest severity wins, the most decisive verify_status
	 * wins).
	 *
	 * @param array<int, array<string, mixed>> $findings Raw finding items.
	 * @return array<string, array{kind: string, severity: string, identifiers: array<int, string>, verify_status: string}>
	 */
	private function groupFindings( array $findings ): array {
		$grouped = array();

		foreach ( $findings as $finding ) {
			if ( ! is_array( $finding ) ) {
				continue;
			}
			$fingerprint = (string) ( $finding['fingerprint'] ?? '' );
			if ( $fingerprint === '' ) {
				continue;
			}

			$identifier   = (string) ( $finding['identifier'] ?? '' );
			$severity     = (string) ( $finding['severity'] ?? 'medium' );
			$verifyStatus = (string) ( $finding['verify_status'] ?? 'unknown' );
			$kind         = (string) ( $finding['kind'] ?? self::KIND_FILE );
			$confirmed    = ! empty( $finding['confirmed'] );

			if ( ! isset( $grouped[ $fingerprint ] ) ) {
				$grouped[ $fingerprint ] = array(
					'kind'           => $kind,
					'severity'       => $severity,
					'identifiers'    => $identifier !== '' ? array( $identifier ) : array(),
					'verify_status'  => $verifyStatus,
					'confirmed'      => $confirmed,
					'feed_confirmed' => ! empty( $finding['feed_confirmed'] ),
				);
				continue;
			}

			if ( $identifier !== '' && ! in_array( $identifier, $grouped[ $fingerprint ]['identifiers'], true ) ) {
				$grouped[ $fingerprint ]['identifiers'][] = $identifier;
			}
			if ( $this->severityRank( $severity ) > $this->severityRank( $grouped[ $fingerprint ]['severity'] ) ) {
				$grouped[ $fingerprint ]['severity'] = $severity;
			}
			if ( $this->verifyStatusRank( $verifyStatus ) > $this->verifyStatusRank( $grouped[ $fingerprint ]['verify_status'] ) ) {
				$grouped[ $fingerprint ]['verify_status'] = $verifyStatus;
			}
			if ( $confirmed ) {
				/** OR merge: one confirmed location confirms the group. */
				$grouped[ $fingerprint ]['confirmed'] = true;
			}
			if ( ! empty( $finding['feed_confirmed'] ) ) {
				$grouped[ $fingerprint ]['feed_confirmed'] = true;
			}
		}

		return $grouped;
	}

	/**
	 * Numeric rank of a severity (higher = more severe).
	 *
	 * @param string $severity Severity level.
	 * @return int
	 */
	private function severityRank( string $severity ): int {
		$ranks = array(
			'info'     => 0,
			'low'      => 1,
			'medium'   => 2,
			'high'     => 3,
			'critical' => 4,
		);

		return $ranks[ $severity ] ?? 2;
	}

	/**
	 * Numeric rank of a verify_status (higher = more decisive).
	 *
	 * @param string $status Verify-Status.
	 * @return int
	 */
	private function verifyStatusRank( string $status ): int {
		$ranks = array(
			'unknown'  => 0,
			'pending'  => 1,
			'approved' => 2,
			'rejected' => 3,
		);

		return $ranks[ $status ] ?? 0;
	}

	/**
	 * Returns the locations of an entry as a string list.
	 *
	 * @param array<string, mixed> $entry Ledger entry.
	 * @return array<int, string>
	 */
	private function identifiersOf( array $entry ): array {
		$raw = $entry['path_or_identifiers'] ?? array();
		if ( ! is_array( $raw ) ) {
			return array();
		}

		return array_values( array_map( 'strval', $raw ) );
	}

	/**
	 * Loads the ledger from disk (lazy, once per instance).
	 *
	 * @return array<string, array<string, mixed>>
	 */
	private function load(): array {
		if ( $this->entries !== null ) {
			return $this->entries;
		}

		$this->entries = array();

		$source = is_file( $this->filePath ) ? $this->filePath : $this->legacyFilePath;
		if ( ! is_file( $source ) ) {
			return $this->entries;
		}

		$raw = @file_get_contents( $source );
		if ( $raw === false || $raw === '' ) {
			return $this->entries;
		}

		$decoded = \ReportedIP\Scanner\Engine\Storage\GuardedJson::decode( $raw );
		if ( ! is_array( $decoded ) ) {
			return $this->entries;
		}

		$entries = $decoded['entries'] ?? $decoded;
		if ( ! is_array( $entries ) ) {
			return $this->entries;
		}

		foreach ( $entries as $fingerprint => $entry ) {
			if ( is_string( $fingerprint ) && is_array( $entry ) ) {
				$this->entries[ $fingerprint ] = $entry;
			}
		}

		return $this->entries;
	}

	/**
	 * Writes the ledger to disk atomically (tmp + rename).
	 */
	private function persist(): void {
		$this->ensureStorageDir();

		$payload = array(
			'version'    => 1,
			'updated_at' => time(),
			'entries'    => $this->entries ?? array(),
		);

		/**
		 * GuardedJson sets the substitute flag: finding excerpts can contain non UTF-8 bytes; without the flag the ledger write
		 * would be lost silently.
		 */
		$json = \ReportedIP\Scanner\Engine\Storage\GuardedJson::encode( $payload );
		if ( $json === null ) {
			return;
		}

		$tmpFile = $this->filePath . '.' . uniqid( 'tmp', true );
		if ( @file_put_contents( $tmpFile, $json, LOCK_EX ) === false ) {
			return;
		}

		/** On Windows rename() over an existing file can fail: then remove the target and retry. */
		if ( ! @rename( $tmpFile, $this->filePath ) ) {
			@unlink( $this->filePath );
			if ( ! @rename( $tmpFile, $this->filePath ) ) {
				@unlink( $tmpFile );
				return;
			}
		}

		/** Remove the unguarded predecessor: it would stay retrievable otherwise. */
		if ( is_file( $this->legacyFilePath ) ) {
			@unlink( $this->legacyFilePath );
		}
	}

	/**
	 * Creates the state directory lazily and protects it against direct access.
	 *
	 * Deliberately without wp_mkdir_p() so the ledger also runs in unit tests without WordPress functions.
	 */
	private function ensureStorageDir(): void {
		$stateDir = $this->baseDir . '/state';

		if ( ! is_dir( $stateDir ) ) {
			@mkdir( $stateDir, 0755, true );
		}

		foreach ( array( $this->baseDir, $stateDir ) as $dir ) {
			\ReportedIP\Scanner\Engine\Storage\DirectoryGuard::protect( $dir );
		}
	}
}
