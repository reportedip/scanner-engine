<?php
/**
 * Approval of one finding of the ledger.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Findings
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Findings;

use ReportedIP\Scanner\Engine\Database\DbWhitelistManager;
use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;
use ReportedIP\Scanner\Engine\ScanController;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * Puts a finding of the ledger on the user whitelist with the key the last stored result holds for it, the content hash
 * of a file or the whitelist key of every location of a database finding, and marks the ledger entry whitelisted.
 *
 * The same whitelist methods back `whitelist add` and `db-whitelist add`; this class adds the lookup from a ledger ID,
 * which the admin pages of a host work with.
 */
final class FindingApproval {

	/**
	 * The ledger has no entry with this ID.
	 */
	public const UNKNOWN = 'unknown';

	/**
	 * The last stored scan result no longer holds the finding, so neither hash nor whitelist key is known.
	 */
	public const NOT_STORED = 'not_stored';

	/**
	 * The reason is empty; every entry carries one, so it can be audited later.
	 */
	public const NO_REASON = 'no_reason';

	/**
	 * Controller of the host.
	 *
	 * @var ScanController
	 */
	private ScanController $controller;

	/**
	 * Ledger, the one of the storage directory when null.
	 *
	 * @var FindingsLedger
	 */
	private FindingsLedger $ledger;

	/**
	 * Builds the approval.
	 *
	 * @param ScanController      $controller Controller of the host.
	 * @param FindingsLedger|null $ledger     Ledger, the one of the storage directory when null.
	 */
	public function __construct( ScanController $controller, ?FindingsLedger $ledger = null ) {
		$this->controller = $controller;
		$this->ledger     = $ledger ?? new FindingsLedger();
	}

	/**
	 * Approves the finding with this ledger ID.
	 *
	 * @param string $id     Ledger ID.
	 * @param string $reason Why the finding is harmless.
	 * @return string Empty on success, otherwise UNKNOWN, NOT_STORED, NO_REASON or the code of the whitelist manager
	 *                (invalid_hash, known_malware, save_failed).
	 */
	public function approve( string $id, string $reason ): string {
		$reason = trim( $reason );
		if ( $reason === '' ) {
			return self::NO_REASON;
		}
		if ( ! isset( $this->ledger->getEntries()[ $id ] ) ) {
			return self::UNKNOWN;
		}

		$rows = array_values( array_filter( StoredFindings::all( $this->controller ), static fn( array $row ): bool => $row['fingerprint'] === $id ) );
		if ( $rows === array() ) {
			return self::NOT_STORED;
		}

		$failure = $rows[0]['kind'] === FindingsLedger::KIND_FILE
			? $this->approveFile( $rows[0]['finding'], $reason )
			: $this->approveDb( $rows, $reason );
		if ( $failure === '' ) {
			$this->ledger->markWhitelisted( $id );
		}

		return $failure;
	}

	/**
	 * Approves the content hash of a file finding, with its path for the whitelist list.
	 *
	 * @param array<string, mixed> $finding Suspicious file of the stored result.
	 * @param string               $reason  Reason.
	 * @return string Code of the whitelist manager, empty on success.
	 */
	private function approveFile( array $finding, string $reason ): string {
		$manager = $this->controller->getWhitelistManager();
		$manager = $manager instanceof WhitelistManager ? $manager : new WhitelistManager();

		return (string) $manager->add_hash_to_whitelist( (string) ( $finding['hash'] ?? '' ), $reason, (string) ( $finding['file'] ?? '' ) );
	}

	/**
	 * Approves the whitelist key of every location of a database finding.
	 *
	 * @param array<int, array{fingerprint: string, kind: string, category: string, finding: array<string, mixed>}> $rows   Locations of the finding.
	 * @param string                                                                                              $reason Reason.
	 * @return string Empty on success, NOT_STORED without a key, save_failed when the whitelist was not written.
	 */
	private function approveDb( array $rows, string $reason ): string {
		$manager = $this->controller->getDbWhitelistManager() ?? new DbWhitelistManager();
		$keys    = array_unique( array_filter( array_map( static fn( array $row ): string => (string) ( $row['finding']['whitelist_key'] ?? '' ), $rows ) ) );
		if ( $keys === array() ) {
			return self::NOT_STORED;
		}

		foreach ( $keys as $key ) {
			if ( ! $manager->add_to_whitelist( $key, $reason ) ) {
				return 'save_failed';
			}
		}

		return '';
	}
}
