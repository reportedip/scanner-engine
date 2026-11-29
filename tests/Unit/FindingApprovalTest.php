<?php
/**
 * Tests for approving a finding of the ledger.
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

use ReportedIP\Scanner\Engine\Database\DbWhitelistManager;
use ReportedIP\Scanner\Engine\Findings\FindingApproval;
use ReportedIP\Scanner\Engine\Reporting\FindingsLedger;
use ReportedIP\Scanner\Engine\Tests\Support\FakeVerdictProvider;
use ReportedIP\Scanner\Engine\Tests\Support\FindingsCliTestCase;
use ReportedIP\Scanner\Engine\Whitelist\WhitelistManager;

/**
 * A finding is approved by the key the stored result holds for it: the hash for a file, the whitelist key of every location
 * for a database finding. The ledger entry turns whitelisted.
 */
final class FindingApprovalTest extends FindingsCliTestCase {

	/**
	 * A file finding puts its hash, path and reason into the user whitelist and leaves the open list.
	 *
	 * @return void
	 */
	public function test_file_finding_is_approved_by_its_hash(): void {
		$file       = $this->suspiciousFile( 'wp-content/uploads/2026/11/cache.php', str_repeat( 'a', 32 ) );
		$controller = $this->register( $this->fileResult( array( $file ) ) );
		$this->seedLedger( array( $file ) );
		$id = $this->fileId( $file );

		self::assertSame( '', ( new FindingApproval( $controller ) )->approve( $id, '  theme cache, checked by hand ' ) );

		$entry = ( new WhitelistManager() )->get_user_whitelist()[ str_repeat( 'a', 32 ) ] ?? array();
		self::assertSame( 'wp-content/uploads/2026/11/cache.php', $entry['path'] ?? '' );
		self::assertSame( 'theme cache, checked by hand', $entry['reason'] ?? '' );
		self::assertSame( FindingsLedger::STATUS_WHITELISTED, ( new FindingsLedger() )->getEntries()[ $id ]['status'] );
	}

	/**
	 * The same injected content in two options is one ledger entry; approving it approves both locations.
	 *
	 * @return void
	 */
	public function test_database_finding_approves_every_location(): void {
		$first      = $this->optionFinding( 'widget_text', str_repeat( 'b', 32 ), 42 );
		$second     = $this->optionFinding( 'widget_custom_html', str_repeat( 'b', 32 ), 43 );
		$controller = $this->register( null, $this->dbResult( array( $first, $second ) ) );
		$this->seedLedger( array(), array( $first, $second ) );
		$id = FindingsLedger::dbFingerprint( str_repeat( 'b', 32 ) );

		self::assertSame( '', ( new FindingApproval( $controller ) )->approve( $id, 'widget of the theme' ) );

		$whitelist = ( new DbWhitelistManager() )->get_whitelist();
		self::assertSame( 'widget of the theme', $whitelist['option_42_script_tag']['reason'] ?? '' );
		self::assertSame( 'widget of the theme', $whitelist['option_43_script_tag']['reason'] ?? '' );
		self::assertSame( FindingsLedger::STATUS_WHITELISTED, ( new FindingsLedger() )->getEntries()[ $id ]['status'] );
	}

	/**
	 * Unknown IDs, findings the last result no longer holds and an empty reason change nothing.
	 *
	 * @return void
	 */
	public function test_refusals_leave_whitelist_and_ledger_alone(): void {
		$kept       = $this->suspiciousFile( 'wp-content/plugins/demo/kept.php' );
		$gone       = $this->suspiciousFile( 'wp-content/plugins/demo/gone.php' );
		$controller = $this->register( $this->fileResult( array( $kept ) ) );
		$this->seedLedger( array( $kept, $gone ) );
		$approval = new FindingApproval( $controller );

		self::assertSame( FindingApproval::UNKNOWN, $approval->approve( 'file:' . str_repeat( '0', 32 ), 'reason' ) );
		self::assertSame( FindingApproval::NOT_STORED, $approval->approve( $this->fileId( $gone ), 'reason' ) );
		self::assertSame( FindingApproval::NO_REASON, $approval->approve( $this->fileId( $kept ), " \t" ) );

		self::assertSame( array(), ( new WhitelistManager() )->get_user_whitelist() );
		self::assertCount( 2, ( new FindingsLedger() )->getOpenEntries() );
	}

	/**
	 * Content the central service confirmed as malware stays open, with the code of the whitelist manager.
	 *
	 * @return void
	 */
	public function test_confirmed_malware_cannot_be_approved(): void {
		$hash       = str_repeat( 'd', 32 );
		$file       = $this->suspiciousFile( 'wp-content/plugins/demo/evil.php', $hash );
		$controller = $this->register( $this->fileResult( array( $file ) ), null, new FakeVerdictProvider( array( $hash => 'rejected' ) ) );
		$this->seedLedger( array( $file ) );

		self::assertSame( 'known_malware', ( new FindingApproval( $controller ) )->approve( $this->fileId( $file ), 'looks fine' ) );
		self::assertSame( FindingsLedger::STATUS_OPEN, ( new FindingsLedger() )->getEntries()[ $this->fileId( $file ) ]['status'] );
	}
}
