<?php
/**
 * Exit codes of the scanner commands.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Cli
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Cli;

/**
 * What a script can read from the exit status of a scanner command.
 */
final class ExitCode {

	/**
	 * Nothing at or above the fail-on severity.
	 */
	public const CLEAN = 0;

	/**
	 * At least one finding at or above the fail-on severity.
	 */
	public const FINDINGS = 1;

	/**
	 * The command did not start or finish its work; the output names the reason.
	 */
	public const NOT_STARTED = 2;

	/**
	 * Nothing modified, but at least one package could not be checked because wordpress.org did not answer.
	 */
	public const UNREACHABLE = 3;
}
