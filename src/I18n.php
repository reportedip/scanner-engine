<?php
/**
 * Text domain of the scanner engine.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine;

/**
 * Names the text domain for every visible string of the engine.
 *
 * The engine never loads a catalog itself. The host does that, for example with
 * load_textdomain( I18n::DOMAIN, $path ) or through language packs.
 *
 * Gettext calls inside the engine spell the domain as the literal string, because
 * extraction tools (WP-CLI make-pot, translate.wordpress.org) cannot resolve a
 * constant. TranslatableStringsTest keeps the constant and the literal identical.
 */
final class I18n {

	/**
	 * Text domain used in every gettext call of the engine.
	 *
	 * @var string
	 */
	public const DOMAIN = 'reportedip-malware-scanner';
}
