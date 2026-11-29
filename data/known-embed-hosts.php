<?php
/**
 * Well known embed hosts for the iframe heuristic of the database scan.
 *
 * An iframe from one of these hosts stays a finding, but a low one marked known_embed. This is a heuristic shipped with
 * the engine, not a whitelist of the central service: nothing here suppresses a finding. An entry with a path matches
 * only below that path; subdomains of a host match too.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Data
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

return array(
	'youtube.com',
	'youtube-nocookie.com',
	'vimeo.com',
	'player.vimeo.com',
	'google.com/maps',
	'openstreetmap.org',
);
