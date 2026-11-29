<?php
/**
 * Bundled malware signatures of the category javascript (patterns and descriptions base64 encoded).
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Data
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

return array (
  0 => 
  array (
    'id' => 'js_obfuscate_fromcharcode',
    'severity' => 'medium',
    'category' => 'javascript',
    'p64' => 'XC5mcm9tQ2hhckNvZGVcKFswLTksXXs0LH1cKQ==',
    'd64' => 'SmF2YVNjcmlwdCBmcm9tQ2hhckNvZGUgb2JmdXNjYXRpb24gd2l0aCBudW1lcmljIGNvZGVz',
  ),
  1 => 
  array (
    'id' => 'js_obfuscate_parseint_hex',
    'severity' => 'medium',
    'category' => 'javascript',
    'p64' => 'XCstcGFyc2VJbnRcKFx3XCgnMHhbMC05YS16XStcJ1wpXClcLw==',
    'd64' => 'SmF2YVNjcmlwdCBwYXJzZUludCB3aXRoIGhleCBzdHJpbmcgb2JmdXNjYXRpb24=',
  ),
);
