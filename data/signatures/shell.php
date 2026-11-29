<?php
/**
 * Bundled malware signatures of the category shell (patterns and descriptions base64 encoded).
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
    'id' => 'php_backdoor_passthru',
    'severity' => 'high',
    'category' => 'shell',
    'p64' => 'cGFzc3RocnVccypcKA==',
    'd64' => 'RGlyZWN0IGNvbW1hbmQgcGFzc3Rocm91Z2ggZXhlY3V0aW9u',
  ),
  1 => 
  array (
    'id' => 'php_backdoor_proc_open',
    'severity' => 'low',
    'category' => 'shell',
    'p64' => 'cHJvY19vcGVuXHMqXCg=',
    'd64' => 'UHJvY2VzcyBleGVjdXRpb24gZnVuY3Rpb24=',
  ),
  2 => 
  array (
    'id' => 'php_backdoor_popen',
    'severity' => 'low',
    'category' => 'shell',
    'p64' => 'cG9wZW5ccypcKA==',
    'd64' => 'UGlwZSBvcGVuIHRvIGNvbW1hbmQ=',
  ),
);
