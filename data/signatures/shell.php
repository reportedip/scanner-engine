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
    'p64' => 'KD86XnxbXlx3PjokXSlcS3Bhc3N0aHJ1XHMqXCg=',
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
  3 => 
  array (
    'id' => 'php_shell_proc_open_sh_array',
    'severity' => 'high',
    'category' => 'shell',
    'p64' => 'cHJvY19vcGVuXHMqXChccyooYXJyYXlccypcKHxcWylccypbJyJdXC9iaW5cLyhiYSk/c2hbJyJdXHMqLFxzKlsnIl0tbD9jWyciXVxzKixccypcJA==',
    'd64' => 'U2hlbGwgc3RhcnRlZCB3aXRoIGEgY29tbWFuZCBmcm9tIGEgdmFyaWFibGU=',
  ),
  4 => 
  array (
    'id' => 'php_webshell_xfm_marker',
    'severity' => 'critical',
    'category' => 'shell',
    'raw' => true,
    'p64' => 'eEZNXHMqLVxzKkZpbGVccytNYW5hZ2Vy',
    'd64' => 'TWFya2VyIG9mIGEga25vd24gZmlsZSBtYW5hZ2VyIHdlYiBzaGVsbA==',
  ),
  5 => 
  array (
    'id' => 'php_webshell_gbl_marker',
    'severity' => 'critical',
    'category' => 'shell',
    'raw' => true,
    'p64' => 'KHRcLm1lXC9HQkxcYnxtb2RccytieVxzK0dCTFxifG5naW54XHMrXChhcGFjaGVccyt2XC5cZCtccytOZ2lueFwpKQ==',
    'd64' => 'TWFya2VyIG9mIGEga25vd24gd2ViIHNoZWxsIGZhbWlseSB3aXRoIGEgZmFrZSA0MDMgbG9naW4=',
  ),
  6 => 
  array (
    'id' => 'php_webshell_web_console',
    'severity' => 'critical',
    'category' => 'shell',
    'p64' => 'KD8taTpcJE5PX0xPR0lOKVxzKj1ccyoodHJ1ZXxmYWxzZSlccyo7',
    'd64' => 'QnJvd3NlciBzaGVsbCBjb25zb2xlIHdpdGggaXRzIGxvZ2luIHNldHRpbmdz',
  ),
);
