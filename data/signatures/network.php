<?php
/**
 * Bundled malware signatures of the category network (patterns and descriptions base64 encoded).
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
    'id' => 'php_network_fsockopen',
    'severity' => 'low',
    'category' => 'network',
    'p64' => 'ZnNvY2tvcGVuXHMqXCg=',
    'd64' => 'TmV0d29yayBzb2NrZXQgY29ubmVjdGlvbg==',
  ),
  1 => 
  array (
    'id' => 'php_network_pfsockopen',
    'severity' => 'low',
    'category' => 'network',
    'p64' => 'cGZzb2Nrb3BlblxzKlwo',
    'd64' => 'UGVyc2lzdGVudCBuZXR3b3JrIHNvY2tldCBjb25uZWN0aW9u',
  ),
  2 => 
  array (
    'id' => 'php_network_curl_exec',
    'severity' => 'low',
    'category' => 'network',
    'p64' => 'Y3VybF9leGVjXHMqXCg=',
    'd64' => 'Q1VSTCBleGVjdXRpb24gLSBwb3RlbnRpYWwgcmVtb3RlIGNvbW11bmljYXRpb24=',
  ),
  3 => 
  array (
    'id' => 'php_network_file_get_contents_url',
    'severity' => 'low',
    'category' => 'network',
    'p64' => 'ZmlsZV9nZXRfY29udGVudHNccypcKFxzKlsiJ11odHRwcz86XC9cLw==',
    'd64' => 'UmVtb3RlIGZpbGUgcmV0cmlldmFs',
  ),
);
