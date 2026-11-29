<?php
/**
 * Bundled malware signatures of the category upload (patterns and descriptions base64 encoded).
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
    'id' => 'php_upload_move_uploaded_file',
    'severity' => 'low',
    'category' => 'upload',
    'p64' => 'bW92ZV91cGxvYWRlZF9maWxlXHMqXCg=',
    'd64' => 'RmlsZSB1cGxvYWQgaGFuZGxpbmcgLSBjaGVjayBkZXN0aW5hdGlvbg==',
  ),
);
