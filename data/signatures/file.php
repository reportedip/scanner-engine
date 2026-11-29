<?php
/**
 * Bundled malware signatures of the category file (patterns and descriptions base64 encoded).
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
    'id' => 'php_file_put_contents',
    'severity' => 'low',
    'category' => 'file',
    'p64' => 'ZmlsZV9wdXRfY29udGVudHNccypcKA==',
    'd64' => 'RmlsZSB3cml0ZSBvcGVyYXRpb24gKGNoZWNrIGRlc3RpbmF0aW9uIHBhdGgp',
  ),
  1 => 
  array (
    'id' => 'php_file_fwrite',
    'severity' => 'low',
    'category' => 'file',
    'p64' => 'ZndyaXRlXHMqXCg=',
    'd64' => 'RGlyZWN0IGZpbGUgd3JpdGUgb3BlcmF0aW9uIChjaGVjayBjb250ZXh0KQ==',
  ),
);
