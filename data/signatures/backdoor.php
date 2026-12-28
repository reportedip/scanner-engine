<?php
/**
 * Bundled malware signatures of the category backdoor (patterns and descriptions base64 encoded).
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
    'id' => 'php_backdoor_assert_eval',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'YXNzZXJ0XHMqXChccypbIiddXHMqZXZhbFxzKlwo',
    'd64' => 'QXNzZXJ0IHVzZWQgd2l0aCBldmFsIGZvciBjb2RlIGV4ZWN1dGlvbg==',
  ),
  1 => 
  array (
    'id' => 'php_backdoor_create_function',
    'severity' => 'high',
    'category' => 'backdoor',
    'p64' => 'Y3JlYXRlX2Z1bmN0aW9uXHMqXCg=',
    'd64' => 'RHluYW1pYyBmdW5jdGlvbiBjcmVhdGlvbiAoZGVwcmVjYXRlZCwgb2Z0ZW4gbWFsaWNpb3VzKQ==',
  ),
  2 => 
  array (
    'id' => 'php_backdoor_preg_replace_e',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'cHJlZ19yZXBsYWNlXHMqXChccyooPzonKD86XC9bXlxcXC8nXSorKD86XFwuW15cXFwvJ10qKykqK1wvfCNbXlxcIyddKisoPzpcXC5bXlxcIyddKispKisjfH5bXlxcfiddKisoPzpcXC5bXlxcfiddKispKit+KVthLXpdKmVbYS16XSonfCIoPzpcL1teXFxcLyJdKisoPzpcXC5bXlxcXC8iXSorKSorXC98I1teXFwjIl0qKyg/OlxcLlteXFwjIl0qKykqKyN8flteXFx+Il0qKyg/OlxcLlteXFx+Il0qKykqK34pKD86W2Etel0qZVthLXpdKiJ8W2ltc3h1YWRqXSplW2ltc3h1YWRqXSpbJHtdKXxbIiddKFtcLyN+XSlbXiInXG5dKlsiJ11ccypcLig/OlteLDsoKV18XChbXigpXSpcKSl7MSwyMDB9P1wuXHMqWyInXVteIidcLyN+XSpcMVtpbXN4dWFkal0qZVtpbXN4dWFkal0qWyInXSk=',
    'd64' => 'UHJlZ19yZXBsYWNlIHdpdGggL2UgbW9kaWZpZXIgKGRlcHJlY2F0ZWQgc2luY2UgUEhQIDUuNSwgY29kZSBleGVjdXRpb24p',
  ),
  3 => 
  array (
    'id' => 'php_backdoor_include_variable',
    'severity' => 'low',
    'category' => 'backdoor',
    'p64' => 'aW5jbHVkZVxzKlwoXHMqXCQ=',
    'd64' => 'RHluYW1pYyBpbmNsdWRlIHdpdGggdmFyaWFibGUgLSBwb3RlbnRpYWwgTEZJ',
  ),
  4 => 
  array (
    'id' => 'php_backdoor_require_variable',
    'severity' => 'low',
    'category' => 'backdoor',
    'p64' => 'cmVxdWlyZVxzKlwoXHMqXCQ=',
    'd64' => 'RHluYW1pYyByZXF1aXJlIHdpdGggdmFyaWFibGUgLSBwb3RlbnRpYWwgTEZJ',
  ),
  5 => 
  array (
    'id' => 'php_backdoor_eval_base64',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'XCRcdytccyo9XHMqYmFzZTY0X2RlY29kZVxzKlwoW14pXStcKVxzKjtccypldmFsXHMqXCg=',
    'd64' => 'QmFzZTY0IGRlY29kZSBmb2xsb3dlZCBieSBldmFs',
  ),
  6 => 
  array (
    'id' => 'php_webshell_filesman',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'KEZpbGVzTWFufEZpbGVzVG9vbHN8RmlsZXNtYW4p',
    'd64' => 'RmlsZSBtYW5hZ2VyIHdlYnNoZWxsIHNpZ25hdHVyZQ==',
  ),
  7 => 
  array (
    'id' => 'php_backdoor_array_map_assert',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'YXJyYXlfbWFwXHMqXChccypbIiddYXNzZXJ0WyInXQ==',
    'd64' => 'QXJyYXlfbWFwIHdpdGggYXNzZXJ0IGZvciBjb2RlIGV4ZWN1dGlvbg==',
  ),
  8 => 
  array (
    'id' => 'php_obfuscate_eval_post_nested',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'ZXZhbFwoXCRbYS16MC05X10rXChcJF9QT1NU',
    'd64' => 'RXZhbCB3aXRoIGZ1bmN0aW9uIGNhbGwgb24gUE9TVCBkYXRhIC0gc2Vjb25kIGxldmVsIG5lc3Rpbmc=',
  ),
  9 => 
  array (
    'id' => 'php_backdoor_array_element_call',
    'severity' => 'high',
    'category' => 'backdoor',
    'p64' => 'QFwkW2Etel1cW1xkK1xdXChcJFthLXpdXFtcZCtcXVwpOw==',
    'd64' => 'QXJyYXkgZWxlbWVudCB1c2VkIGFzIGZ1bmN0aW9uIHdpdGggcGFyYW1ldGVy',
  ),
  10 => 
  array (
    'id' => 'php_backdoor_eval_function_concat',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'ZXZhbFwoW0EtWmEtejAtOV17NSx9XChcKVxzKlwuXHMqJw==',
    'd64' => 'RXZhbCB3aXRoIGZ1bmN0aW9uIHJldHVybiBjb25jYXRlbmF0aW9u',
  ),
  11 => 
  array (
    'id' => 'php_backdoor_eval_hex_param',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'ZXZhbFwoW0EtWmEtejAtOV17NSx9XChcIltBLVowLTldezE2LH0=',
    'd64' => 'RXZhbCB3aXRoIGhleCBzdHJpbmcgcGFyYW1ldGVy',
  ),
  12 => 
  array (
    'id' => 'php_backdoor_gzip_variable_call',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'XCRbYS16QS1aMC05XXs2LH1cKCdcXHg3OFxceDlDXFx4QURcXHg5MFxceDQxXFx4MEU=',
    'd64' => 'R3ppcCBtYWdpYyBieXRlcyBjYWxsZWQgYnkgdmFyaWFibGUgZnVuY3Rpb24=',
  ),
  13 => 
  array (
    'id' => 'php_backdoor_return_suppressed',
    'severity' => 'high',
    'category' => 'backdoor',
    'p64' => 'cmV0dXJuXHMqQFwkW2Etel17Mn1cZCtcW1xkK1xdXChcJFthLXpdezJ9XGQrXFtcZCtcXSw=',
    'd64' => 'UmV0dXJuIHdpdGggZXJyb3Igc3VwcHJlc3Npb24gYW5kIGFycmF5IGVsZW1lbnQgY2FsbA==',
  ),
  14 => 
  array (
    'id' => 'php_backdoor_htaccess_obfuscate',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'W2Etel17MX1cKFthLXpdezF9XChcJFthLXpdezJ9XC4nXC8uaHRhY2Nlc3MnXCk=',
    'd64' => 'T2JmdXNjYXRlZCBodGFjY2VzcyBmaWxlIG1hbmlwdWxhdGlvbg==',
  ),
  15 => 
  array (
    'id' => 'php_backdoor_escaped_include',
    'severity' => 'high',
    'category' => 'backdoor',
    'p64' => 'QGluY2x1ZGVccyoiLio/KFxceFswLTlhLWZdezIsfS4qPyl7Mix9Lio/Ijs=',
    'd64' => 'RXNjYXBlZCBpbmNsdWRlIHdpdGggZXJyb3IgaGlkaW5n',
  ),
  16 => 
  array (
    'id' => 'php_backdoor_create_function_empty',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'Y3JlYXRlX2Z1bmN0aW9uXHMqXChccypbJyJdezJ9',
    'd64' => 'Q3JlYXRlX2Z1bmN0aW9uIHdpdGggZW1wdHkgZmlyc3QgcGFyYW1ldGVyIC0gZGFuZ2Vyb3VzIHBhdHRlcm4=',
  ),
  17 => 
  array (
    'id' => 'php_backdoor_cookie_chain',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'KFwkW2Etel17Mix9PXVybGRlY29kZVwoXCRfQ09PS0lFXFsnW2Etel17Mix9J1xdXCk7KXszLH0=',
    'd64' => 'Q2hhaW5lZCBjb29raWUgZGVjb2RlIG9wZXJhdGlvbnMgLSBjb250cm9sIGZyb20gY29va2llcw==',
  ),
  18 => 
  array (
    'id' => 'php_backdoor_googlebot_file_get',
    'severity' => 'high',
    'category' => 'backdoor',
    'p64' => 'R29vZ2xlYm90WyciXT9ccypcKVwpe2VjaG9ccytmaWxlX2dldF9jb250ZW50cw==',
    'd64' => 'R29vZ2xlYm90IGNoZWNrIHdpdGggZmlsZV9nZXRfY29udGVudHMgLSBjbG9ha2luZyBiYWNrZG9vcg==',
  ),
  19 => 
  array (
    'id' => 'php_eval_base64_decode_direct',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'ZXZhbFxzKlwoXHMqYmFzZTY0X2RlY29kZVxzKlwo',
    'd64' => 'RGlyZWN0IGV2YWwgb2YgYmFzZTY0LWRlY29kZWQgaW5wdXQ=',
  ),
  20 => 
  array (
    'id' => 'php_backdoor_auto_login_admin',
    'severity' => 'high',
    'category' => 'backdoor',
    'p64' => 'aXNzZXRccypcKFxzKlwkXyhHRVR8UE9TVHxSRVFVRVNUfENPT0tJRSlccypcW1teXF1dezEsNjR9XF1ccypcKVxzKlwpXHMqXHsoPzpbXn0kXXxcJCg/OlteX118X1teR1BSQ10pKXswLDMwMH0/Z2V0X3VzZXJzXHMqXChccyooYXJyYXlccypcKHxcWylccypbJyJdcm9sZVsnIl1ccyo9PlxzKlsnIl1hZG1pbmlzdHJhdG9yWyciXVtefV17MCw2MDB9P3dwX3NldF9hdXRoX2Nvb2tpZVxzKlwo',
    'd64' => 'QmFyZSByZXF1ZXN0IHBhcmFtZXRlciBsb2dzIHRoZSBjYWxsZXIgaW4gYXMgdGhlIGZpcnN0IGFkbWluaXN0cmF0b3I=',
  ),
  21 => 
  array (
    'id' => 'php_backdoor_upload_client_name',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'XGIoY29weXxtb3ZlX3VwbG9hZGVkX2ZpbGUpXHMqXChccypcJF9GSUxFU1xzKlxbW15cXV17MSw0MH1cXVxzKlxbW15cXV17MSw0MH1cXVxzKixccypcJF9GSUxFU1xzKlxb',
    'd64' => 'VXBsb2FkZWQgZmlsZSBzdG9yZWQgdW5kZXIgdGhlIG5hbWUgdGhlIGNsaWVudCBzZW50',
  ),
  22 => 
  array (
    'id' => 'php_backdoor_seo_cloaking_bot_echo',
    'severity' => 'high',
    'category' => 'backdoor',
    'p64' => 'aWZccypcKChbXns7XXswLDIwMH1bXmEtens7XSk/KChnb29nbGV8YmluZ3x5YW5kZXh8ZHVja2R1Y2t8YmFpZHV8c2x1cnB8YWhyZWZzfHNlbXJ1c2h8YXBwbGV8ZmFjZSk/Ym90cz98Y3Jhd2xcdyp8c3BpZGVyKShbXmEtens7XVteeztdezAsMjAwfSk/XClccypce1xzKihpZlxzKlwoXHMqXCRcdytccyo9XHMqQD8oXHcqZmV0Y2hcdyp8XHcqY3VybFx3KnxmaWxlX2dldF9jb250ZW50c3x3cF9yZW1vdGVfXHcrfFx3KmdldF91cmxcdyopXHMqXChbXjt7XXsxLDIwMH1cKVxzKlwpXHMqXHs/XHMqZWNob1xzK1wkXHcrfGVjaG9ccytAPyhmaWxlX2dldF9jb250ZW50c3x3cF9yZW1vdGVfcmV0cmlldmVfYm9keSlccypcKFteO117MSwyMDB9XCkpXHMqO1xzKihleGl0fGRpZSlcYg==',
    'd64' => 'Q3Jhd2xlciBjaGVjayBzZXJ2ZXMgcmVtb3RlbHkgZmV0Y2hlZCBjb250ZW50IGFuZCBzdG9wcyAoU0VPIGNsb2FraW5nKQ==',
  ),
  23 => 
  array (
    'id' => 'php_backdoor_hex2bin_strrev_base64',
    'severity' => 'critical',
    'category' => 'backdoor',
    'p64' => 'aGV4MmJpblxzKlwoXHMqc3RycmV2XHMqXChccypiYXNlNjRfZGVjb2RlXHMqXCg=',
    'd64' => 'UGF5bG9hZCB1bnBhY2tlZCB0aHJvdWdoIGJhc2U2NCwgcmV2ZXJzYWwgYW5kIGhleCBkZWNvZGluZw==',
  ),
);
