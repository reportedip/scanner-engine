<?php
/**
 * Bundled malware signatures of the category obfuscation (patterns and descriptions base64 encoded).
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
    'id' => 'php_obfuscate_gzinflate',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'ZXZhbFxzKlwoXHMqZ3ppbmZsYXRlXHMqXCg=',
    'd64' => 'Q29tcHJlc3NlZCBjb2RlIGV4ZWN1dGlvbiB3aXRoIGd6aW5mbGF0ZQ==',
  ),
  1 => 
  array (
    'id' => 'php_obfuscate_str_rot13',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'ZXZhbFxzKlwoXHMqc3RyX3JvdDEzXHMqXCg=',
    'd64' => 'Uk9UMTMgb2JmdXNjYXRlZCBjb2RlIGV4ZWN1dGlvbg==',
  ),
  2 => 
  array (
    'id' => 'php_obfuscate_gzuncompress',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'ZXZhbFxzKlwoXHMqZ3p1bmNvbXByZXNzXHMqXCg=',
    'd64' => 'Q29tcHJlc3NlZCBjb2RlIGV4ZWN1dGlvbiB3aXRoIGd6dW5jb21wcmVzcw==',
  ),
  3 => 
  array (
    'id' => 'php_obfuscate_chr_concat',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'KD86Y2hyXHMqXChccypcZCtccypcKVxzKlwuXHMqKXsyfWNoclxzKlwoXHMqXGQrXHMqXCk=',
    'd64' => 'U3RyaW5nIG9iZnVzY2F0aW9uIHVzaW5nIGNocigpIGNvbmNhdGVuYXRpb24=',
  ),
  4 => 
  array (
    'id' => 'php_backdoor_base64_decode_concat',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'YmFzZTY0X2RlY29kZVxzKlwoXHMqWyInXVtBLVphLXowLTkrXC89XXsxMDAsfQ==',
    'd64' => 'TGFyZ2UgYmFzZTY0IGVuY29kZWQgc3RyaW5nIC0gcG90ZW50aWFsIGhpZGRlbiBjb2Rl',
  ),
  5 => 
  array (
    'id' => 'php_obfuscate_eval_comment',
    'severity' => 'critical',
    'category' => 'obfuscation',
    'p64' => 'ZXZhbFwvXCpbYS16MC05XStcKlwv',
    'd64' => 'RXZhbCB3aXRoIGNvbW1lbnQgb2JmdXNjYXRpb24=',
  ),
  6 => 
  array (
    'id' => 'php_obfuscate_eval_complex_call',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'ZXZhbFwoW2EtejAtOV17NCx9XChcJFthLXowLTldezQsfSxccypcJFswLTlhLXpdezQsfVwpXCk7',
    'd64' => 'RXZhbCB3aXRoIGNvbXBsZXggbmVzdGVkIGZ1bmN0aW9uIGNhbGw=',
  ),
  7 => 
  array (
    'id' => 'php_obfuscate_chr_xor',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'KGNoclwoXGQrXF5cZCtcKVwuKXs0LH0=',
    'd64' => 'Q2hyKCkgd2l0aCBYT1Igb2JmdXNjYXRpb24gLSBoaWRlcyBmdW5jdGlvbiBuYW1lcw==',
  ),
  8 => 
  array (
    'id' => 'php_obfuscate_chr_variable_call',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'KFwkX1thLXowLTldezIsfVwoXGQrXClcLil7NCx9',
    'd64' => 'VmFyaWFibGUgZnVuY3Rpb24gY2FsbCB3aXRoIG51bWVyaWMgcGFyYW1ldGVycyAtIGNocigpIHZhcmlhbnQ=',
  ),
  9 => 
  array (
    'id' => 'php_obfuscate_array_access_concat',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'KFwkW2EtejAtOV17Myx9XFtcZCtcXVwuKXs0LH0=',
    'd64' => 'QXJyYXkgYWNjZXNzIGNvbmNhdGVuYXRpb24gZm9yIHN0cmluZyBidWlsZGluZw==',
  ),
  10 => 
  array (
    'id' => 'php_obfuscate_chr_empty_concat',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'Y2hyXChcZCtcKVwuIiJcLiIiXC4iIlwuIiJcLiIi',
    'd64' => 'Q2hyKCkgd2l0aCBlbXB0eSBzdHJpbmcgY29uY2F0ZW5hdGlvbiBvYmZ1c2NhdGlvbg==',
  ),
  11 => 
  array (
    'id' => 'php_obfuscate_octal_escape',
    'severity' => 'critical',
    'category' => 'obfuscation',
    'p64' => 'KFxcWzAtOV17M30pezYsfQ==',
    'd64' => 'T2N0YWwgZXNjYXBlIHNlcXVlbmNlcyAtIGVzY2FwZWQgY29tbWFuZHMgbGlrZSBldmFsKGJhc2U2NF9kZWNvZGUo',
  ),
  12 => 
  array (
    'id' => 'php_obfuscate_eval_base64_nested',
    'severity' => 'critical',
    'category' => 'obfuscation',
    'p64' => 'ZXZhbFwoW2EtejAtOV9dK1woYmFzZTY0X2RlY29kZVwo',
    'd64' => 'TmVzdGVkIGZ1bmN0aW9uIGNhbGwgd2l0aCBiYXNlNjRfZGVjb2RlIGFuZCBldmFs',
  ),
  13 => 
  array (
    'id' => 'php_obfuscate_variable_chain',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'XCRbYS16XXszLH09XCRbYS16XXszLH1cKCIiLFwkW2Etel17Myx9XCk7XCRbYS16XXszLH1cKFwpOw==',
    'd64' => 'VmFyaWFibGUgZnVuY3Rpb24gY2hhaW4gZXhlY3V0aW9u',
  ),
  14 => 
  array (
    'id' => 'php_obfuscate_eval_in_block',
    'severity' => 'critical',
    'category' => 'obfuscation',
    'p64' => 'XHtccypldmFsXHMqXChccypcJA==',
    'd64' => 'RXZhbCB3aXRoIHZhcmlhYmxlIGluIGNvZGUgYmxvY2s=',
  ),
  15 => 
  array (
    'id' => 'php_obfuscate_eval_trim_base64',
    'severity' => 'critical',
    'category' => 'obfuscation',
    'p64' => 'ZVZhTFwoXHMqdHJpbVwoXHMqYmFTZTY0X2RlQ29EZVwo',
    'd64' => 'Q2FzZS1vYmZ1c2NhdGVkIGV2YWwgd2l0aCB0cmltIGFuZCBiYXNlNjRfZGVjb2Rl',
  ),
  16 => 
  array (
    'id' => 'php_obfuscate_exec_escaped',
    'severity' => 'critical',
    'category' => 'obfuscation',
    'p64' => 'ZXhlY1woIihcXFswLTlhLWZ4XXsyLDN9KXszLH0=',
    'd64' => 'RXhlYyB3aXRoIGVzY2FwZWQgY2hhcmFjdGVycw==',
  ),
  17 => 
  array (
    'id' => 'php_obfuscate_chr_underscore',
    'severity' => 'medium',
    'category' => 'obfuscation',
    'p64' => 'Y2hyXHMqXChccypbJyJdP1xzKig/Ojk1fDB4NWYpXHMqWyciXT9ccypcKQ==',
    'd64' => 'Q2hyKCkgZW5jb2RpbmcgdW5kZXJzY29yZSBjaGFyYWN0ZXIgKDk1IG9yIDB4NWYpIC0gb2Z0ZW4gdXNlZCBpbiBmdW5jdGlvbiBuYW1lcw==',
  ),
  18 => 
  array (
    'id' => 'php_obfuscate_hex_path',
    'severity' => 'medium',
    'category' => 'obfuscation',
    'p64' => 'KFxceFswLTlhYmNkZWZdezJ9W2EtejAtOS5cLVwvXXsxLDR9KXs0LH0=',
    'd64' => 'SGV4LWVuY29kZWQgcGF0aCBjaGFyYWN0ZXJzIGZvciBvYmZ1c2NhdGlvbg==',
  ),
  19 => 
  array (
    'id' => 'php_obfuscate_infection_marker',
    'severity' => 'medium',
    'category' => 'obfuscation',
    'p64' => 'XC9cKlthLXowLTldezV9XCpcLw==',
    'd64' => 'SW5mZWN0aW9uIG1hcmtlciBjb21tZW50IC0gbWFsd2FyZSB0cmFja3MgaW5mZWN0ZWQgZmlsZXM=',
  ),
  20 => 
  array (
    'id' => 'php_obfuscate_xor_math',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'JVwoXGQrXC1cZCtcK1xkK1wpPT1cKFwtXGQrXCtcZCtcK1xkK1wp',
    'd64' => 'WE9SIHdpdGggY3VzdG9tIG1hdGggb2JmdXNjYXRpb24=',
  ),
  21 => 
  array (
    'id' => 'php_obfuscate_xor_math_variable',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'XChcJFthLXpBLVowLTldKyVcZD09XChcZCtcLVxkK1wrXGQrXCk=',
    'd64' => 'VmFyaWFibGUgWE9SIHdpdGggbWF0aCBvYmZ1c2NhdGlvbg==',
  ),
  22 => 
  array (
    'id' => 'php_obfuscate_string_chr_concat',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'KCJbYS16MC05XSsiXC5jaHJcKFxkK1wpXC4pezMsfQ==',
    'd64' => 'U3RyaW5nIGNvbmNhdGVuYXRlZCB3aXRoIGNocigpIGF0IGxlYXN0IDMgdGltZXM=',
  ),
  23 => 
  array (
    'id' => 'php_obfuscate_nested_variable_function',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'KFwkW2EtejAtOV9dK1woXCRbYS16MC05X10rXCgpezMsfQ==',
    'd64' => 'TXVsdGlwbGUgbmVzdGVkIHZhcmlhYmxlIGZ1bmN0aW9uIGNhbGxzICgzKykgLSBsaWtlbHkgb2JmdXNjYXRpb24=',
  ),
  24 => 
  array (
    'id' => 'php_obfuscate_globals_escaped',
    'severity' => 'critical',
    'category' => 'obfuscation',
    'p64' => 'XCRHTE9CQUxTO1wkXHsiXFx4',
    'd64' => 'R0xPQkFMUyB3aXRoIGhleC1lc2NhcGVkIHZhcmlhYmxlIGluamVjdGlvbg==',
  ),
  25 => 
  array (
    'id' => 'php_obfuscate_array_concat_capitals',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'KFwkW0EtWl0rXHtcZCtcfVwuKXszLH0=',
    'd64' => 'Q2FwaXRhbCB2YXJpYWJsZSBhcnJheSBjb25jYXRlbmF0aW9uIGZvciBvYmZ1c2NhdGlvbg==',
  ),
  26 => 
  array (
    'id' => 'php_obfuscate_request_comment',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'XCRfUkVRVUVTVFxzKlwvXCpbQS1aYS16XStcKlwvXFs=',
    'd64' => 'UkVRVUVTVCBzdXBlcmdsb2JhbCB3aXRoIGNvbW1lbnQgb2JmdXNjYXRpb24=',
  ),
  27 => 
  array (
    'id' => 'php_backdoor_function_numeric',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'ZnVuY3Rpb25ccytfWzAtOV17OCx9XCg=',
    'd64' => 'RnVuY3Rpb24gd2l0aCB1bmRlcnNjb3JlIGFuZCBtYW55IG51bWJlcnMgLSBvYmZ1c2NhdGlvbg==',
  ),
  28 => 
  array (
    'id' => 'php_backdoor_ooo_pattern',
    'severity' => 'high',
    'category' => 'obfuscation',
    'p64' => 'KFwkT09PX09fMDAwX1x7XGQrXH1cLil7Myx9',
    'd64' => 'Q29tbW9uIG9iZnVzY2F0aW9uIHBhdHRlcm4gd2l0aCBPT09fT18wMDAgdmFyaWFibGU=',
  ),
  29 => 
  array (
    'id' => 'php_suspicious_long_base64',
    'severity' => 'medium',
    'category' => 'obfuscation',
    'p64' => 'WyciXVtBLVphLXowLTkrXC9dezI2MCx9PXswLDN9WyciXQ==',
    'd64' => 'VmVyeSBsb25nIGJhc2U2NCBzdHJpbmcgaW4gcXVvdGVzICg+MjYwIGNoYXJzKSAtIHBvdGVudGlhbCBoaWRkZW4gY29kZQ==',
  ),
  30 => 
  array (
    'id' => 'php_suspicious_long_line',
    'severity' => 'medium',
    'category' => 'obfuscation',
    'p64' => 'Xi4qPFw/cGhwLnsxMTAwLH1cPz4uKiQ=',
    'd64' => 'RXh0cmVtZWx5IGxvbmcgc2luZ2xlIGxpbmUgb2YgUEhQIGNvZGUgKD4xMTAwIGNoYXJzKQ==',
  ),
  31 => 
  array (
    'id' => 'long_line_obfuscation_high_risk',
    'category' => 'obfuscation',
    'severity' => 'high',
    'p64' => 'Xi57MTAwMDAsfQ==',
    'd64' => 'RXh0cmVtZWx5IGxvbmcgbGluZSAoPjEwMDAwIGNoYXJzKSBkZXRlY3RlZCAtIGhpZ2ggcmlzayBvYmZ1c2NhdGlvbg==',
  ),
  32 => 
  array (
    'id' => 'php_obfuscate_eval_escaped_string',
    'severity' => 'critical',
    'category' => 'obfuscation',
    'p64' => 'XGIoPzpldmFsfGFzc2VydClccypcKFxzKig/OkBccyopPyIoPzpbXiJcXF0qK1xcKD86eFswLTlhLWZdezJ9fFswLTddezIsM30pKXs0fQ==',
    'd64' => 'RXZhbCBvZiBhIHN0cmluZyB3cml0dGVuIGFzIGVzY2FwZSBzZXF1ZW5jZXM=',
  ),
  33 => 
  array (
    'id' => 'php_obfuscate_eval_dynamic_result',
    'severity' => 'critical',
    'category' => 'obfuscation',
    'p64' => 'XGIoPzpldmFsfGFzc2VydClccypcKFxzKig/OkBccyopP1wkXHcrXHMqXCg=',
    'd64' => 'RXZhbCBvZiB0aGUgcmVzdWx0IG9mIGEgZnVuY3Rpb24gd2hvc2UgbmFtZSBpcyBpbiBhIHZhcmlhYmxl',
  ),
);
