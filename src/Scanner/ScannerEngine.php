<?php
/**
 * Core file scanner of the malware scanner.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Scanner
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

namespace ReportedIP\Scanner\Engine\Scanner;

use ReportedIP\Scanner\Engine\Runtime;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Performs file scanning and malware detection.
 *
 * Core scanning functionality for detecting malware patterns in PHP files: file system traversal, signature matching and
 * threat analysis.
 *
 * The public API keeps the snake_case method names of the legacy class, so a class alias shim in the host stays backward
 * compatible.
 */
class ScannerEngine {

	/**
	 * @var \ReportedIP\Scanner\Engine\Signatures\SignatureDatabase Signature database instance
	 */
	private $signature_db;

	/**
	 * @var \ReportedIP\Scanner\Engine\Whitelist\WhitelistManager|null Whitelist manager instance
	 */
	private $whitelist_manager;

	/**
	 * @var string Path to scan data directory
	 */
	private $scan_dir;

	/**
	 * Constructor
	 *
	 * @param \ReportedIP\Scanner\Engine\Signatures\SignatureDatabase $signature_db Signature database instance
	 * @param \ReportedIP\Scanner\Engine\Whitelist\WhitelistManager|null $whitelist_manager Whitelist manager instance
	 */
	public function __construct( $signature_db, $whitelist_manager = null ) {
		$this->signature_db      = $signature_db;
		$this->whitelist_manager = $whitelist_manager;
		$this->scan_dir          = \ReportedIP\Scanner\Engine\Storage\StoragePaths::baseDir() . '/scans/';
	}

	/**
	 * @var bool Whether the scan directory was checked and the migration ran (lazy flag).
	 */
	private $storage_ready = false;

	/**
	 * Prepares the scan storage when needed.
	 *
	 * The directory is created only on the first read or write access; the legacy data migration runs exactly once thanks to
	 * an option flag.
	 */
	private function ensure_scan_storage() {
		if ( $this->storage_ready ) {
			return;
		}
		$this->storage_ready = true;

		$this->ensure_scan_directory();

		$migrated_option = Runtime::host()->optionName( 'scans_migrated' );
		if ( ! get_option( $migrated_option ) ) {
			\ReportedIP\Scanner\Engine\Storage\LegacyJsonMigrator::migrateDirectory( $this->scan_dir );
			update_option( $migrated_option, true, false );
		}
	}

	/**
	 * Ensure scan directory exists with proper protection
	 */
	private function ensure_scan_directory() {
		$base_dir = \ReportedIP\Scanner\Engine\Storage\StoragePaths::baseDir() . '/';

		if ( ! file_exists( $base_dir ) ) {
			wp_mkdir_p( $base_dir );
		}
		\ReportedIP\Scanner\Engine\Storage\DirectoryGuard::protect( $base_dir );

		if ( ! file_exists( $this->scan_dir ) ) {
			wp_mkdir_p( $this->scan_dir );
		}
		\ReportedIP\Scanner\Engine\Storage\DirectoryGuard::protect( $this->scan_dir );

		\ReportedIP\Scanner\Engine\Storage\LegacyJsonMigrator::runOnce();
	}

	/**
	 * Persist a complete scan result (files + latest meta + cleanup + transient)
	 *
	 * Public persistence entry point, so that the ScanController (chunk scanning) uses exactly the same storage mechanisms
	 * as the single pass: scans/<scan_id>.json plus latest_scan.json plus cleanup (keeps 10) plus transient last_scan (7
	 * days).
	 *
	 * @param array<string, mixed> $scan_result Scan result in frozen widget contract shape
	 * @return void
	 */
	public function persist_scan_result( $scan_result ) {
		$this->save_scan_to_file( $scan_result );
		$this->save_latest_scan_meta( $scan_result );
		$this->cleanup_old_scans();

		/** New transient name; the files stay the source of truth, the transient is only a fast fallback. */
		set_transient( Runtime::host()->optionName( 'last_scan' ), $scan_result, DAY_IN_SECONDS * 7 );
	}

	/**
	 * Scan a single file for malware
	 *
	 * @param string $file_path File path to scan
	 * @param array $options Scan options
	 * @return array File scan result
	 */
	public function scan_single_file( $file_path, $options = array() ) {
		$matches = array();

		$hash              = md5_file( $file_path );
		$hash_verification = $this->verify_file_hash( $file_path, $hash );

		/**
		 * Feed tier: confirmed malware hashes from the verdict feed produce a critical finding at once, without a verification
		 * roundtrip and without the whitelist short circuit (the file is NEVER whitelisted).
		 */
		$feed_confirmed_malware = false;
		if ( $this->whitelist_manager && is_string( $hash ) && $this->whitelist_manager->is_known_malware_hash( $hash ) ) {
			$feed_confirmed_malware = true;

			/**
			 * Pass the customer facing plain text from the verdict feed (written by the review server) through to the report; fall
			 * back to the generic note when no customer text was delivered.
			 */
			$malware_info = $this->whitelist_manager->get_feed_malware_info( $hash );
			$matches[]    = \ReportedIP\Scanner\Engine\Findings\FindingShape::feedMalwareMatch(
				(string) ( $malware_info['customer_note'] ?? '' ),
				(string) ( $malware_info['source'] ?? '' )
			);
		}

		/**
		 * Hash verified short circuit: a file verified by a wp.org checksum (core or plugin) skips the signature,
		 * obfuscation and uploads checks entirely and can never be flagged. Exception: the feed malware check above runs BEFORE
		 * and always wins.
		 */
		if ( ! $feed_confirmed_malware && $hash_verification['verified'] ) {
			return array(
				'file'          => $this->get_relative_path( $file_path ),
				'size'          => filesize( $file_path ),
				'modified'      => date( 'Y-m-d H:i:s', filemtime( $file_path ) ),
				'matches'       => array(),
				'hash'          => $hash,
				'hash_verified' => true,
				'hash_source'   => $hash_verification['source'],
			);
		}

		if ( ! $feed_confirmed_malware && $this->whitelist_manager && $this->whitelist_manager->is_whitelisted( $file_path ) ) {
			return array(
				'file'          => $this->get_relative_path( $file_path ),
				'size'          => filesize( $file_path ),
				'modified'      => date( 'Y-m-d H:i:s', filemtime( $file_path ) ),
				'matches'       => array(),
				'hash'          => $hash,
				'hash_verified' => $hash_verification['verified'],
				'hash_source'   => $hash_verification['source'],
				'whitelisted'   => true,
			);
		}

		$content = @file_get_contents( $file_path );
		if ( $content === false ) {
			return array(
				'file'     => $this->get_relative_path( $file_path ),
				'size'     => 0,
				'modified' => '',
				/** Keep the feed malware match even when the content is unreadable. */
				'matches'  => $matches,
				'hash'     => '',
			);
		}

		$content           = self::without_docker_config_eval( $file_path, $content );
		$signature_matches = $this->check_signatures( $content, $file_path, $options );
		$matches           = array_merge( $matches, $signature_matches );

		/**
		 * Generated templates (Twig cache) carry long HTML and CSS lines: neither the obfuscation nor the location heuristic
		 * applies, signatures still run above.
		 */
		$generated = self::is_generated_upload_file( $file_path, $content );

		if ( ! $generated ) {
			$matches = array_merge( $matches, $this->check_obfuscation( $content, $file_path ) );
		}

		if ( ! $generated && $this->is_php_in_uploads( $file_path ) ) {
			$matches[] = array(
				'type'        => 'php_in_uploads',
				'severity'    => 'medium',
				/** First risky spot instead of the file start: the AI excerpt begins there. */
				'line'        => self::first_risky_line( $content ),
				'context'     => 'PHP file found in uploads directory',
				'description' => 'PHP file in uploads - Check manually if not a known plugin file',
			);
		}

		$matches = array_merge( $matches, $this->check_stealth_location( $content, $file_path ) );

		$file_stat = @stat( $file_path );

		/**
		 * Severity adjustment: caps for signature only hits in verified slugs and obfuscation only hits, escalation for several
		 * independent categories.
		 */
		$matches = $this->adjust_match_severities( $matches, $file_path, $hash_verification );

		return array(
			'file'          => $this->get_relative_path( $file_path ),
			'size'          => filesize( $file_path ),
			'modified'      => $file_stat ? date( 'Y-m-d H:i:s', $file_stat['mtime'] ) : '',
			'matches'       => $matches,
			'hash'          => $hash,
			'hash_verified' => $hash_verification['verified'],
			'hash_source'   => $hash_verification['source'],
		);
	}

	/**
	 * Match types of the obfuscation heuristic (check_obfuscation).
	 *
	 * @var array<int, string>
	 */
	private const OBFUSCATION_MATCH_TYPES = array( 'long_line_obfuscation', 'binary_string' );

	/**
	 * Location heuristics: the place or shape of the file is suspicious, not its code. Like php_in_uploads they count as a
	 * category of their own and thereby confirm a signature hit.
	 *
	 * @var array<int, string>
	 */
	private const LOCATION_MATCH_TYPES = array( 'php_in_uploads', 'stealth_marker_file', 'timestamp_folder', 'wp_config_in_extension' );

	/**
	 * Severity ranking for caps and escalation.
	 *
	 * @var array<string, int>
	 */
	private const SEVERITY_RANKS = array(
		'low'      => 1,
		'medium'   => 2,
		'high'     => 3,
		'critical' => 4,
	);

	/**
	 * Applies the false positive severity rules to the matches of a file:
	 *
	 * 1. If the checksum set of its plugin or theme lists exactly this path but the hash differs (locally modified) AND only
	 *    signature matches of no strong category exist => cap every match severity at 'medium'. A file the set does not list
	 *    keeps its severity.
	 * 2. Obfuscation heuristic matches (long_line_obfuscation,
	 *    binary_string) without a signature match => cap at 'low', also in combination with the uploads location.
	 *    Heuristics do not confirm each other.
	 * 2b. A single high signature of the category obfuscation (no backdoor or shell in its id) and no further match in the
	 *    file => cap at 'medium', unless the checksum set of its package does not list the path.
	 * 3. Signature match plus at least one further independent category
	 *    (obfuscation, uploads location) => every match severity one level up (low->medium->high->critical, critical
	 *    stays). Pure heuristic combinations no longer escalate.
	 *
	 * feed_confirmed_malware always stays critical and counts for no category.
	 *
	 * @param array<int, array<string, mixed>> $matches           Matches found.
	 * @param string                           $file_path         Absolute file path.
	 * @param array{verified: bool, source: string} $hash_verification Result of the hash verification.
	 * @return array<int, array<string, mixed>> Matches with adjusted severities.
	 */
	private function adjust_match_severities( $matches, $file_path, $hash_verification ) {
		if ( empty( $matches ) ) {
			return $matches;
		}

		$categories = array();
		foreach ( $matches as $match ) {
			$type = isset( $match['type'] ) ? $match['type'] : '';
			if ( $type === 'feed_confirmed_malware' ) {
				continue;
			}
			if ( in_array( $type, self::LOCATION_MATCH_TYPES, true ) ) {
				$categories['location'] = true;
			} elseif ( in_array( $type, self::OBFUSCATION_MATCH_TYPES, true ) ) {
				$categories['obfuscation'] = true;
			} else {
				$categories['signature'] = true;
			}
		}

		if ( isset( $categories['signature'] ) && count( $categories ) >= 2 ) {
			/**
			 * Rule 3: a signature match is confirmed by an independent category, so every severity goes one level up (feed matches
			 * are already critical). Pure heuristic combinations (obfuscation plus uploads) deliberately do not escalate: heuristics
			 * do not confirm each other.
			 */
			foreach ( $matches as $index => $match ) {
				if ( isset( $match['type'] ) && $match['type'] === 'feed_confirmed_malware' ) {
					continue;
				}
				$matches[ $index ]['severity'] = $this->raise_severity(
					isset( $match['severity'] ) ? (string) $match['severity'] : 'medium'
				);
			}

			return $matches;
		}

		if ( isset( $categories['obfuscation'] ) && ! isset( $categories['signature'] ) ) {
			/**
			 * Rule 2: an obfuscation heuristic without a signature match is no strong signal, so the obfuscation matches are capped
			 * at 'low'. An accompanying php_in_uploads match keeps its severity.
			 */
			foreach ( $matches as $index => $match ) {
				$type = isset( $match['type'] ) ? $match['type'] : '';
				if ( in_array( $type, self::OBFUSCATION_MATCH_TYPES, true ) ) {
					$capped            = $this->cap_match_severities( array( $match ), 'low' );
					$matches[ $index ] = $capped[0];
				}
			}

			return $matches;
		}

		if (
			count( $matches ) === 1
			&& ( $matches[0]['category'] ?? '' ) === 'obfuscation'
			&& ( $matches[0]['severity'] ?? '' ) === 'high'
			&& preg_match( '/backdoor|shell/i', (string) ( $matches[0]['type'] ?? '' ) ) !== 1
			&& $this->is_original_or_unlisted_package_file( $file_path )
		) {
			/**
			 * Rule 2b: a single high obfuscation signature (string building with chr() or array lookups) with no further hit in
			 * the file is no proof on its own; PDF libraries and regex code look the same. Cap at 'medium'. Critical obfuscation
			 * (eval in the pattern), shell and backdoor signatures (by category or by an id that names them), feed hashes and a
			 * file the checksum set of its package does not list (dropped into the folder) are untouched.
			 */
			return $this->cap_match_severities( $matches, 'medium' );
		}

		if (
			isset( $categories['signature'] )
			&& count( $categories ) === 1
			&& ! $hash_verification['verified']
			&& $this->whitelist_manager
			&& method_exists( $this->whitelist_manager, 'has_checksums_for_path' )
			&& $this->whitelist_manager->has_checksums_for_path( $file_path )
			&& method_exists( $this->whitelist_manager, 'is_known_package_path' )
			&& $this->whitelist_manager->is_known_package_path( $file_path )
			&& ! self::has_strong_match( $matches )
		) {
			/**
			 * Rule 1: the set of the package lists exactly this path and only its hash differs, so a local modification is more
			 * likely than malware: cap at 'medium'. A file the set does not list (dropped into the folder) and a hit of a strong
			 * category keep their severity.
			 */
			return $this->cap_match_severities( $matches, 'medium' );
		}

		return $matches;
	}

	/**
	 * Whether Rule 2b may cap a file: its package has no checksum set at hand, or the set lists exactly this path.
	 *
	 * @param string $file_path Absolute file path.
	 * @return bool
	 */
	private function is_original_or_unlisted_package_file( $file_path ) {
		if ( ! $this->whitelist_manager || ! method_exists( $this->whitelist_manager, 'has_checksums_for_path' ) || ! $this->whitelist_manager->has_checksums_for_path( $file_path ) ) {
			return true;
		}

		return method_exists( $this->whitelist_manager, 'is_known_package_path' ) && $this->whitelist_manager->is_known_package_path( $file_path );
	}

	/**
	 * Signature categories that are never capped by Rule 1: code that runs what an attacker sends.
	 *
	 * @var array<int, string>
	 */
	private const STRONG_CATEGORIES = array( 'backdoor', 'shell' );

	/**
	 * Whether a match is a feed hash, the scan_aborted marker or a signature of a strong category.
	 *
	 * @param array<int, array<string, mixed>> $matches Matches.
	 * @return bool
	 */
	private static function has_strong_match( array $matches ): bool {
		foreach ( $matches as $match ) {
			if ( in_array( $match['type'] ?? '', array( 'feed_confirmed_malware', 'scan_aborted' ), true ) || in_array( $match['category'] ?? '', self::STRONG_CATEGORIES, true ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Caps the severity of all non-feed matches at a maximum value.
	 *
	 * @param array<int, array<string, mixed>> $matches Matches
	 * @param string                           $cap     Highest allowed severity.
	 * @return array<int, array<string, mixed>> Matches with capped severities.
	 */
	private function cap_match_severities( $matches, $cap ) {
		$cap_rank = self::SEVERITY_RANKS[ $cap ];

		foreach ( $matches as $index => $match ) {
			if ( isset( $match['type'] ) && $match['type'] === 'feed_confirmed_malware' ) {
				continue;
			}

			$severity = isset( $match['severity'] ) ? (string) $match['severity'] : 'medium';
			$rank     = isset( self::SEVERITY_RANKS[ $severity ] ) ? self::SEVERITY_RANKS[ $severity ] : 2;

			if ( $rank > $cap_rank ) {
				$matches[ $index ]['severity'] = $cap;
			}
		}

		return $matches;
	}

	/**
	 * Raises a severity by exactly one level (critical stays critical).
	 *
	 * @param string $severity Starting severity.
	 * @return string Raised severity.
	 */
	private function raise_severity( $severity ) {
		switch ( $severity ) {
			case 'low':
				return 'medium';
			case 'medium':
				return 'high';
			case 'high':
				return 'critical';
			default:
				/** critical stays critical, unknown values stay unchanged. */
				return $severity;
		}
	}

	/**
	 * Check content against signature database
	 *
	 * @param string $content File content
	 * @param string $file_path File path
	 * @param array $options Scan options
	 * @return array Matches found
	 */
	public function check_signatures( $content, $file_path, $options ) {
		$matches = array();

		$sensitivity = isset( $options['sensitivity'] ) ? $options['sensitivity'] : 'standard';
		$signatures  = $this->signature_db->get_all_signatures();

		if ( $sensitivity === 'standard' ) {
			$signatures = $this->signature_db->get_signatures_by_min_severity( 'medium' );
		}

		foreach ( $signatures as $signature ) {
			if ( empty( $signature['pattern'] ) ) {
				continue;
			}

			$signature_id = isset( $signature['id'] ) ? $signature['id'] : 'unknown';
			$pattern      = '/' . $signature['pattern'] . '/i';

			/**
			 * Do not give up at the first hit: if it sits in a comment, the real code can follow further down. 'raw' signatures
			 * target string contents (encodings, shell markers) and apply everywhere. The first 25 hits are read one by one, the
			 * next search starting one byte after the start of the last hit, not after its end: a hit of a pattern spanning
			 * several lines that starts in a comment would otherwise swallow the real code behind it. No list of every hit is
			 * built (5 MB of a short pattern are a million hits and several hundred MB). The pattern whitelist loops over every
			 * pattern, so it is asked only after a hit; hits are rare.
			 */
			$matched = null;
			$offset  = 0;
			for ( $tries = 0; $tries < self::SIGNATURE_CANDIDATES && @preg_match( $pattern, $content, $hit, PREG_OFFSET_CAPTURE, $offset ) === 1; ++$tries ) {
				if ( $tries === 0 && $this->whitelist_manager && $this->whitelist_manager->is_feature_whitelisted( $file_path, $signature_id ) ) {
					break;
				}
				if ( ! empty( $signature['raw'] ) || ! $this->is_match_in_safe_context( $content, $hit[0][1], $signature_id ) ) {
					$matched = array( $hit[0] );
					break;
				}
				$offset = $hit[0][1] + 1;
			}
			if ( $matched !== null ) {
				$line_number = $this->get_line_number( $content, $matched[0][1] );

				if ( strpos( $signature_id, 'php_base64_keyword_' ) === 0 ) {
					$context_before = substr( $content, max( 0, $matched[0][1] - 200 ), 200 );
					if ( stripos( $context_before, 'base64_decode' ) === false && stripos( $context_before, 'base64_encode' ) === false ) {
						continue;
					}
				}

				if ( $signature_id === 'php_infection_marker' || $signature_id === 'php_infection_marker_comment' ) {
					$match_pos     = $matched[0][1];
					$content_len   = strlen( $content );
					$near_start    = ( $match_pos < 50 );
					$near_end      = ( $match_pos > $content_len - 50 );
					$near_php_tag  = false;
					$nearby_before = substr( $content, max( 0, $match_pos - 30 ), 30 );
					$nearby_after  = substr( $content, $match_pos, min( 50, $content_len - $match_pos ) );
					if ( stripos( $nearby_before, '?>' ) !== false || stripos( $nearby_after, '<?php' ) !== false || stripos( $nearby_before, '<?php' ) !== false ) {
						$near_php_tag = true;
					}

					if ( ! $near_start && ! $near_end && ! $near_php_tag ) {
						continue;
					}
				}

				$context   = $this->extract_context( $content, $line_number, 3 );
				$matches[] = array(
					'type'        => $signature_id,
					'severity'    => isset( $signature['severity'] ) ? $signature['severity'] : 'medium',
					'category'    => isset( $signature['category'] ) ? (string) $signature['category'] : '',
					'line'        => $line_number,
					'context'     => $context,
					'description' => isset( $signature['description'] ) ? $signature['description'] : 'Suspicious pattern detected',
				);
			}
		}

		return $matches;
	}

	/**
	 * Hits of one signature checked per file at most for a hit outside comments and strings.
	 */
	private const SIGNATURE_CANDIDATES = 25;

	/**
	 * Check if match is in a safe context (comment, string, etc.)
	 *
	 * The comment and string ranges of the file are computed once from its start: by the PHP tokenizer for files with a
	 * PHP open tag up to TOKENIZE_MAX_BYTES, by a small lexer for every other file.
	 *
	 * @param string $content File content
	 * @param int $offset Match offset
	 * @param string $signature_id Signature ID
	 * @return bool True if in safe context
	 */
	private function is_match_in_safe_context( $content, $offset, $signature_id ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- kept for the legacy signature
		if ( $this->safe_ranges === null || $this->safe_ranges['content'] !== $content ) {
			$ranges = strlen( $content ) <= self::TOKENIZE_MAX_BYTES ? self::safe_token_ranges( $content ) : null;

			$this->safe_ranges = array(
				'content' => $content,
				'ranges'  => $ranges ?? self::lexed_ranges( $content ),
			);
		}

		$ranges = $this->safe_ranges['ranges'];
		$low    = 0;
		$high   = intdiv( count( $ranges ), 2 ) - 1;
		while ( $low <= $high ) {
			$middle = ( $low + $high ) >> 1;
			if ( $offset < $ranges[ 2 * $middle ] ) {
				$high = $middle - 1;
			} elseif ( $offset >= $ranges[ 2 * $middle + 1 ] ) {
				$low = $middle + 1;
			} else {
				return true;
			}
		}

		return false;
	}

	/**
	 * Files up to this size are tokenized; the token array of a larger file would cost too much memory, so the lexer reads
	 * it instead. A file of short tokens costs up to about 250 bytes of token array per byte (PHP 7.4 and 8): at 128 KB
	 * that is about 32 MB, at the former 512 KB about 128 MB, enough to kill a chunk on a host with 128M.
	 */
	private const TOKENIZE_MAX_BYTES = 131072;

	/**
	 * Comment and string ranges of the file checked last, so all signatures share one pass per file.
	 *
	 * @var array{content: string, ranges: array<int, int>}|null
	 */
	private $safe_ranges = null;

	/**
	 * Byte ranges of the comments and string literals of a file from the PHP tokenizer, as start, end pairs in order.
	 *
	 * @param string $content File content.
	 * @return array<int, int>|null Null when the file has no PHP open tag.
	 */
	private static function safe_token_ranges( $content ) {
		return self::ranges_of_tokens( @token_get_all( $content ) );
	}

	/**
	 * Byte ranges of the comments and string literals in a token stream, see safe_token_ranges(). A comment that starts
	 * with `#[` is no safe range: PHP 7 tokenizes an attribute as a comment up to the line end, PHP 8 runs what follows.
	 *
	 * @param array<int, mixed> $tokens Tokens of token_get_all().
	 * @return array<int, int>|null Null when the stream has no PHP open tag.
	 */
	private static function ranges_of_tokens( array $tokens ) {
		$safe_types = array( T_CONSTANT_ENCAPSED_STRING, T_COMMENT, T_DOC_COMMENT, T_ENCAPSED_AND_WHITESPACE );
		$ranges     = array();
		$has_code   = false;
		$position   = 0;

		foreach ( $tokens as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			if ( is_array( $token ) ) {
				if ( $token[0] === T_OPEN_TAG || $token[0] === T_OPEN_TAG_WITH_ECHO ) {
					$has_code = true;
				} elseif ( in_array( $token[0], $safe_types, true ) && ! ( $token[0] === T_COMMENT && strncmp( $text, '#[', 2 ) === 0 ) ) {
					$ranges[] = $position;
					$ranges[] = $position + strlen( $text );
				}
			}
			$position += strlen( $text );
		}

		return $has_code ? $ranges : null;
	}

	/**
	 * Recorded ranges per file at most; beyond the cap the rest of the file counts as code, so a file made of empty
	 * strings cannot exhaust the memory of a chunk.
	 */
	private const MAX_LEXED_RANGES = 200000;

	/**
	 * A PHP open tag: <?php followed by white space or the end of the file, or <?=.
	 */
	private const OPEN_TAG = '/<\?(?:php(?=\s|$)|=)/i';

	/**
	 * Byte ranges of the comments, string literals and heredoc or nowdoc bodies of a file, read from its start without a
	 * token array.
	 *
	 * Outside PHP tags nothing is code and nothing is safe; a file without any open tag is read as code from the first
	 * byte. Quotes inside comments open no string and comment markers inside strings open no comment. Backtick strings
	 * are read like double quoted ones. The {$...} and ${...} parts of double quoted and backtick strings and of
	 * heredocs are code.
	 *
	 * @param string $content File content.
	 * @return array<int, int> Start, end pairs in order.
	 */
	private static function lexed_ranges( $content ) {
		$ranges = array();
		$length = strlen( $content );
		$at     = preg_match( self::OPEN_TAG, $content ) === 1 ? self::next_open_tag( $content, 0 ) : 0;

		while ( $at < $length ) {
			$at += strcspn( $content, "'\"`#/?<", $at );
			if ( $at >= $length || isset( $ranges[ 2 * self::MAX_LEXED_RANGES ] ) ) {
				break;
			}

			$char = $content[ $at ];
			$next = $content[ $at + 1 ] ?? '';

			if ( $char === '?' ) {
				$at = $next === '>' ? self::next_open_tag( $content, $at + 2 ) : $at + 1;
			} elseif ( $char === '<' ) {
				$at = self::lex_heredoc( $content, $at, $ranges );
			} elseif ( $char === '"' || $char === '`' ) {
				$at = self::lex_interpolated( $content, $at, $at + 1, $length, $char, $ranges );
			} elseif ( $char === "'" ) {
				$end = self::skip_quoted( $content, $at, $length );
				self::add_range( $ranges, $at, $end );
				$at = $end;
			} elseif ( $char === '/' && $next === '*' ) {
				$close = strpos( $content, '*/', $at + 2 );
				$end   = $close === false ? $length : $close + 2;
				self::add_range( $ranges, $at, $end );
				$at = $end;
			} elseif ( ( $char === '#' && $next !== '[' ) || ( $char === '/' && $next === '/' ) ) {
				$end = self::line_comment_end( $content, $at, $length );
				self::add_range( $ranges, $at, $end );
				$at = $end;
			} else {
				++$at;
			}
		}

		return $ranges;
	}

	/**
	 * Reads a heredoc or nowdoc that starts at a < in code, records its body and returns the position after it.
	 *
	 * The body runs to the first line that starts with the label (flexible syntax of PHP 7.3); a heredoc body keeps its
	 * {$...} and ${...} parts as code, and a label line inside such a part closes nothing. A nowdoc body is literal.
	 *
	 * @param string          $content File content.
	 * @param int             $at      Position of the <.
	 * @param array<int, int> $ranges  Ranges (by reference).
	 * @return int Position after the heredoc, or after the < when none starts here.
	 */
	private static function lex_heredoc( $content, $at, array &$ranges ) {
		$label = '[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*';
		if ( preg_match( '/\G<<<[ \t]*([\'"]?)(' . $label . ')\1(?:\r\n|\r|\n)/', $content, $opener, 0, $at ) !== 1 ) {
			return $at + 1;
		}

		$length = strlen( $content );
		$start  = $at + strlen( $opener[0] );
		$closer = '/(*ANYCRLF)^[ \t]*' . preg_quote( $opener[2], '/' ) . '(?![A-Za-z0-9_\x80-\xff])/m';
		if ( $opener[1] !== "'" ) {
			return self::lex_interpolated( $content, $start, $start, $length, '', $ranges, $closer );
		}

		$close = self::next_closer( $content, $closer, $start );
		self::add_range( $ranges, $start, $close[0] );

		return $close[1];
	}

	/**
	 * Start and end of the next line that starts with the closing label of a heredoc, the end of the file twice when
	 * there is none.
	 *
	 * @param string $content File content.
	 * @param string $closer  Pattern of the closing label line.
	 * @param int    $from    Position to search from.
	 * @return array{0: int, 1: int}
	 */
	private static function next_closer( $content, $closer, $from ) {
		if ( preg_match( $closer, $content, $close, PREG_OFFSET_CAPTURE, $from ) === 1 ) {
			return array( (int) $close[0][1], (int) $close[0][1] + strlen( $close[0][0] ) );
		}

		return array( strlen( $content ), strlen( $content ) );
	}

	/**
	 * Records the literal parts of a double quoted or backtick string or a heredoc body; {$...} and ${...} parts stay
	 * code.
	 *
	 * A heredoc body ends at the next closing label line found by one search; only when a {$...} part runs past that
	 * line (the label sits inside the part) is the next one searched. Once the range cap is reached nothing more is
	 * recorded and the rest of the file is code.
	 *
	 * @param string          $content File content.
	 * @param int             $start   Start of the first literal part (the opening quote of a string).
	 * @param int             $at      Position to read from.
	 * @param int             $end     Hard end (end of the file).
	 * @param string          $quote   Closing quote, '' for a heredoc body.
	 * @param array<int, int> $ranges  Ranges (by reference).
	 * @param string          $closer  Heredoc only: pattern of the closing label line.
	 * @return int Position after the closing quote or label, or $end.
	 */
	private static function lex_interpolated( $content, $start, $at, $end, $quote, array &$ranges, $closer = '' ) {
		$close = $closer === '' ? array( $end, $end ) : self::next_closer( $content, $closer, $at );

		while ( $at < $close[0] ) {
			if ( isset( $ranges[ 2 * self::MAX_LEXED_RANGES ] ) ) {
				return $end;
			}
			$at += strcspn( $content, $quote . '\\{$', $at, $close[0] - $at );
			if ( $at >= $close[0] ) {
				break;
			}

			$char = $content[ $at ];
			$next = $content[ $at + 1 ] ?? '';
			if ( $char === '\\' ) {
				$at += 2;
			} elseif ( $quote !== '' && $char === $quote ) {
				self::add_range( $ranges, $start, $at + 1 );
				return $at + 1;
			} elseif ( ( $char === '{' && $next === '$' ) || ( $char === '$' && $next === '{' ) ) {
				self::add_range( $ranges, $start, $at );
				$at    = self::skip_braces( $content, $char === '{' ? $at : $at + 1, $end );
				$start = $at;
				if ( $closer !== '' && $at > $close[0] ) {
					$close = self::next_closer( $content, $closer, $at );
				}
			} else {
				++$at;
			}
		}

		self::add_range( $ranges, $start, $close[0] );

		return $close[1];
	}

	/**
	 * Position after the } that closes the { at $open, nested braces, quoted parts and comments included.
	 *
	 * A backtick string, a heredoc or a double quoted string with its own {$...} or ${...} part inside the braces is
	 * not followed: the end comes back and the rest of the file counts as code.
	 *
	 * @param string $content File content.
	 * @param int    $open    Position of the {.
	 * @param int    $end     Hard end.
	 * @return int
	 */
	private static function skip_braces( $content, $open, $end ) {
		$depth = 0;
		$at    = $open;
		while ( $at < $end ) {
			$at += strcspn( $content, "{}'\"#/`<", $at, $end - $at );
			if ( $at >= $end ) {
				break;
			}

			$char = $content[ $at ];
			$next = $content[ $at + 1 ] ?? '';
			if ( $char === '{' || $char === '}' ) {
				$depth += $char === '{' ? 1 : -1;
				++$at;
				if ( $depth === 0 ) {
					return $at;
				}
			} elseif ( $char === '/' && $next === '*' ) {
				$close = strpos( $content, '*/', $at + 2 );
				$at    = $close === false ? $end : min( $end, $close + 2 );
			} elseif ( ( $char === '#' && $next !== '[' ) || ( $char === '/' && $next === '/' ) ) {
				$at = self::line_comment_end( $content, $at, $end );
			} elseif ( $char === '`' || ( $char === '<' && substr( $content, $at, 3 ) === '<<<' ) ) {
				return $end;
			} elseif ( $char === '#' || $char === '/' || $char === '<' ) {
				++$at;
			} else {
				$close = self::skip_quoted( $content, $at, $end );
				if ( $char === '"' && preg_match( '/\{\$|\$\{/', substr( $content, $at, $close - $at ) ) === 1 ) {
					return $end;
				}
				$at = $close;
			}
		}

		return $end;
	}

	/**
	 * End of the // or # comment at $at: the next line break (\n, \r) or the position right before ?>.
	 *
	 * @param string $content File content.
	 * @param int    $at      Position of the comment marker.
	 * @param int    $end     Hard end.
	 * @return int
	 */
	private static function line_comment_end( $content, $at, $end ) {
		$at += strcspn( $content, "\n\r?", $at, $end - $at );
		while ( $at < $end && $content[ $at ] === '?' && ( $content[ $at + 1 ] ?? '' ) !== '>' ) {
			$at += 1 + strcspn( $content, "\n\r?", $at + 1, $end - $at - 1 );
		}

		return min( $at, $end );
	}

	/**
	 * Position after the quote that closes the quote at $at, escapes respected.
	 *
	 * @param string $content File content.
	 * @param int    $at      Position of the opening quote.
	 * @param int    $end     Hard end.
	 * @return int
	 */
	private static function skip_quoted( $content, $at, $end ) {
		$quote = $content[ $at ];
		++$at;
		while ( $at < $end ) {
			$at += strcspn( $content, $quote . '\\', $at, $end - $at );
			if ( $at < $end && $content[ $at ] === '\\' ) {
				$at += 2;
				continue;
			}

			return min( $end, $at + 1 );
		}

		return $end;
	}

	/**
	 * Appends a non-empty range.
	 *
	 * @param array<int, int> $ranges Ranges (by reference).
	 * @param int             $start  Start.
	 * @param int             $end    End (exclusive).
	 * @return void
	 */
	private static function add_range( array &$ranges, $start, $end ) {
		if ( $end > $start ) {
			$ranges[] = $start;
			$ranges[] = $end;
		}
	}

	/**
	 * Position right after the next PHP open tag, the length of the content when there is none.
	 *
	 * @param string $content File content.
	 * @param int    $from    Byte offset to search from.
	 * @return int
	 */
	private static function next_open_tag( $content, $from ) {
		return preg_match( self::OPEN_TAG, $content, $tag, PREG_OFFSET_CAPTURE, $from ) === 1 ? (int) $tag[0][1] + strlen( $tag[0][0] ) : strlen( $content );
	}

	/**
	 * Blanks the eval() of the official WordPress Docker image before the checks.
	 *
	 * The image evaluates the WORDPRESS_CONFIG_EXTRA variable in its wp-config.php and wp-config-docker.php. Only that
	 * statement is blanked (same length, so lines and offsets stay), only in a file of that name directly in the
	 * WordPress root, only right after the assignment from getenv() or getenv_docker() of that variable, only when
	 * $configExtra appears nowhere else in the file and never when the file names putenv or apache_setenv anywhere
	 * (comments between name and parenthesis and call_user_func('putenv', ...) included), which could feed the
	 * variable. Every other line is checked as usual. Heuristic shipped with the engine, not a whitelist of the central
	 * service.
	 *
	 * shortcut: a function name built at run time ('put' . 'env') is not seen, upgrade to the tokenizer when such a
	 * config turns up.
	 *
	 * @param string $file_path Absolute file path.
	 * @param string $content   File content.
	 * @return string
	 */
	private static function without_docker_config_eval( $file_path, $content ) {
		$path = wp_normalize_path( $file_path );
		if (
			! in_array( basename( $path ), array( 'wp-config.php', 'wp-config-docker.php' ), true )
			|| dirname( $path ) . '/' !== wp_normalize_path( ABSPATH )
			|| substr_count( $content, '$configExtra' ) !== 2
			|| stripos( $content, 'putenv' ) !== false
			|| stripos( $content, 'apache_setenv' ) !== false
		) {
			return $content;
		}

		$source = '(?:getenv_docker\(\s*([\'"])WORDPRESS_CONFIG_EXTRA\1\s*,\s*([\'"])\2\s*\)|rtrim\(\s*\(string\)\s*getenv\(\s*([\'"])WORDPRESS_CONFIG_EXTRA\3\s*\)\s*,\s*"\\\\n"\s*\)|getenv\(\s*([\'"])WORDPRESS_CONFIG_EXTRA\4\s*\))';

		return (string) preg_replace_callback(
			'/\$configExtra\s*=\s*' . $source . '\s*(?:\)\s*\{|;)\s*\Keval\(\$configExtra\);/',
			static fn( array $statement ): string => str_repeat( ' ', strlen( $statement[0] ) ),
			$content,
			1
		);
	}

	/**
	 * Check for code obfuscation patterns
	 *
	 * @param string $content File content
	 * @param string $file_path File path (optional)
	 * @return array Matches found
	 */
	private function check_obfuscation( $content, $file_path = '' ) {
		$matches = array();

		$is_long_line_whitelisted = false;
		if ( $this->whitelist_manager && ! empty( $file_path ) ) {
			$is_long_line_whitelisted = $this->whitelist_manager->is_feature_whitelisted( $file_path, 'long_line_obfuscation' );
		}

		$lines     = explode( "\n", $content );
		$data_file = null;
		foreach ( $lines as $line_num => $line ) {
			$line_len = strlen( $line );
			if ( $line_len > 2000 && ! $is_long_line_whitelisted ) {
				if ( $this->is_benign_long_line( $line ) ) {
					continue;
				}
				$data_file ??= $this->is_literal_data_file( $content );
				if ( $data_file ) {
					break;
				}

				$severity  = ( $line_len > 5000 ) ? 'medium' : 'low';
				$matches[] = array(
					'type'        => 'long_line_obfuscation',
					'severity'    => $severity,
					'line'        => $line_num + 1,
					'context'     => substr( $line, 0, 200 ) . '...',
					'description' => 'Extremely long line detected (' . number_format( $line_len ) . ' chars) - possible obfuscation',
				);
			}
		}

		if ( preg_match_all( '/\$[a-zA-Z_\x7f-\xff][a-zA-Z0-9_\x7f-\xff]*\s*=\s*["\']([\x00-\x1f\x7f-\xff]+)["\']/', $content, $binary_matches, PREG_OFFSET_CAPTURE ) ) {
			foreach ( $binary_matches[0] as $index => $match ) {
				$payload = isset( $binary_matches[1][ $index ][0] ) ? $binary_matches[1][ $index ][0] : '';
				if ( ! $this->is_binary_payload( $payload ) ) {
					continue;
				}

				$line_number = $this->get_line_number( $content, $match[1] );
				$context     = $this->extract_context( $content, $line_number, 2 );

				$matches[] = array(
					'type'        => 'binary_string',
					'severity'    => 'medium',
					'line'        => $line_number,
					'context'     => $context,
					'description' => 'Binary or non-printable characters in string',
				);
			}
		}

		return $matches;
	}

	/**
	 * Is a string payload really binary or suspicious?
	 *
	 * The binary_string regex also hits UTF-8 continuation bytes through \x7f-\xff, so legitimate non-ASCII text would be a
	 * match otherwise. A payload is only suspicious when it contains real control characters or is not valid UTF-8 (real
	 * binary data).
	 *
	 * @param string $payload String content between the quotes.
	 * @return bool
	 */
	private function is_binary_payload( $payload ) {
		if ( $payload === '' ) {
			return false;
		}

		if ( preg_match( '/[\x00-\x08\x0e-\x1f]/', $payload ) === 1 ) {
			return true;
		}

		return preg_match( '//u', $payload ) !== 1;
	}

	/**
	 * Separators (`,` and `=>`) a literal data file may have at most; WooCommerce's German .l10n.php, the largest one known,
	 * has about 30,000. A file with more is no data file for this check, so a long line in it stays a finding.
	 */
	private const LITERAL_MAX_SEPARATORS = 200000;

	/**
	 * Steps (literals, operators, comments) the literal reader takes at most per file, for the time it may cost; the
	 * WooCommerce file takes about 50,000.
	 */
	private const LITERAL_MAX_STEPS = 400000;

	/**
	 * Nesting depth of arrays in a literal data file at most.
	 */
	private const LITERAL_MAX_DEPTH = 32;

	/**
	 * Steps the literal reader took for the current file.
	 *
	 * @var int
	 */
	private $literal_steps = 0;

	/**
	 * Whether a PHP file only returns literal data, as the .l10n.php translation files of WordPress and the asset manifests
	 * of build tools do: after the open tag exactly `return`, one literal and `;`, at most a close tag and blank lines
	 * behind. A literal is a string, a number (also with a sign), true, false, null, literals joined with a dot (the plural
	 * forms of a .l10n.php file), or an array in `[]` or `array()` of literals with optional literal keys. Nothing else
	 * passes: no parenthesis outside `array(`, so a string, a closing parenthesis or bracket is never called, no name, no
	 * variable, no interpolation in a double quoted string, no heredoc, and `#[` is no comment (PHP 7 read it as one, PHP 8
	 * runs the attribute). Such a file runs no code, so a long line in it is data.
	 *
	 * The file is read in place, without token_get_all(): its token array would cost about 130 bytes per byte for a file
	 * of short tokens, so a 5 MB file could exhaust the memory of the scan chunk. Memory stays flat; more than
	 * LITERAL_MAX_SEPARATORS separators, LITERAL_MAX_STEPS steps or LITERAL_MAX_DEPTH levels make the file no data file.
	 *
	 * @param string $content File content.
	 * @return bool
	 */
	private function is_literal_data_file( string $content ): bool {
		if ( ! preg_match( '/^\s*<\?php\s+return[\s\[(]/', $content, $head ) || substr_count( $content, ',' ) + substr_count( $content, '=>' ) > self::LITERAL_MAX_SEPARATORS ) {
			return false;
		}

		$this->literal_steps = 0;
		$pos                 = strlen( $head[0] ) - 1;
		if ( ! $this->literal_expression( $content, $pos, 0 ) || ';' !== $this->literal_next( $content, $pos ) ) {
			return false;
		}
		++$pos;
		$rest = $this->literal_next( $content, $pos );
		if ( '' === $rest ) {
			return true;
		}

		return '?>' === $rest && '' === trim( substr( $content, $pos + 2 ), " \t\r\n" );
	}

	/**
	 * Skips white space and comments from $pos on and names what comes next: one of `[ ] ( ) , ; .`, `=>`, `?>`, `'` or
	 * `"` for a string, `0` for a number, `a` for a word, `-` or `+` for a sign, '' at the end, `!` for anything else.
	 * A `//` or `#` comment ends at the line end or at `?>`, as in PHP; `#[` is no comment.
	 *
	 * @param string $content File content.
	 * @param int    $pos     Position, moved to the next token.
	 * @return string
	 */
	private function literal_next( string $content, int &$pos ): string {
		$length = strlen( $content );
		while ( true ) {
			$pos += strspn( $content, " \t\r\n", $pos );
			if ( $pos >= $length ) {
				return '';
			}
			$two = substr( $content, $pos, 2 );
			if ( '/*' === $two ) {
				$close = strpos( $content, '*/', $pos + 2 );
				if ( false === $close ) {
					return '!';
				}
				$pos = $close + 2;
			} elseif ( '//' === $two || ( '#' === $content[ $pos ] && '#[' !== $two ) ) {
				$end = $pos + strcspn( $content, "\r\n", $pos );
				$tag = strpos( substr( $content, $pos, $end - $pos ), '?>' );
				$pos = false === $tag ? $end : $pos + $tag;
			} else {
				break;
			}
			if ( ++$this->literal_steps > self::LITERAL_MAX_STEPS ) {
				return '!';
			}
		}

		$char = $content[ $pos ];
		if ( '=>' === $two || '?>' === $two ) {
			return $two;
		}
		if ( false !== strpos( '[](),;.-+\'"', $char ) ) {
			return $char;
		}
		if ( $char >= '0' && $char <= '9' ) {
			return '0';
		}

		return ( $char >= 'a' && $char <= 'z' ) || ( $char >= 'A' && $char <= 'Z' ) ? 'a' : '!';
	}

	/**
	 * Reads one literal expression from $pos on: literals joined with dots.
	 *
	 * @param string $content File content.
	 * @param int    $pos     Position, moved behind the expression.
	 * @param int    $depth   Array nesting so far.
	 * @return bool Whether a literal expression stood there.
	 */
	private function literal_expression( string $content, int &$pos, int $depth ): bool {
		while ( true ) {
			if ( ! $this->literal_term( $content, $pos, $depth ) ) {
				return false;
			}
			if ( '.' !== $this->literal_next( $content, $pos ) ) {
				return true;
			}
			++$pos;
		}
	}

	/**
	 * Reads one literal from $pos on: string, signed or plain number, true, false, null, or an array of literals.
	 *
	 * @param string $content File content.
	 * @param int    $pos     Position, moved behind the literal.
	 * @param int    $depth   Array nesting so far.
	 * @return bool Whether a literal stood there.
	 */
	private function literal_term( string $content, int &$pos, int $depth ): bool {
		if ( ++$this->literal_steps > self::LITERAL_MAX_STEPS ) {
			return false;
		}
		$kind = $this->literal_next( $content, $pos );
		if ( '-' === $kind || '+' === $kind ) {
			++$pos;
			$kind = $this->literal_next( $content, $pos );
			if ( '0' !== $kind ) {
				return false;
			}
		}
		if ( '0' === $kind ) {
			if ( ! preg_match( '/\G(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|[0-9][0-9_]*(?:\.[0-9_]+)?(?:[eE][+-]?[0-9_]+)?)(?![0-9A-Za-z_.\x80-\xff])/', $content, $number, 0, $pos ) ) {
				return false;
			}
			$pos += strlen( $number[0] );
			return true;
		}
		if ( "'" === $kind ) {
			return $this->literal_string( $content, $pos, "'" );
		}
		if ( '"' === $kind ) {
			return $this->literal_string( $content, $pos, '"' );
		}
		if ( 'a' === $kind && preg_match( '/\G(?:true|false|null|array)(?![0-9A-Za-z_\x80-\xff])/i', $content, $word, 0, $pos ) ) {
			$pos += strlen( $word[0] );
			if ( 'array' !== strtolower( $word[0] ) ) {
				return true;
			}
			if ( $depth >= self::LITERAL_MAX_DEPTH || '(' !== $this->literal_next( $content, $pos ) ) {
				return false;
			}
			++$pos;
			return $this->literal_elements( $content, $pos, ')', $depth + 1 );
		}
		if ( '[' === $kind && $depth < self::LITERAL_MAX_DEPTH ) {
			++$pos;
			return $this->literal_elements( $content, $pos, ']', $depth + 1 );
		}

		return false;
	}

	/**
	 * Reads a string literal from its opening quote on. A single quoted string takes everything up to the next quote that
	 * no backslash escapes; a double quoted one the same, but a `$` in it (interpolation) makes it code.
	 *
	 * @param string $content File content.
	 * @param int    $pos     Position of the opening quote, moved behind the closing one.
	 * @param string $quote   The quote character.
	 * @return bool Whether a closed string without interpolation stood there.
	 */
	private function literal_string( string $content, int &$pos, string $quote ): bool {
		$stop   = '"' === $quote ? '"\\$' : "'\\";
		$length = strlen( $content );
		++$pos;
		while ( $pos < $length ) {
			$pos += strcspn( $content, $stop, $pos );
			if ( $pos >= $length || '$' === $content[ $pos ] ) {
				return false;
			}
			if ( $quote === $content[ $pos ] ) {
				++$pos;
				return true;
			}
			$pos += 2;
		}

		return false;
	}

	/**
	 * Reads the elements of an array literal up to and including its closing character: literal values, each with an
	 * optional literal key, separated by commas, a trailing comma allowed.
	 *
	 * @param string $content File content.
	 * @param int    $pos     Position behind the opening character, moved behind the closing one.
	 * @param string $close   Closing character, ']' or ')'.
	 * @param int    $depth   Array nesting including this array.
	 * @return bool Whether only literals stood there.
	 */
	private function literal_elements( string $content, int &$pos, string $close, int $depth ): bool {
		while ( $close !== $this->literal_next( $content, $pos ) ) {
			if ( ! $this->literal_expression( $content, $pos, $depth ) ) {
				return false;
			}
			$kind = $this->literal_next( $content, $pos );
			if ( '=>' === $kind ) {
				$pos += 2;
				if ( ! $this->literal_expression( $content, $pos, $depth ) ) {
					return false;
				}
				$kind = $this->literal_next( $content, $pos );
			}
			if ( ',' === $kind ) {
				++$pos;
			} elseif ( $close !== $kind ) {
				return false;
			}
		}
		++$pos;

		return true;
	}

	/**
	 * Check if a long line is benign (minified CSS/JS, JSON, data URIs)
	 *
	 * @param string $line The line content
	 * @return bool True if line is likely benign
	 */
	private function is_benign_long_line( $line ) {
		$trimmed = ltrim( $line );
		if ( isset( $trimmed[0] ) && ( $trimmed[0] === '{' || $trimmed[0] === '[' ) ) {
			$test = substr( $trimmed, 0, 10000 );
			@json_decode( $test );
			if ( json_last_error() === JSON_ERROR_NONE || json_last_error() === JSON_ERROR_CTRL_CHAR ) {
				return true;
			}
		}

		if ( stripos( $line, 'data:image/' ) !== false || stripos( $line, 'data:font/' ) !== false || stripos( $line, 'data:application/font' ) !== false ) {
			return true;
		}

		$sample     = substr( $line, 0, 2000 );
		$css_chars  = substr_count( $sample, '{' ) + substr_count( $sample, '}' ) + substr_count( $sample, ':' ) + substr_count( $sample, ';' );
		$sample_len = strlen( $sample );
		if ( $sample_len > 0 && ( $css_chars / $sample_len ) > 0.05 ) {
			return true;
		}

		if ( stripos( $line, '<svg' ) !== false && stripos( $line, '</svg>' ) !== false ) {
			return true;
		}

		return false;
	}

	/**
	 * Camouflage patterns from real intrusions (webshell folders 2026-08): folders with a Unix timestamp in the name,
	 * wp-config.php in plugin or theme folders, and tiny files that only consist of an HTML comment marker.
	 *
	 * @param string $content   File content.
	 * @param string $file_path Absolute path.
	 * @return array<int, array<string, mixed>>
	 */
	private function check_stealth_location( $content, $file_path ) {
		$matches = array();
		$path    = str_replace( '\\', '/', $file_path );

		if ( strlen( $content ) < 100 && preg_match( '/^\s*<!--[A-Za-z0-9]{4,32}-->\s*$/', $content ) ) {
			$matches[] = array(
				'type'        => 'stealth_marker_file',
				'severity'    => 'high',
				'line'        => 1,
				'context'     => trim( $content ),
				'description' => 'PHP file contains only an infection marker comment',
			);
		}

		if ( preg_match( '#/(plugins|themes)/[A-Za-z0-9_.-]*[-_]1[6-9][0-9]{8}(/|$)#', $path ) ) {
			$matches[] = array(
				'type'        => 'timestamp_folder',
				'severity'    => 'high',
				'line'        => 1,
				'context'     => 'Folder name ends with a Unix timestamp',
				'description' => 'Plugin/theme folder named with a Unix timestamp (known webshell camouflage)',
			);
		}

		if ( strtolower( basename( $path ) ) === 'wp-config.php' && preg_match( '#/wp-content/(plugins|themes|uploads)/#', $path ) ) {
			$matches[] = array(
				'type'        => 'wp_config_in_extension',
				'severity'    => 'high',
				'line'        => 1,
				'context'     => 'wp-config.php outside the WordPress root',
				'description' => 'wp-config.php inside a plugin, theme or uploads folder',
			);
		}

		return $matches;
	}

	/**
	 * Dangerous calls that never occur in generated cache and data files. If one shows up, the file does not count as
	 * generated and stays a finding.
	 */
	private const GENERATED_FILE_FORBIDDEN = '/\$_(GET|POST|REQUEST|COOKIE|FILES)\b|\b(eval|assert|system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec|create_function|base64_decode|gzinflate|str_rot13|hex2bin|move_uploaded_file|file_put_contents|fsockopen|curl_exec|unserialize)\s*\(|\b(include|require)(_once)?\b\s*[($]/i';

	/**
	 * Line of the first risky spot (request data, execution, dynamic function call), 1 when none is found.
	 *
	 * @param string $content File content.
	 */
	public static function first_risky_line( string $content ): int {
		if ( preg_match( self::GENERATED_FILE_FORBIDDEN, $content, $m, PREG_OFFSET_CAPTURE ) !== 1
			&& preg_match( '/\$[A-Za-z_]\w*(\[[^\]\n]{1,20}\])?\s*\(/', $content, $m, PREG_OFFSET_CAPTURE ) !== 1 ) {
			return 1;
		}

		return substr_count( substr( $content, 0, (int) $m[0][1] ), "\n" ) + 1;
	}

	/**
	 * Recognizes automatically generated PHP files of known plugins in the uploads folder (compiled Twig templates of WPML
	 * and MailPoet, data stores of Sucuri and Matomo). They are no location hint; signatures still run.
	 *
	 * Path AND content head must match, and the file must contain none of the calls from GENERATED_FILE_FORBIDDEN. An
	 * injected shell with a matching file name therefore still stands out.
	 *
	 * @param string $file_path Absolute path.
	 * @param string $content   File content.
	 */
	public static function is_generated_upload_file( string $file_path, string $content ): bool {
		$p = str_replace( '\\', '/', $file_path );

		if ( preg_match( '#/uploads/(sites/\d+/)?(cache/[a-z0-9_-]+/twig|mailpoet(-premium)?/cache)/[0-9a-f]{2}/[0-9a-f]{64}\.php$#i', $p ) ) {
			/**
			 * Compiled template: Twig 1 to 3 class head (also with the namespace prefix of WPML/MailPoet) at the start of the file.
			 */
			$generated = strpos( $content, '<?php' ) === 0
				&& preg_match( '/\bclass __TwigTemplate_[0-9a-f]{32,64} extends [\\\\A-Za-z_]*Template\b/', substr( $content, 0, 3000 ) ) === 1;
		} elseif ( preg_match( '#/uploads/sucuri/sucuri-[a-z0-9-]+\.php$#i', $p ) ) {
			/** Data store: header line with exit, afterwards only data without a further PHP block. */
			$generated = preg_match( '/^<\?php\s+(\/\/ datastore=[a-z0-9_-]+;(\s*\/\/ [a-z_]+=\d+;)*\s*)?exit\(0\);\s*\?>/i', $content ) === 1
				&& strpos( $content, '<?', 5 ) === false;
		} elseif ( preg_match( '#/uploads/matomo/config/config\.ini\.php$#i', $p ) ) {
			$generated = strpos( $content, '; <?php exit; ?> DO NOT REMOVE THIS LINE' ) === 0
				&& strpos( $content, '<?', 5 ) === false;
		} else {
			return false;
		}

		return $generated && preg_match( self::GENERATED_FILE_FORBIDDEN, $content ) !== 1;
	}

	/**
	 * Check if file is PHP in uploads directory
	 *
	 * @param string $file_path File path
	 * @return bool True if PHP in uploads (excluding known protection files)
	 */
	private function is_php_in_uploads( $file_path ) {
		$uploads_dir  = wp_upload_dir();
		$uploads_path = $uploads_dir['basedir'];

		if ( strpos( $file_path, $uploads_path ) !== 0 || ! FileEnumerator::isPhpExtension( pathinfo( $file_path, PATHINFO_EXTENSION ) ) ) {
			return false;
		}

		if ( $this->whitelist_manager && $this->whitelist_manager->is_feature_whitelisted( $file_path, 'php_in_uploads' ) ) {
			return false;
		}

		$known_protection_hashes = array(
			'd41d8cd98f00b204e9800998ecf8427e',
			'a605acf2b02df4876305872b2c14a29b',
			'38d37f662f6d972ea4bf10b33eb51312',
		);

		if ( file_exists( $file_path ) ) {
			$file_hash = md5_file( $file_path );
			$file_size = filesize( $file_path );

			if ( in_array( $file_hash, $known_protection_hashes ) || ( $file_size <= 200 && basename( $file_path ) === 'index.php' ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Get line number from string offset
	 *
	 * @param string $content File content
	 * @param int $offset Character offset
	 * @return int Line number
	 */
	private function get_line_number( $content, $offset ) {
		return substr_count( $content, "\n", 0, $offset ) + 1;
	}

	/**
	 * Extract code context around line
	 *
	 * @param string $content File content
	 * @param int $line_number Target line number
	 * @param int $context_lines Number of lines before/after
	 * @return string Code snippet
	 */
	private function extract_context( $content, $line_number, $context_lines = 3 ) {
		$lines = explode( "\n", $content );
		$start = max( 0, $line_number - $context_lines - 1 );
		$end   = min( count( $lines ), $line_number + $context_lines );

		$context_array = array_slice( $lines, $start, $end - $start );

		$formatted     = array();
		$context_total = count( $context_array );
		for ( $i = 0; $i < $context_total; $i++ ) {
			$current_line = $start + $i + 1;
			$prefix       = ( $current_line === $line_number ) ? '>>> ' : '    ';
			$formatted[]  = $prefix . $current_line . ': ' . $context_array[ $i ];
		}

		return implode( "\n", $formatted );
	}

	/**
	 * Get relative path from ABSPATH
	 *
	 * @param string $file_path Absolute file path
	 * @return string Relative path
	 */
	private function get_relative_path( $file_path ) {
		$abspath   = wp_normalize_path( ABSPATH );
		$file_path = wp_normalize_path( $file_path );

		if ( strpos( $file_path, $abspath ) === 0 ) {
			return substr( $file_path, strlen( $abspath ) );
		}

		return $file_path;
	}

	/**
	 * Verify file hash against WordPress.org checksums
	 *
	 * Delegates to WhitelistManager::get_hash_verification(): the former ReflectionClass access to the private checksum
	 * arrays of the whitelist manager is gone. Return shape and semantics (check order plugin, core; source labels
	 * 'wp_plugin'/'wp_core'/'none') are identical to the legacy implementation; themes have no checksum source.
	 *
	 * @param string $file_path File path
	 * @param string $hash MD5 hash of file
	 * @return array Verification result with 'verified' (bool) and 'source' (string)
	 */
	private function verify_file_hash( $file_path, $hash ) {
		if ( ! $this->whitelist_manager || ! method_exists( $this->whitelist_manager, 'get_hash_verification' ) ) {
			return array(
				'verified' => false,
				'source'   => 'none',
			);
		}

		return $this->whitelist_manager->get_hash_verification( $file_path, $hash );
	}

	/**
	 * Save scan results to file
	 *
	 * @param array $scan_result Scan result data
	 * @return bool Success status
	 */
	private function save_scan_to_file( $scan_result ) {
		$this->ensure_scan_storage();

		$filename = \ReportedIP\Scanner\Engine\Storage\GuardedJson::guardedName( $scan_result['scan_id'] . '.json' );
		$filepath = $this->scan_dir . $filename;

		$json_data = \ReportedIP\Scanner\Engine\Storage\GuardedJson::encode( $scan_result );
		if ( $json_data === null ) {
			\ReportedIP\Scanner\Engine\Runtime::host()->log( 'Malware Scanner: Failed to encode scan result to JSON' );
			return false;
		}

		$result = @file_put_contents( $filepath, $json_data );
		if ( $result === false ) {
			\ReportedIP\Scanner\Engine\Runtime::host()->log( 'Malware Scanner: Failed to write scan file: ' . $filepath );
			return false;
		}

		return true;
	}

	/**
	 * Save metadata about latest scan
	 *
	 * @param array $scan_result Scan result data
	 * @return bool Success status
	 */
	private function save_latest_scan_meta( $scan_result ) {
		$this->ensure_scan_storage();

		$meta = array(
			'scan_id'       => $scan_result['scan_id'],
			'timestamp'     => $scan_result['timestamp'],
			'status'        => $scan_result['status'],
			'threat_count'  => ! empty( $scan_result['suspicious_files'] ) ? count( $scan_result['suspicious_files'] ) : 0,
			'scanned_files' => $scan_result['scanned_files'],
			'file'          => \ReportedIP\Scanner\Engine\Storage\GuardedJson::guardedName( $scan_result['scan_id'] . '.json' ),
		);

		$filepath  = $this->scan_dir . 'latest_scan.php';
		$json_data = \ReportedIP\Scanner\Engine\Storage\GuardedJson::encode( $meta );

		if ( $json_data === null ) {
			\ReportedIP\Scanner\Engine\Runtime::host()->log( 'Malware Scanner: Failed to encode latest scan meta to JSON' );
			return false;
		}

		$result = @file_put_contents( $filepath, $json_data );
		if ( $result === false ) {
			\ReportedIP\Scanner\Engine\Runtime::host()->log( 'Malware Scanner: Failed to write latest scan meta: ' . $filepath );
			return false;
		}

		return true;
	}

	/**
	 * Load scan results from file
	 *
	 * @param string $filename Scan filename
	 * @return array|false Scan data or false on failure
	 */
	public function load_scan_from_file( $filename ) {
		/** Guarded store first; older reports still exist as bare .json until the migration has upgraded them. */
		$candidateList = array(
			$this->scan_dir . \ReportedIP\Scanner\Engine\Storage\GuardedJson::guardedName( $filename ),
			$this->scan_dir . $filename,
		);

		foreach ( $candidateList as $filepath ) {
			if ( ! file_exists( $filepath ) ) {
				continue;
			}

			$json_data = @file_get_contents( $filepath );
			if ( $json_data === false ) {
				\ReportedIP\Scanner\Engine\Runtime::host()->log( 'Malware Scanner: Failed to read scan file: ' . $filepath );
				continue;
			}

			$scan_data = \ReportedIP\Scanner\Engine\Storage\GuardedJson::decode( $json_data );
			if ( $scan_data !== null ) {
				return $scan_data;
			}

			\ReportedIP\Scanner\Engine\Runtime::host()->log( 'Malware Scanner: Failed to decode scan JSON: ' . $filepath );
		}

		return false;
	}

	/**
	 * Get latest scan metadata
	 *
	 * @return array|false Latest scan metadata or false
	 */
	public function read_latest_scan_meta() {
		$this->ensure_scan_storage();

		foreach ( array( 'latest_scan.php', 'latest_scan.json' ) as $name ) {
			$filepath = $this->scan_dir . $name;

			if ( ! file_exists( $filepath ) ) {
				continue;
			}

			$json_data = @file_get_contents( $filepath );
			if ( $json_data === false ) {
				continue;
			}

			$meta = \ReportedIP\Scanner\Engine\Storage\GuardedJson::decode( $json_data );
			if ( $meta !== null ) {
				return $meta;
			}
		}

		return false;
	}

	/**
	 * Get last scan results with fallback mechanism
	 *
	 * @return array|false Scan results or false
	 */
	public function get_last_scan_results() {
		$this->ensure_scan_storage();

		$latest_meta = $this->read_latest_scan_meta();

		if ( $latest_meta && isset( $latest_meta['file'] ) ) {
			$scan_data = $this->load_scan_from_file( $latest_meta['file'] );
			if ( $scan_data ) {
				return $scan_data;
			}
		}

		$files = $this->list_scan_files();
		if ( ! empty( $files ) ) {
			usort(
				$files,
				function ( $a, $b ) {

					return filemtime( $b ) - filemtime( $a );
				}
			);

					$scan_data = $this->load_scan_from_file( basename( $files[0] ) );
			if ( $scan_data ) {
				$this->save_latest_scan_meta( $scan_data );
				return $scan_data;
			}
		}

		$transient_data = get_transient( Runtime::host()->optionName( 'last_scan' ) );
		if ( $transient_data !== false ) {
			return $transient_data;
		}

		return false;
	}

	/**
	 * Lists all scan reports, guarded (.php) and not yet migrated (.json) stores together.
	 *
	 * @return array<int, string> Absolute file paths.
	 */
	private function list_scan_files() {
		$guarded = glob( $this->scan_dir . 'scan_*.php' );
		$legacy  = glob( $this->scan_dir . 'scan_*.json' );

		return array_merge(
			is_array( $guarded ) ? $guarded : array(),
			is_array( $legacy ) ? $legacy : array()
		);
	}

	/**
	 * Clean up old scan files, keeping only the most recent ones
	 *
	 * @param int $keep_count Number of scans to keep
	 */
	private function cleanup_old_scans( $keep_count = 10 ) {
		$files = $this->list_scan_files();

		if ( count( $files ) <= $keep_count ) {
			return;
		}

		usort(
			$files,
			function ( $a, $b ) {

				return filemtime( $b ) - filemtime( $a );
			}
		);

		$to_delete = array_slice( $files, $keep_count );
		foreach ( $to_delete as $file ) {
			@unlink( $file );
		}
	}
}
