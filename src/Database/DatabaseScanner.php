<?php
/**
 * Database scanner of the malware scanner.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Database
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

namespace ReportedIP\Scanner\Engine\Database;

use ReportedIP\Scanner\Engine\Contracts\VerdictProviderInterface;
use ReportedIP\Scanner\Engine\Contracts\WhitelistFeedInterface;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Database scanning functionality for malware detection.
 *
 * Scans the WordPress database for malicious content: injected scripts in posts, suspicious options, recent admin users
 * and suspicious cron jobs.
 *
 * The public API keeps the snake_case method names of the legacy class, so a class alias shim in the host stays backward
 * compatible.
 */
class DatabaseScanner {

	/**
	 * Line format of the snippet that is hashed for a post finding without a regex match.
	 *
	 * This is the German wording of release 6.5.84 on purpose and is never translated. The content fingerprint is md5 over
	 * this snippet, and the feed approvals, the known malware list and the dbv2 ledger keys are keyed on it. A translated
	 * prefix would give every locale its own fingerprint and break the match against existing data. The text shown to the
	 * user is built separately with gettext.
	 */
	private const FINGERPRINT_LINE_FORMAT = 'Zeile %d: %s';

	/**
	 * Suffix format for further occurrences in the hashed snippet. Fixed for the same reason as the line format.
	 */
	private const FINGERPRINT_MORE_FORMAT = '(+%d weitere Vorkommen)';

	/**
	 * @var \wpdb WordPress database instance
	 */
	private $wpdb;

	/**
	 * @var DbWhitelistManager Whitelist manager
	 */
	private $whitelist_manager;

	/**
	 * @var FindingNormalizer Content normalization and fingerprints.
	 */
	private $finding_normalizer;

	/**
	 * @var string Path to DB scan data directory
	 */
	private $scan_dir;

	/**
	 * @var array<int, string>|null Prefixes of the host's own options and hooks (lazy)
	 */
	private $own_prefixes = null;

	/**
	 * Constructor
	 *
	 * @param WhitelistFeedInterface|null $feed Feed whitelist source for the database whitelist; without it no feed data is merged.
	 */
	public function __construct( ?WhitelistFeedInterface $feed = null ) {
		global $wpdb;
		$this->wpdb     = $wpdb;
		$this->scan_dir = \ReportedIP\Scanner\Engine\Storage\StoragePaths::baseDir() . '/db-scans/';

		/**
		 * The whitelist manager is cheap (paths only); the scan directory is created lazily on the first storage access.
		 */
		$this->whitelist_manager  = new DbWhitelistManager( $feed );
		$this->finding_normalizer = new FindingNormalizer();
	}

	/**
	 * Access to the DB whitelist manager (for the ScanController and the host; batch verification 'approved' writes the
	 * local fingerprint store through it).
	 *
	 * @return DbWhitelistManager
	 */
	public function get_whitelist_manager() {
		return $this->whitelist_manager;
	}

	/**
	 * Hands the verdict provider to the database whitelist manager.
	 *
	 * @param VerdictProviderInterface $provider Verdicts on content fingerprints.
	 * @return void
	 */
	public function setVerdictProvider( VerdictProviderInterface $provider ): void {
		$this->whitelist_manager->set_verdict_cache( $provider );
	}

	/**
	 * Computes the content fingerprint fields of a finding and applies the feed tier: additive keys matched_content and
	 * content_fingerprint; approved fingerprints suppress the finding, confirmed malware fingerprints raise the severity to
	 * critical.
	 *
	 * @param string $matched_content Matched content excerpt (raw).
	 * @param string $severity        Previous severity of the finding.
	 * @return array{suppressed: bool, matched_content: string, content_fingerprint: string, severity: string, customer_note: string, feed_confirmed_malware: bool}
	 */
	private function evaluate_content_fingerprint( $matched_content, $severity ) {
		$matched_content     = mb_substr( (string) $matched_content, 0, 2000 );
		$content_fingerprint = $this->finding_normalizer->fingerprint( $matched_content );

		if ( $this->whitelist_manager->isContentFingerprintApproved( $content_fingerprint ) ) {
			return array(
				'suppressed'             => true,
				'matched_content'        => $matched_content,
				'content_fingerprint'    => $content_fingerprint,
				'severity'               => $severity,
				'customer_note'          => '',
				'feed_confirmed_malware' => false,
			);
		}

		$customer_note          = '';
		$feed_confirmed_malware = false;

		if ( $this->whitelist_manager->isKnownMalwareContentFingerprint( $content_fingerprint ) ) {
			$severity               = 'critical';
			$feed_confirmed_malware = true;

			/**
			 * Pass the customer facing plain text from the verdict feed through to the report (parity with the file path
			 * feed_confirmed_malware).
			 */
			$info          = $this->whitelist_manager->getMalwareContentFingerprintInfo( $content_fingerprint );
			$customer_note = isset( $info['customer_note'] ) ? trim( (string) $info['customer_note'] ) : '';
		}

		return array(
			'suppressed'             => false,
			'matched_content'        => $matched_content,
			'content_fingerprint'    => $content_fingerprint,
			'severity'               => $severity,
			'customer_note'          => $customer_note,
			'feed_confirmed_malware' => $feed_confirmed_malware,
		);
	}

	/**
	 * @var bool Whether the DB scan directory was checked (lazy flag).
	 */
	private $storage_ready = false;

	/**
	 * Prepares the DB scan storage when needed.
	 */
	private function ensure_db_scan_storage() {
		if ( $this->storage_ready ) {
			return;
		}
		$this->storage_ready = true;
		$this->ensure_db_scan_directory();
	}

	/**
	 * Ensure DB scan directory exists with proper protection
	 */
	private function ensure_db_scan_directory() {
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
	 * Post pattern configuration (public for the ScanController).
	 *
	 * @return array<string, array<string, string>> Pattern definitions (key => config).
	 */
	public function get_post_patterns() {
		return array(
			'script_tag'    => array(
				'pattern'     => '<script',
				'regex'       => '/<script[\s\S]*?<\/script>/i',
				'description' => 'Script tag found in post content',
				'severity'    => 'medium',
			),
			'iframe_tag'    => array(
				'pattern'     => '<iframe',
				'regex'       => '/<iframe[\s\S]*?<\/iframe>/i',
				'description' => 'Iframe tag found in post content',
				'severity'    => 'medium',
			),
			'eval_function' => array(
				'pattern'     => 'eval(',
				'description' => 'Eval() function found in post content',
				'severity'    => 'critical',
			),
			'base64_decode' => array(
				'pattern'     => 'base64_decode',
				'description' => 'Base64_decode function found in post content',
				'severity'    => 'high',
			),
		);
	}

	/**
	 * Loads a batch of posts through keyset pagination (chunk scanning).
	 *
	 * Replaces the silent LIMIT 100 loss of the single pass: the ID cursor reaches all hits, not just the first 100.
	 *
	 * @param array<string, string> $pattern_data Pattern configuration (entry from get_post_patterns()).
	 * @param int                    $after_id     Only posts with an ID greater than after_id.
	 * @param int                    $limit        Batch size.
	 * @return array<int, object> Post rows (stdClass) in ascending ID order.
	 */
	public function fetch_posts_batch( $pattern_data, $after_id, $limit = 200 ) {
		$wpdb = $this->wpdb;
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table names are wpdb properties, every value is bound through prepare(); a scan reads the live rows, a cache would hide a change
		$results = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT ID, post_title, post_type, post_status, post_modified, post_content
				FROM {$wpdb->posts}
				WHERE ID > %d
				AND post_content LIKE %s
				AND post_type != 'oembed_cache'
				AND post_status NOT IN ('trash', 'auto-draft')
				ORDER BY ID ASC
				LIMIT %d",
				(int) $after_id,
				'%' . $wpdb->esc_like( $pattern_data['pattern'] ) . '%',
				(int) $limit
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		return is_array( $results ) ? $results : array();
	}

	/**
	 * Inspects a single post against a pattern (extracted per-row inspection, public for the ScanController; behavior
	 * identical to the single pass).
	 *
	 * @param object                 $post         Post-Row (ID, post_title, post_type, post_status, post_modified, post_content)
	 * @param string                 $pattern_key  Pattern key.
	 * @param array<string, string>  $pattern_data Pattern configuration.
	 * @return array<string, mixed>|null Finding, or null (whitelisted, verified by the central service or no hit).
	 */
	public function inspect_post_row( $post, $pattern_key, $pattern_data ) {
		$finding_key = 'post_' . $post->ID . '_' . $pattern_key;

		if ( $this->whitelist_manager->is_whitelisted( $finding_key ) ) {
			return null;
		}

		$known_embed = false;
		if ( isset( $pattern_data['regex'] ) ) {
			$matches_found      = array();
			$clean_matches      = 0;
			$suspicious_matches = 0;
			$known_embed        = $pattern_key === 'iframe_tag';

			if ( preg_match_all( $pattern_data['regex'], $post->post_content, $matches, PREG_OFFSET_CAPTURE ) ) {
				foreach ( $matches[0] as $match ) {
					$tag_content = $match[0];
					$offset      = $match[1];

					if ( $this->is_whitelisted_tag( $tag_content, $pattern_key ) ) {
						++$clean_matches;
						continue;
					}

					/**
					 * Precision stage: a relative or own src, a safe CDN src or a harmless inline script no longer produce a finding.
					 */
					if ( $this->is_benign_embed_tag( $tag_content, $pattern_key ) ) {
						++$clean_matches;
						continue;
					}

					++$suspicious_matches;
					$known_embed = $known_embed && $this->is_known_embed_tag( $tag_content );
					$line_number = substr_count( substr( $post->post_content, 0, $offset ), "\n" ) + 1;

					$preview = substr( $tag_content, 0, 150 );
					if ( strlen( $tag_content ) > 150 ) {
						$preview .= '...';
					}

					/**
					 * A match that ends inside the opening tag is read on to the > that really ends it (500 bytes at most), so
					 * the excerpt and the description show what the browser loads.
					 */
					$tag_read = $tag_content;
					self::tag_attributes( $tag_content, $closed );
					if ( ! $closed ) {
						$tag_read = (string) substr( $post->post_content, $offset, strlen( $tag_content ) + 500 );
						self::tag_attributes( $tag_read, $end );
						$tag_read = $end ? substr( $tag_read, 0, $end ) : $tag_read;
						$preview .= substr( $tag_read, strlen( $tag_content ) );
					}

					$specific_description = $pattern_data['description'];
					/**
					 * The real src describes the tag when it has a host or is opaque; a placeholder (missing, empty, relative,
					 * about:blank) leaves that to the first other attribute ending in src that carries a host.
					 */
					$tag_src = self::tag_src( $tag_read );
					$source  = (string) $tag_src;
					if ( $this->extract_host_from_src( $source ) === null && ! $this->is_opaque_url( $source ) ) {
						$source = (string) ( $this->hosted_src_values( $tag_read )[0] ?? $source );
					}
					if ( ! $closed ) {
						$specific_description = 'Truncated tag (attributes may continue beyond the match)' . ( $source !== '' ? ': ' . substr( $source, 0, 50 ) . ( strlen( $source ) > 50 ? '...' : '' ) : '' );
					} elseif ( $pattern_key === 'script_tag' ) {
						$specific_description = $tag_src !== null || $source !== '' ? 'External script source detected' : 'Inline script code detected';
					} elseif ( $pattern_key === 'iframe_tag' && $source !== '' ) {
						$specific_description = 'Iframe embedding: ' . substr( $source, 0, 50 ) . ( strlen( $source ) > 50 ? '...' : '' );
					}

					$matches_found[] = array(
						'line'        => $line_number,
						'excerpt'     => $preview,
						'full_match'  => $tag_content,
						'description' => $specific_description,
					);
				}
			}

			if ( $clean_matches > 0 && $suspicious_matches === 0 ) {
				return null;
			}

			/**
			 * No regex match although the LIKE prefilter matched (rare for valid HTML): fall back to a simple context.
			 */
			if ( empty( $matches_found ) ) {
				$context_info      = $this->extract_post_content_context( $post->post_content, $pattern_data['pattern'] );
				$final_description = $pattern_data['description'];
			} else {
				$context_text     = '';
				$fingerprint_text = '';
				$descriptions     = array();

				foreach ( $matches_found as $match ) {
					// translators: 1: line number, 2: code excerpt around the match.
					$context_text     .= sprintf( __( 'Line %1$d: %2$s', 'reportedip-malware-scanner' ), $match['line'], $match['excerpt'] ) . "\n\n";
					$fingerprint_text .= sprintf( self::FINGERPRINT_LINE_FORMAT, $match['line'], $match['excerpt'] ) . "\n\n";
					if ( isset( $match['description'] ) ) {
						$descriptions[] = $match['description'];
					}
				}
				if ( count( $matches_found ) > 3 ) {
					// translators: %d: number of further matches that are not listed.
					$context_text     .= sprintf( _n( '(+%d more occurrence)', '(+%d more occurrences)', count( $matches_found ) - 3, 'reportedip-malware-scanner' ), count( $matches_found ) - 3 );
					$fingerprint_text .= sprintf( self::FINGERPRINT_MORE_FORMAT, count( $matches_found ) - 3 );
				}

				$context_info = array(
					'context'            => trim( $context_text ),
					'fingerprint_source' => trim( $fingerprint_text ),
					'line_number'        => $matches_found[0]['line'],
					'match_count'        => count( $matches_found ),
				);

				if ( ! empty( $descriptions ) ) {
					$final_description = $descriptions[0];
					if ( count( array_unique( $descriptions ) ) > 1 ) {
						$final_description = 'Multiple suspicious tags detected';
					}
				} else {
						$final_description = $pattern_data['description'];
				}
			}
		} else {
			if ( $this->whitelist_manager->is_post_content_whitelisted( $post->post_content, $pattern_key ) ) {
				return null;
			}

			/**
			 * Word boundary confirmation: the LIKE prefilter also hits substrings such as "retrieval(", only a real function call is
			 * a finding.
			 */
			if ( ! $this->confirm_function_call_match( $pattern_key, (string) $post->post_content ) ) {
				return null;
			}

			$context_info      = $this->extract_post_content_context( $post->post_content, $pattern_data['pattern'] );
			$final_description = $pattern_data['description'];
		}

		/**
		 * Content fingerprint: matched snippet (first raw hit or context excerpt), additive fields plus the feed tier (approved
		 * suppresses, malware escalates).
		 */
		$matched_source = ( isset( $matches_found ) && ! empty( $matches_found ) )
			? (string) $matches_found[0]['full_match']
			: ( isset( $context_info['fingerprint_source'] ) ? (string) $context_info['fingerprint_source'] : '' );
		/** Only iframes of well known embed hosts start low; a feed malware verdict escalates and takes the embed flag away. */
		$known_embed      = $known_embed && ! empty( $matches_found );
		$fingerprint_info = $this->evaluate_content_fingerprint( $matched_source, $known_embed ? 'low' : $pattern_data['severity'] );
		if ( $fingerprint_info['suppressed'] ) {
			return null;
		}

		$finding = array(
			'type'                   => 'post_injection',
			'pattern'                => $pattern_key,
			'severity'               => $fingerprint_info['severity'],
			'description'            => $final_description,
			'post_id'                => $post->ID,
			'post_title'             => $post->post_title,
			'post_type'              => $post->post_type,
			'post_status'            => $post->post_status,
			'post_modified'          => $post->post_modified,
			'context'                => $context_info['context'],
			'fingerprint_source'     => $context_info['fingerprint_source'] ?? '',
			'line_number'            => $context_info['line_number'],
			'match_count'            => $context_info['match_count'],
			'whitelist_key'          => $finding_key,
			'matched_content'        => $fingerprint_info['matched_content'],
			'content_fingerprint'    => $fingerprint_info['content_fingerprint'],
			'customer_note'          => $fingerprint_info['customer_note'],
			'feed_confirmed_malware' => $fingerprint_info['feed_confirmed_malware'],
		);
		if ( $known_embed && ! $fingerprint_info['feed_confirmed_malware'] ) {
			$finding['known_embed'] = true;
		}

		return $finding;
	}

	/**
	 * Attributes of the opening tag in their order, as name (lower case) and value pairs.
	 *
	 * Reads name, = and value one after the other the way a browser does, so a quoted value is consumed whole and a
	 * src="..." inside another attribute's value is never taken for an attribute.
	 *
	 * The tag pattern ends its match at the first closing tag, which may sit inside a quoted value; then the browser
	 * reads attributes this match never shows, and $closed stays false. Values of attributes ending in src come back
	 * as the browser reads the URL (normalize_url()).
	 *
	 * @param string    $tag_content Complete tag.
	 * @param int|false $closed      Set to the position after the > that ends the opening tag, false when it is missing.
	 * @return array<int, array{0: string, 1: string}>
	 */
	private static function tag_attributes( $tag_content, &$closed = false ) {
		$attributes = array();
		$closed     = false;
		if ( preg_match( '/^<[A-Za-z][A-Za-z0-9-]*/', $tag_content, $tag_name ) !== 1 ) {
			return $attributes;
		}

		$space  = " \t\n\r\f";
		$length = strlen( $tag_content );
		$at     = strlen( $tag_name[0] );
		while ( $at < $length ) {
			$at += strspn( $tag_content, $space . '/', $at );
			if ( $at >= $length || $tag_content[ $at ] === '>' ) {
				$closed = $at < $length ? $at + 1 : false;
				break;
			}

			$name_length = max( 1, strcspn( $tag_content, $space . '/>=', $at ) );
			$name        = strtolower( substr( $tag_content, $at, $name_length ) );
			$at         += $name_length;
			$at         += strspn( $tag_content, $space, $at );
			$value       = '';
			if ( $at < $length && $tag_content[ $at ] === '=' ) {
				$at   += 1 + strspn( $tag_content, $space, $at + 1 );
				$quote = $tag_content[ $at ] ?? '';
				if ( $quote === '"' || $quote === "'" ) {
					$close = strpos( $tag_content, $quote, $at + 1 );
					$close = $close === false ? $length : $close;
					$value = substr( $tag_content, $at + 1, $close - $at - 1 );
					$at    = $close + 1;
				} else {
					$value_length = strcspn( $tag_content, $space . '>', $at );
					$value        = substr( $tag_content, $at, $value_length );
					$at          += $value_length;
				}
			}
			$attributes[] = array( $name, substr( $name, -3 ) === 'src' ? self::normalize_url( $value ) : trim( $value ) );
		}

		return $attributes;
	}

	/**
	 * A URL from an attribute as the browser reads it: character references decoded in one pass (numeric ones also
	 * without the semicolon), ASCII control characters and white space removed, backslashes read as slashes.
	 *
	 * Numeric references are decoded here because html_entity_decode() leaves those to control characters (&#13;,
	 * &#1;) in place, while a browser decodes them and its URL parser then drops them.
	 *
	 * @param string $value Raw attribute value.
	 * @return string
	 */
	private static function normalize_url( $value ) {
		$value = (string) preg_replace_callback(
			'/&(?:#(?:x([0-9a-f]+)|([0-9]+));?|[a-z][a-z0-9]*;)/i',
			static function ( array $reference ): string {
				if ( ( $reference[1] ?? '' ) === '' && ( $reference[2] ?? '' ) === '' ) {
					return html_entity_decode( $reference[0], ENT_QUOTES | ENT_HTML5, 'UTF-8' );
				}
				$code = ( $reference[1] ?? '' ) !== '' ? hexdec( $reference[1] ) : (int) $reference[2];
				if ( $code <= 0x20 || $code === 0x7f ) {
					return '';
				}

				return $code <= 0x10ffff ? self::utf8_char( (int) $code ) : "\u{FFFD}";
			},
			$value
		);

		return str_replace( '\\', '/', (string) preg_replace( '/[\x00-\x20\x7f]+/', '', $value ) );
	}

	/**
	 * The UTF-8 bytes of a code point, U+FFFD for a surrogate or a value past U+10FFFF; what mb_chr() returns, without
	 * the mbstring extension (WordPress brings no mb_chr() before 7.1).
	 *
	 * @param int $code Code point.
	 * @return string
	 */
	private static function utf8_char( int $code ): string {
		if ( $code < 0 || $code > 0x10ffff || ( $code >= 0xd800 && $code <= 0xdfff ) ) {
			return "\u{FFFD}";
		}
		if ( $code < 0x80 ) {
			return chr( $code );
		}
		if ( $code < 0x800 ) {
			return chr( 0xc0 | $code >> 6 ) . chr( 0x80 | $code & 0x3f );
		}
		if ( $code < 0x10000 ) {
			return chr( 0xe0 | $code >> 12 ) . chr( 0x80 | $code >> 6 & 0x3f ) . chr( 0x80 | $code & 0x3f );
		}

		return chr( 0xf0 | $code >> 18 ) . chr( 0x80 | $code >> 12 & 0x3f ) . chr( 0x80 | $code >> 6 & 0x3f ) . chr( 0x80 | $code & 0x3f );
	}

	/**
	 * Whether a URL (normalised) loads from a place no host check can name: a scheme other than http and https, or an
	 * absolute URL parse_url reads no host from (https:///x, https:/x, ///x). Relative URLs stay on the own host and
	 * about:blank is an empty placeholder.
	 *
	 * @param string $url Normalised URL.
	 * @return bool
	 */
	private function is_opaque_url( $url ) {
		if ( strtolower( $url ) === 'about:blank' || preg_match( '#^(?:[a-z][a-z0-9+.-]*:|//)#i', $url ) !== 1 ) {
			return false;
		}

		return preg_match( '#^(?:https?:)?//#i', $url ) !== 1 || $this->extract_host_from_src( $url ) === null;
	}

	/**
	 * Value of the real src attribute of a tag (the first one, as in a browser); data-src and similar do not count.
	 *
	 * @param string $tag_content Complete tag.
	 * @return string|null Trimmed value, null when the tag has no src attribute.
	 */
	private static function tag_src( $tag_content ) {
		foreach ( self::tag_attributes( $tag_content ) as $attribute ) {
			if ( $attribute[0] === 'src' ) {
				return $attribute[1];
			}
		}

		return null;
	}

	/**
	 * Values of every attribute whose name ends in src (src, data-src, data-lazy-src, ...) that carry a host.
	 *
	 * @param string $tag_content Complete tag.
	 * @return array<int, string>
	 */
	private function hosted_src_values( $tag_content ) {
		$values = array();
		foreach ( self::tag_attributes( $tag_content ) as $attribute ) {
			if ( substr( $attribute[0], -3 ) === 'src' && $this->extract_host_from_src( $attribute[1] ) !== null ) {
				$values[] = $attribute[1];
			}
		}

		return $values;
	}

	/**
	 * Whether the database whitelist approves a tag, judged by what it loads and never by other attribute text.
	 *
	 * Each attribute ending in src that carries a host (the real src and the data-src of lazy loaders alike) is handed to
	 * the whitelist on its own, as a tag with that one src. The tag is approved when the whitelist approves at least one
	 * of them and every other one loads from the own host or a safe CDN, the trust of is_benign_embed_tag(); so a lazy
	 * loader's placeholder file next to an approved video passes. A raster data: image in the real src is such a
	 * placeholder too (it runs no code); every other opaque URL in an attribute ending in src, srcdoc, an event handler
	 * attribute or an opening part that does not end inside the match keeps the tag from approval. A script without
	 * such an attribute and without src is judged by its inline code alone, and never approved while that code carries
	 * an indicator of decoded or generated code (INLINE_CODE_INDICATORS): a whitelist pattern does not lift the checks of
	 * is_benign_embed_tag() and is_known_embed_tag().
	 *
	 * @param string $tag_content Complete tag.
	 * @param string $pattern_key Pattern key ('script_tag' | 'iframe_tag').
	 * @return bool
	 */
	private function is_whitelisted_tag( $tag_content, $pattern_key ) {
		$attributes = self::tag_attributes( $tag_content, $closed );
		if ( ! $closed ) {
			return false;
		}
		foreach ( $attributes as $attribute ) {
			$placeholder = $attribute[0] === 'src' && preg_match( '#^data:image/(?:gif|png|jpeg|webp)[;,]#i', $attribute[1] ) === 1;
			if ( $attribute[0] === 'srcdoc' || strpos( $attribute[0], 'on' ) === 0 || ( substr( $attribute[0], -3 ) === 'src' && ! $placeholder && $this->is_opaque_url( $attribute[1] ) ) ) {
				return false;
			}
		}

		$name    = $pattern_key === 'script_tag' ? 'script' : 'iframe';
		$sources = $this->hosted_src_values( $tag_content );
		if ( $sources === array() ) {
			if ( $name !== 'script' || self::tag_src( $tag_content ) !== null ) {
				return false;
			}
			$code = (string) preg_replace( '#</script\s*>\s*\z#i', '', substr( $tag_content, $closed ) );

			return ! self::has_code_indicator( $code ) && $this->whitelist_manager->is_post_content_whitelisted( '<script>' . $code . '</script>', $pattern_key );
		}

		$approved = false;
		foreach ( $sources as $source ) {
			$quoted = str_replace( array( '"', "'", '<', '>' ), array( '%22', '%27', '%3C', '%3E' ), $source );
			if ( $this->whitelist_manager->is_post_content_whitelisted( '<' . $name . ' src="' . $quoted . '"></' . $name . '>', $pattern_key ) ) {
				$approved = true;
				continue;
			}
			$host = (string) $this->extract_host_from_src( $source );
			if ( ! $this->is_same_site_host( $host ) && ! $this->whitelist_manager->isSafeCdnHost( $host ) ) {
				return false;
			}
		}

		return $approved;
	}

	/**
	 * Indicators of decoded or generated code in an inline script; one of them keeps the script a finding.
	 */
	private const INLINE_CODE_INDICATORS = array( 'eval(', 'atob(', 'fromCharCode', 'document.write(unescape' );

	/**
	 * Whether script code carries one of INLINE_CODE_INDICATORS (case insensitive).
	 *
	 * @param string $code Script code.
	 * @return bool
	 */
	private static function has_code_indicator( $code ) {
		foreach ( self::INLINE_CODE_INDICATORS as $indicator ) {
			if ( stripos( $code, $indicator ) !== false ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Whether an iframe embeds from well known embed hosts only (data/known-embed-hosts.php).
	 *
	 * The real src and every other attribute ending in src that carries a host have to point to such a host. A tag with
	 * srcdoc, an event handler attribute or an opaque URL in an attribute ending in src is never a plain embed: it
	 * carries its own content or code. Neither is a tag whose opening part does not end inside the match.
	 *
	 * @param string $tag_content Complete tag.
	 * @return bool
	 */
	private function is_known_embed_tag( $tag_content ) {
		$attributes = self::tag_attributes( $tag_content, $closed );
		if ( ! $closed ) {
			return false;
		}
		foreach ( $attributes as $attribute ) {
			if ( $attribute[0] === 'srcdoc' || strpos( $attribute[0], 'on' ) === 0 || ( substr( $attribute[0], -3 ) === 'src' && $this->is_opaque_url( $attribute[1] ) ) ) {
				return false;
			}
		}

		$src = self::tag_src( $tag_content );
		if ( $src === null || $this->extract_host_from_src( $src ) === null ) {
			return false;
		}
		foreach ( $this->hosted_src_values( $tag_content ) as $source ) {
			if ( ! $this->is_known_embed_source( $source ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Whether one URL points to a well known embed host, below the path of its entry when the entry has one
	 * (DbWhitelistManager::url_matches_entry()).
	 *
	 * @param string $src Normalised URL with a host.
	 * @return bool
	 */
	private function is_known_embed_source( $src ) {
		if ( $this->known_embed_hosts === null ) {
			$this->known_embed_hosts = (array) include dirname( __DIR__, 2 ) . '/data/known-embed-hosts.php';
		}
		foreach ( $this->known_embed_hosts as $entry ) {
			if ( DbWhitelistManager::url_matches_entry( $src, (string) $entry ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * @var array<int, string>|null Known embed hosts, loaded on first use.
	 */
	private $known_embed_hosts = null;

	/**
	 * Confirms a LIKE prefilter hit of the eval/base64 patterns as a real function call (word boundary check).
	 *
	 * "retrieval(" or "encodebase64_decodex" are no findings. Other pattern keys (script_tag, iframe_tag) run through their
	 * own regexes and pass unchanged.
	 *
	 * @param string $pattern_key Pattern key.
	 * @param string $content     Content to check.
	 * @return bool True when the hit is a real function call.
	 */
	private function confirm_function_call_match( $pattern_key, $content ) {
		if ( $pattern_key === 'eval_function' || $pattern_key === 'eval' ) {
			return preg_match( '/(?<![A-Za-z0-9_$])eval\s*\(/', $content ) === 1;
		}

		if ( $pattern_key === 'base64_decode' ) {
			return preg_match( '/(?<![A-Za-z0-9_])base64_decode\s*\(/i', $content ) === 1;
		}

		return true;
	}

	/**
	 * Checks whether a <script> or <iframe> tag counts as harmless.
	 *
	 * Rules:
	 * - Tag with src: a relative or own (site host) src and a src pointing to a safe CDN domain are harmless; any other
	 * external src stays a finding, so does any opaque URL (is_opaque_url()) in an attribute ending in src, srcdoc and any
	 * event handler attribute.
	 * - Inline script without src: only a finding when a secondary indicator is present (eval(, atob(, fromCharCode, which
	 * also covers String.fromCharCode, or document.write(unescape).
	 * - Iframe without src: stays a finding (not verifiable, for example srcdoc).
	 *
	 * @param string $tag_content Complete tag content (including the opening and closing tag).
	 * @param string $pattern_key Pattern key ('script_tag' | 'iframe_tag').
	 * @return bool True when the tag must NOT produce a finding.
	 */
	private function is_benign_embed_tag( $tag_content, $pattern_key ) {
		/** A tag whose opening part does not end inside the match hides attributes from this check. */
		$attributes = self::tag_attributes( $tag_content, $closed );
		if ( ! $closed ) {
			return false;
		}

		/**
		 * Code or content behind a scheme such as data: or javascript:, or a host parse_url cannot read, keeps the finding; so
		 * do srcdoc and event handlers, which carry their own content or code whatever host the sources name.
		 */
		foreach ( $attributes as $attribute ) {
			if ( $attribute[0] === 'srcdoc' || strpos( $attribute[0], 'on' ) === 0 || ( substr( $attribute[0], -3 ) === 'src' && $this->is_opaque_url( $attribute[1] ) ) ) {
				return false;
			}
		}

		/** Any attribute ending in src that loads from a foreign host (data-src of lazy loaders included) keeps the finding. */
		foreach ( $this->hosted_src_values( $tag_content ) as $source ) {
			$host = (string) $this->extract_host_from_src( $source );
			if ( ! $this->is_same_site_host( $host ) && ! $this->whitelist_manager->isSafeCdnHost( $host ) ) {
				return false;
			}
		}

		/** An empty, relative, own or safe CDN src: no external reload path. */
		if ( self::tag_src( $tag_content ) !== null ) {
			return true;
		}

		if ( $pattern_key === 'script_tag' ) {
			return ! self::has_code_indicator( $tag_content );
		}

		return false;
	}

	/**
	 * Extracts the host from a src attribute value.
	 *
	 * Supports absolute URLs (http/https) and protocol relative URLs (//host/...); relative paths return null.
	 *
	 * @param string $src src attribute value.
	 * @return string|null Host (lowercase), or null for a relative path.
	 */
	private function extract_host_from_src( $src ) {
		$parsed = parse_url( $src );
		if ( is_array( $parsed ) && isset( $parsed['host'] ) && $parsed['host'] !== '' ) {
			return strtolower( $parsed['host'] );
		}

		return null;
	}

	/**
	 * @var string|null Cached own site host (without the www prefix).
	 */
	private $site_host_cache = null;

	/**
	 * Checks whether a host belongs to the own site (with or without the www prefix).
	 *
	 * @param string $host Hostname (lowercase)
	 * @return bool True when the host is the own site host.
	 */
	private function is_same_site_host( $host ) {
		if ( $this->site_host_cache === null ) {
			$site_host             = wp_parse_url( get_site_url(), PHP_URL_HOST );
			$bare                  = is_string( $site_host ) ? strtolower( $site_host ) : '';
			$stripped              = preg_replace( '/^www\./', '', $bare );
			$this->site_host_cache = is_string( $stripped ) ? $stripped : $bare;
		}

		if ( $this->site_host_cache === '' ) {
			return false;
		}

		$stripped_host = preg_replace( '/^www\./', '', $host );
		if ( ! is_string( $stripped_host ) ) {
			$stripped_host = $host;
		}

		return $stripped_host === $this->site_host_cache;
	}

	/**
	 * Options pattern configuration (public for the ScanController).
	 *
	 * @return array<string, array<string, string|bool>> Pattern definitions (key => config).
	 */
	public function get_option_patterns() {
		return array(
			'eval'               => array(
				'pattern'     => 'eval(',
				'description' => 'Eval() function found in option value',
				'severity'    => 'critical',
			),
			'base64_decode'      => array(
				'pattern'     => 'base64_decode',
				'description' => 'Base64_decode function found in option value',
				'severity'    => 'high',
			),
			'backdoor_transient' => array(
				'pattern'     => '_transient_%backdoor%',
				'description' => 'Suspicious backdoor transient found',
				'severity'    => 'critical',
				'name_check'  => true,
			),
		);
	}

	/**
	 * Loads a batch of options through keyset pagination (chunk scanning).
	 *
	 * @param array<string, string|bool> $pattern_data Pattern configuration (entry from get_option_patterns()).
	 * @param int                         $after_id     Only options with an option_id greater than after_id.
	 * @param int                         $limit        Batch size.
	 * @return array<int, object> Option rows (stdClass) in ascending option_id order.
	 */
	public function fetch_options_batch( $pattern_data, $after_id, $limit = 500 ) {
		$wpdb = $this->wpdb;
		if ( ! empty( $pattern_data['name_check'] ) ) {
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table names are wpdb properties, every value is bound through prepare(); a scan reads the live rows, a cache would hide a change
			$results = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT option_id, option_name, option_value
					FROM {$wpdb->options}
					WHERE option_id > %d
					AND option_name LIKE %s
					ORDER BY option_id ASC
					LIMIT %d",
					(int) $after_id,
					/** The % of a name pattern stay wildcards, only the literal parts (with their _) are escaped. */
					'%' . implode( '%', array_map( array( $wpdb, 'esc_like' ), explode( '%', (string) $pattern_data['pattern'] ) ) ) . '%',
					(int) $limit
				)
			);
		} else {
			$results = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT option_id, option_name, option_value
					FROM {$wpdb->options}
					WHERE option_id > %d
					AND option_value LIKE %s
					ORDER BY option_id ASC
					LIMIT %d",
					(int) $after_id,
					'%' . $wpdb->esc_like( $pattern_data['pattern'] ) . '%',
					(int) $limit
				)
			);
		}
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		return is_array( $results ) ? $results : array();
	}

	/**
	 * Inspects a single option against a pattern (extracted per-row inspection, public for the ScanController; behavior
	 * identical to the single pass).
	 *
	 * @param object                      $option       Option-Row (option_id, option_name, option_value)
	 * @param string                      $pattern_key  Pattern key.
	 * @param array<string, string|bool>  $pattern_data Pattern configuration.
	 * @return array<string, mixed>|null Finding, or null (whitelisted, known plugin or verified by the central service).
	 */
	public function inspect_option_row( $option, $pattern_key, $pattern_data ) {
		/**
		 * Keyed by the option name: a transient written again gets a new option_id and keeps its approval. Keys by option_id
		 * (before 1.0.7) are moved to the name once, when DbWhitelistManager first loads.
		 */
		$finding_key = 'option_' . $option->option_name . '_' . $pattern_key;

		if (
			$this->whitelist_manager->is_whitelisted( $finding_key ) ||
			$this->whitelist_manager->is_default_whitelisted( $finding_key, $option->option_name )
		) {
			return null;
		}

		if ( $this->is_known_plugin_option( $option->option_name ) ) {
			return null;
		}

		/**
		 * Precision stage: the eval/base64 patterns are only flagged for a decode-and-execute combination; a bare base64_decode
		 * or eval( in an option value is no finding. The name check backdoor_transient stays unchanged (high precision).
		 */
		if ( ! $this->is_suspicious_option_value( $pattern_key, (string) $option->option_value ) ) {
			return null;
		}

		/**
		 * Content fingerprint: excerpt of the option value, additive fields plus the feed tier (approved suppresses, malware
		 * escalates).
		 */
		$fingerprint_info = $this->evaluate_content_fingerprint(
			(string) $option->option_value,
			$pattern_data['severity']
		);
		if ( $fingerprint_info['suppressed'] ) {
			return null;
		}

		return array(
			'type'                   => 'suspicious_option',
			'pattern'                => $pattern_key,
			'severity'               => $fingerprint_info['severity'],
			'description'            => $pattern_data['description'],
			'option_id'              => $option->option_id,
			'option_name'            => $option->option_name,
			'option_value_preview'   => $this->get_value_preview( $option->option_value ),
			'whitelist_key'          => $finding_key,
			'matched_content'        => $fingerprint_info['matched_content'],
			'content_fingerprint'    => $fingerprint_info['content_fingerprint'],
			'customer_note'          => $fingerprint_info['customer_note'],
			'feed_confirmed_malware' => $fingerprint_info['feed_confirmed_malware'],
		);
	}

	/**
	 * Distance (in characters) within which decode and execute tokens must occur together for an option value to count as a
	 * finding.
	 */
	private const OPTION_COMBO_WINDOW = 300;

	/**
	 * Checks whether an option value is really suspicious for the eval/base64 patterns.
	 *
	 * A finding only results from a decode-and-execute combination:
	 * - base64_decode within 300 characters of eval(, assert(, create_function(, call_user_func or preg_replace with the /e
	 * modifier
	 * - OR eval( with a superglobal ($_POST|$_GET|$_REQUEST|$_COOKIE) nearby.
	 *
	 * Other patterns (for example backdoor_transient, the name check) stay suspicious unchanged.
	 *
	 * @param string $pattern_key Pattern key.
	 * @param string $value       Option value
	 * @return bool True when the value should produce a finding.
	 */
	private function is_suspicious_option_value( $pattern_key, $value ) {
		if ( $pattern_key !== 'eval' && $pattern_key !== 'base64_decode' ) {
			return true;
		}

		$needle     = 'base64_decode';
		$needle_len = strlen( $needle );
		$offset     = 0;
		while ( ( $pos = stripos( $value, $needle, $offset ) ) !== false ) { // phpcs:ignore Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition -- offset scan loop
			$window_start = max( 0, $pos - self::OPTION_COMBO_WINDOW );
			$window       = (string) substr( $value, $window_start, ( $pos - $window_start ) + $needle_len + self::OPTION_COMBO_WINDOW );

			foreach ( array( 'eval(', 'assert(', 'create_function(', 'call_user_func' ) as $exec_token ) {
				if ( stripos( $window, $exec_token ) !== false ) {
					return true;
				}
			}

			if ( $this->window_has_preg_replace_eval( $window ) ) {
				return true;
			}

			$offset = $pos + $needle_len;
		}

		$needle     = 'eval(';
		$needle_len = strlen( $needle );
		$offset     = 0;
		while ( ( $pos = stripos( $value, $needle, $offset ) ) !== false ) { // phpcs:ignore Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition -- offset scan loop
			$window_start = max( 0, $pos - self::OPTION_COMBO_WINDOW );
			$window       = (string) substr( $value, $window_start, ( $pos - $window_start ) + $needle_len + self::OPTION_COMBO_WINDOW );

			if ( preg_match( '/\$_(POST|GET|REQUEST|COOKIE)\b/', $window ) === 1 ) {
				return true;
			}

			$offset = $pos + $needle_len;
		}

		return false;
	}

	/**
	 * Checks whether a text window contains a preg_replace call with the /e modifier (decode-and-execute indicator).
	 *
	 * @param string $window Text window around the base64_decode hit.
	 * @return bool True when preg_replace with the /e modifier was found.
	 */
	private function window_has_preg_replace_eval( $window ) {
		if ( stripos( $window, 'preg_replace' ) === false ) {
			return false;
		}

		if ( preg_match( '/preg_replace\s*\(\s*(["\'])(.*?)\1/is', $window, $pm ) !== 1 ) {
			return false;
		}

		$regex_arg = $pm[2];
		if ( $regex_arg === '' ) {
			return false;
		}

		$delimiter = (string) substr( $regex_arg, 0, 1 );
		if ( $delimiter === '' ) {
			return false;
		}

		$last_delim = strrpos( $regex_arg, $delimiter, 1 );
		if ( $last_delim === false || $last_delim < 1 ) {
			return false;
		}

		$modifiers = (string) substr( $regex_arg, $last_delim + 1 );
		return stripos( $modifiers, 'e' ) !== false;
	}

	/**
	 * Whether an account is the one the installation of the site created: ID 1 and nobody registered before it. On a new
	 * site that is the owner. An account an attacker adds later gets a higher ID, and one written into a free ID 1 is
	 * younger than the other accounts.
	 *
	 * @param object $user Row of the users table.
	 * @return bool
	 */
	private function is_founding_admin( $user ): bool {
		if ( (int) $user->ID !== 1 ) {
			return false;
		}

		$wpdb = $this->wpdb;
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name is a wpdb property, the value is bound through prepare(); a scan reads the live rows
		$older = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->users} WHERE ID <> 1 AND user_registered < %s", $user->user_registered ) );
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		return $older !== null && (int) $older === 0;
	}

	/**
	 * Check for recent admin users
	 *
	 * Public so that the ScanController can run the users category as its own chunk.
	 *
	 * @param int $days Days threshold
	 * @return array Found issues
	 */
	public function check_recent_admin_users( $days = 30 ) {
		$findings = array();

		$date_threshold = date( 'Y-m-d H:i:s', strtotime( "-{$days} days" ) );

		$wpdb = $this->wpdb;
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table names are wpdb properties, every value is bound through prepare(); a scan reads the live rows, a cache would hide a change
		$results = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT u.ID, u.user_login, u.user_email, u.user_registered, u.display_name
				FROM {$wpdb->users} u
				INNER JOIN {$wpdb->usermeta} um ON u.ID = um.user_id
				WHERE u.user_registered > %s
				AND um.meta_key = %s
				AND um.meta_value LIKE %s
				LIMIT 100",
				$date_threshold,
				$wpdb->prefix . 'capabilities',
				'%administrator%'
			)
		);
		// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		if ( ! empty( $results ) ) {
			foreach ( $results as $user ) {
				$finding_key = 'user_' . $user->ID;

				if ( $this->whitelist_manager->is_whitelisted( $finding_key ) || $this->is_founding_admin( $user ) ) {
					continue;
				}

				$email_lower = strtolower( $user->user_email );
				if ( $this->is_trusted_admin_email( $email_lower ) ) {
					continue;
				}

				$severity  = 'medium';
				$site_host = wp_parse_url( get_site_url(), PHP_URL_HOST );
				if ( $site_host ) {
					$site_domain  = preg_replace( '/^www\./', '', $site_host );
					$email_domain = substr( $email_lower, strpos( $email_lower, '@' ) + 1 );
					if ( $email_domain === $site_domain ) {
						$severity = 'low';
					}
				}

				/**
				 * Content fingerprint: user_login plus email, additive fields plus the feed tier (approved suppresses, malware
				 * escalates).
				 */
				$fingerprint_info = $this->evaluate_content_fingerprint(
					$user->user_login . '|' . $user->user_email,
					$severity
				);
				if ( $fingerprint_info['suppressed'] ) {
					continue;
				}

				$findings[] = array(
					'type'                   => 'recent_admin',
					'severity'               => $fingerprint_info['severity'],
					'description'            => 'Administrator account created in last ' . $days . ' days',
					'user_id'                => $user->ID,
					'user_login'             => $user->user_login,
					'user_email'             => $user->user_email,
					'user_registered'        => $user->user_registered,
					'display_name'           => $user->display_name,
					'whitelist_key'          => $finding_key,
					'matched_content'        => $fingerprint_info['matched_content'],
					'content_fingerprint'    => $fingerprint_info['content_fingerprint'],
					'customer_note'          => $fingerprint_info['customer_note'],
					'feed_confirmed_malware' => $fingerprint_info['feed_confirmed_malware'],
				);
			}
		}

		return $findings;
	}

	/**
	 * Check for suspicious cron jobs
	 *
	 * Public so that the ScanController can run the crons category as its own chunk.
	 *
	 * @return array Found issues
	 */
	public function check_suspicious_crons() {
		$findings = array();

		$cron_option = get_option( 'cron' );

		if ( empty( $cron_option ) || ! is_array( $cron_option ) ) {
			return $findings;
		}

		$suspicious_patterns = array( 'eval', 'base64_decode', 'system', 'exec', 'shell_exec' );

		foreach ( $cron_option as $timestamp => $cron_array ) {
			if ( ! is_array( $cron_array ) ) {
				continue;
			}

			foreach ( $cron_array as $hook => $details ) {
				if ( ! is_array( $details ) ) {
					continue;
				}

				/**
				 * Plugin owned crons are never reported as findings: otherwise every scan would trigger a blocking verification call to
				 * the central service for the own hook.
				 */
				if ( $this->has_own_prefix( $hook ) ) {
					continue;
				}

				$hook_serialized = maybe_serialize( $details );

				foreach ( $suspicious_patterns as $pattern ) {
					/**
					 * Only a call counts, never a substring: a plain stripos() flagged hooks such as
					 * mainwp_child_system_monitor_cron as critical because their name contains "system".
					 */
					if ( 1 === preg_match( '/\b' . preg_quote( $pattern, '/' ) . '\s*\(/i', $hook . "\n" . $hook_serialized ) ) {
						$finding_key = 'cron_' . md5( $hook . $timestamp );

						if (
							$this->whitelist_manager->is_whitelisted( $finding_key ) ||
							$this->whitelist_manager->is_default_whitelisted( $finding_key, $hook )
						) {
							continue;
						}

						$cron_details = $this->extract_cron_details( $hook, $details, $timestamp );

						if ( $this->is_known_plugin_cron_callback( $cron_details['callback'] ) ) {
							break;
						}

						/**
						 * Content fingerprint: hook name plus serialized args, additive fields plus the feed tier (approved suppresses; the
						 * severity is already critical here).
						 */
						$fingerprint_info = $this->evaluate_content_fingerprint(
							$hook . '|' . $hook_serialized,
							'critical'
						);
						if ( $fingerprint_info['suppressed'] ) {
							break;
						}

						$findings[] = array(
							'type'                   => 'suspicious_cron',
							'severity'               => $fingerprint_info['severity'],
							'description'            => 'Suspicious pattern found in cron job',
							'hook'                   => $hook,
							'timestamp'              => $timestamp,
							'scheduled_time'         => date( 'Y-m-d H:i:s', $timestamp ),
							'pattern_found'          => $pattern,
							'cron_details'           => $cron_details,
							'whitelist_key'          => $finding_key,
							'matched_content'        => $fingerprint_info['matched_content'],
							'content_fingerprint'    => $fingerprint_info['content_fingerprint'],
							'customer_note'          => $fingerprint_info['customer_note'],
							'feed_confirmed_malware' => $fingerprint_info['feed_confirmed_malware'],
						);

						break;
					}
				}
			}
		}

		return $findings;
	}

	/**
	 * Extract detailed information from cron job
	 *
	 * @param string $hook Cron hook name
	 * @param array $details Cron details
	 * @param int $timestamp Schedule timestamp
	 * @return array Extracted details
	 */
	private function extract_cron_details( $hook, $details, $timestamp ) {
		$extracted = array(
			'callback' => 'Unknown',
			'args'     => array(),
			'interval' => 'Unknown',
			'schedule' => 'once',
		);

		foreach ( $details as $detail_key => $detail_value ) {
			if ( is_array( $detail_value ) ) {
				if ( isset( $detail_value['schedule'] ) ) {
					$extracted['schedule'] = $detail_value['schedule'];

					$schedules = wp_get_schedules();
					if ( isset( $schedules[ $detail_value['schedule'] ] ) ) {
						$extracted['interval']         = $schedules[ $detail_value['schedule'] ]['display'];
						$extracted['interval_seconds'] = $schedules[ $detail_value['schedule'] ]['interval'];
					}
				}

				if ( isset( $detail_value['args'] ) && is_array( $detail_value['args'] ) ) {
					$extracted['args'] = $detail_value['args'];
				}
			}
		}

		$wp_cron_hooks = _get_cron_array();
		if ( isset( $wp_cron_hooks[ $timestamp ][ $hook ] ) ) {
			$first_job = reset( $wp_cron_hooks[ $timestamp ][ $hook ] );
			if ( isset( $first_job['schedule'] ) ) {
				$extracted['schedule'] = $first_job['schedule'];
			}
		}

		$callback_info = $this->get_hook_callback_info( $hook );
		if ( ! empty( $callback_info ) ) {
			$extracted['callback'] = $callback_info;
		}

		return $extracted;
	}

	/**
	 * Get callback information for a hook
	 *
	 * @param string $hook Hook name
	 * @return string Callback information
	 */
	private function get_hook_callback_info( $hook ) {
		global $wp_filter;

		if ( ! isset( $wp_filter[ $hook ] ) ) {
			return 'No callback registered';
		}

		$callbacks = array();
		foreach ( $wp_filter[ $hook ]->callbacks as $priority => $functions ) {
			foreach ( $functions as $function_data ) {
				$callback = $function_data['function'];

				if ( is_array( $callback ) ) {
					if ( is_object( $callback[0] ) ) {
						$callbacks[] = get_class( $callback[0] ) . '::' . $callback[1];
					} else {
						$callbacks[] = $callback[0] . '::' . $callback[1];
					}
				} elseif ( is_string( $callback ) ) {
					$callbacks[] = $callback;
				} else {
					$callbacks[] = 'Closure/Anonymous';
				}
			}
		}

		return ! empty( $callbacks ) ? implode( ', ', $callbacks ) : 'Unknown';
	}

	/**
	 * Persist a complete DB scan result (transient + files + cleanup)
	 *
	 * Public persistence entry point, so that the ScanController (chunk scanning) uses exactly the same storage mechanisms
	 * as the single pass: transient last_db_scan (7 days) plus db-scans/<scan_id>.json plus latest_db_scan.json plus cleanup
	 * (keeps 10).
	 *
	 * @param array<string, mixed> $scan_result Scan result in frozen widget contract shape
	 * @return void
	 */
	public function persist_scan_result( $scan_result ) {
		/**
		 * JSON files are the source of truth, ONE transient (new name) serves as a fast status pointer. The legacy transient is
		 * no longer written; all readers go through the getters with a fallback chain.
		 */
		set_transient( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'last_db_scan' ), $scan_result, DAY_IN_SECONDS * 7 );

		$this->save_db_scan_to_file( $scan_result );
		$this->save_latest_db_scan_meta( $scan_result );
		$this->cleanup_old_db_scans();
	}

	/**
	 * Save DB scan results to file
	 *
	 * @param array $scan_result Scan result data
	 * @return bool Success status
	 */
	private function save_db_scan_to_file( $scan_result ) {
		$this->ensure_db_scan_storage();

		$filename = \ReportedIP\Scanner\Engine\Storage\GuardedJson::guardedName( $scan_result['scan_id'] . '.json' );
		$filepath = $this->scan_dir . $filename;

		$json_data = \ReportedIP\Scanner\Engine\Storage\GuardedJson::encode( $scan_result );
		if ( $json_data === null ) {
			\ReportedIP\Scanner\Engine\Runtime::host()->log( 'Malware Scanner DB: Failed to encode scan result to JSON' );
			return false;
		}

		$result = @file_put_contents( $filepath, $json_data );
		if ( $result === false ) {
			\ReportedIP\Scanner\Engine\Runtime::host()->log( 'Malware Scanner DB: Failed to write scan file: ' . $filepath );
			return false;
		}

		return true;
	}

	/**
	 * Save metadata about latest DB scan
	 *
	 * @param array $scan_result Scan result data
	 * @return bool Success status
	 */
	private function save_latest_db_scan_meta( $scan_result ) {
		$this->ensure_db_scan_storage();

		$meta = array(
			'scan_id'        => $scan_result['scan_id'],
			'timestamp'      => $scan_result['timestamp'],
			'status'         => $scan_result['status'],
			'total_findings' => $scan_result['total_findings'],
			'file'           => \ReportedIP\Scanner\Engine\Storage\GuardedJson::guardedName( $scan_result['scan_id'] . '.json' ),
		);

		$filepath  = $this->scan_dir . 'latest_db_scan.php';
		$json_data = \ReportedIP\Scanner\Engine\Storage\GuardedJson::encode( $meta );

		if ( $json_data === null ) {
			return false;
		}

		$result = @file_put_contents( $filepath, $json_data );
		return $result !== false;
	}

	/**
	 * Lists all DB scan reports, guarded (.php) and not yet migrated (.json) stores together.
	 *
	 * @return array<int, string> Absolute file paths.
	 */
	private function list_db_scan_files() {
		$guarded = glob( $this->scan_dir . 'db_scan_*.php' );
		$legacy  = glob( $this->scan_dir . 'db_scan_*.json' );

		return array_merge(
			is_array( $guarded ) ? $guarded : array(),
			is_array( $legacy ) ? $legacy : array()
		);
	}

	/**
	 * Clean up old DB scan files, keeping only the most recent ones
	 *
	 * @param int $keep_count Number of scans to keep
	 */
	private function cleanup_old_db_scans( $keep_count = 10 ) {
		$files = $this->list_db_scan_files();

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

	/**
	 * Last DB scan result: the transient as fast pointer, then the stored files.
	 *
	 * Same read order as the host's former Module::get_last_db_scan_results().
	 *
	 * @return array|false Scan results or false
	 */
	public static function lastResult() {
		$result = get_transient( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'last_db_scan' ) );
		if ( $result !== false ) {
			return $result;
		}

		return ( new self() )->get_last_db_scan_results();
	}

	/**
	 * Get last DB scan results with file-based fallback
	 *
	 * @return array|false Scan results or false
	 */
	public function get_last_db_scan_results() {
		$this->ensure_db_scan_storage();

		$guard = '\\ReportedIP\\Scanner\\Engine\\Storage\\GuardedJson';

		foreach ( array( 'latest_db_scan.php', 'latest_db_scan.json' ) as $meta_name ) {
			$meta_filepath = $this->scan_dir . $meta_name;
			if ( ! file_exists( $meta_filepath ) ) {
				continue;
			}

			$meta_json = @file_get_contents( $meta_filepath );
			if ( $meta_json === false ) {
				continue;
			}

			$meta = $guard::decode( $meta_json );
			if ( ! $meta || ! isset( $meta['file'] ) ) {
				continue;
			}

			/** The pointer can still point to a .json name. */
			$candidateList = array(
				$this->scan_dir . $guard::guardedName( $meta['file'] ),
				$this->scan_dir . $meta['file'],
			);
			foreach ( $candidateList as $scan_filepath ) {
				if ( ! file_exists( $scan_filepath ) ) {
					continue;
				}
				$scan_json = @file_get_contents( $scan_filepath );
				if ( $scan_json === false ) {
					continue;
				}
				$scan_data = $guard::decode( $scan_json );
				if ( $scan_data ) {
					return $scan_data;
				}
			}
		}

		$files = $this->list_db_scan_files();
		if ( ! empty( $files ) ) {
			usort(
				$files,
				function ( $a, $b ) {
					return filemtime( $b ) - filemtime( $a );
				}
			);

			$scan_json = @file_get_contents( $files[0] );
			if ( $scan_json !== false ) {
				$scan_data = $guard::decode( $scan_json );
				if ( $scan_data ) {
					$this->save_latest_db_scan_meta( $scan_data );
					return $scan_data;
				}
			}
		}

		$transient_data = get_transient( \ReportedIP\Scanner\Engine\Runtime::host()->optionName( 'last_db_scan' ) );
		if ( $transient_data !== false ) {
			return $transient_data;
		}

		return false;
	}

	/**
	 * Extract context from post content around pattern match
	 *
	 * Returns the translated text for the report as context and the untranslated snippet that the content fingerprint is
	 * computed from as fingerprint_source (see FINGERPRINT_LINE_FORMAT).
	 *
	 * @param string $content Post content
	 * @param string $pattern Pattern to find
	 * @return array Context information
	 */
	private function extract_post_content_context( $content, $pattern ) {
		$lines         = explode( "\n", $content );
		$matches_found = array();
		$match_count   = 0;

		foreach ( $lines as $line_num => $line ) {
			$pos = stripos( $line, $pattern );
			if ( $pos !== false ) {
				++$match_count;
				if ( count( $matches_found ) < 3 ) {
					$start   = max( 0, $pos - 100 );
					$length  = min( 300, strlen( $line ) - $start );
					$excerpt = substr( $line, $start, $length );

					if ( $start > 0 ) {
						$excerpt = '...' . $excerpt;
					}
					if ( $start + $length < strlen( $line ) ) {
						$excerpt .= '...';
					}

					$matches_found[] = array(
						'line'    => $line_num + 1,
						'excerpt' => $excerpt,
					);
				}
			}
		}

		if ( empty( $matches_found ) ) {
			$pos = stripos( $content, $pattern );
			if ( $pos !== false ) {
				$start   = max( 0, $pos - 150 );
				$length  = 300;
				$excerpt = substr( $content, $start, $length );

				if ( $start > 0 ) {
					$excerpt = '...' . $excerpt;
				}
				if ( $start + $length < strlen( $content ) ) {
					$excerpt .= '...';
				}

				$matches_found[] = array(
					'line'    => 1,
					'excerpt' => $excerpt,
				);
				$match_count     = 1;
			}
		}

		$context_text     = '';
		$fingerprint_text = '';
		foreach ( $matches_found as $match ) {
			// translators: 1: line number, 2: code excerpt around the match.
			$context_text     .= sprintf( __( 'Line %1$d: %2$s', 'reportedip-malware-scanner' ), $match['line'], $match['excerpt'] ) . "\n\n";
			$fingerprint_text .= sprintf( self::FINGERPRINT_LINE_FORMAT, $match['line'], $match['excerpt'] ) . "\n\n";
		}

		if ( $match_count > count( $matches_found ) ) {
			// translators: %d: number of further matches that are not listed.
			$context_text     .= sprintf( _n( '(+%d more occurrence)', '(+%d more occurrences)', $match_count - count( $matches_found ), 'reportedip-malware-scanner' ), $match_count - count( $matches_found ) );
			$fingerprint_text .= sprintf( self::FINGERPRINT_MORE_FORMAT, $match_count - count( $matches_found ) );
		}

		return array(
			'context'            => trim( $context_text ),
			'fingerprint_source' => trim( $fingerprint_text ),
			'line_number'        => ! empty( $matches_found ) ? $matches_found[0]['line'] : 1,
			'match_count'        => $match_count,
		);
	}

	/**
	 * Check if option name belongs to a known plugin
	 *
	 * @param string $option_name Option name
	 * @return bool True if known plugin option
	 */
	private function is_known_plugin_option( $option_name ) {
		$known_prefixes = array(
			'wpseo_',
			'elementor_',
			'wpml_',
			'woocommerce_',
			'jetpack_',
			'acf_',
			'wordfence',
			'rank_math_',
			'gravityforms_',
			'widget_',
			'yoast_',
			'aioseo_',
			'updraftplus_',
			'litespeed',
			'wpcf7_',
			'mailchimp_',
			'mc4wp_',
			'complianz_',
			'cmplz_',
			'redirection_',
			'searchwp_',
			'wpforms_',
			'forminator_',
			'sucuri_',
			'itsec_',
			'all_in_one_wp_security_',
			'fluentform_',
			'fluent_',
			'wp_rocket_',
			'cookiebot_',
			'cookie_notice_',
			'gdpr_',
			'monsterinsights_',
			'exactmetrics_',
			'siteground_',
			'breeze_',
			'w3tc_',
			'_transient_wc_',
			'_transient_jetpack_',
			'_transient_yoast_',
			'wc_',
			'action_scheduler_',
			'as_',
		);

		$option_lower = strtolower( $option_name );
		foreach ( $known_prefixes as $prefix ) {
			if ( strpos( $option_lower, $prefix ) === 0 ) {
				return true;
			}
		}

		return $this->has_own_prefix( $option_lower );
	}

	/**
	 * Check if cron callback belongs to a known plugin
	 *
	 * @param string $callback Callback info string
	 * @return bool True if known plugin callback
	 */
	private function is_known_plugin_cron_callback( $callback ) {
		$known_patterns = array(
			'WooCommerce',
			'Woo_',
			'WC_',
			'Elementor',
			'JEWEILS\\Elementor',
			'Jetpack',
			'jetpack_',
			'WPSEO',
			'Yoast',
			'ACF',
			'acf_',
			'Action_Scheduler',
			'ActionScheduler',
			'as_',
			'Wordfence',
			'wf',
			'RankMath',
			'rank_math',
			'GravityForms',
			'GFFormsModel',
			'WPML',
			'SitePress',
			'UpdraftPlus',
			'updraft_',
			'WPForms',
			'wpforms_',
			'MonsterInsights',
			'monsterinsights_',
			'LiteSpeed',
			'litespeed',
			'WP_Rocket',
			'rocket_',
			'Complianz',
			'cmplz_',
		);

		foreach ( array_merge( $known_patterns, $this->own_prefixes() ) as $pattern ) {
			if ( stripos( $callback, $pattern ) !== false ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Engine cron events, resolved through HostInterface::hookName().
	 *
	 * @var array<int, string>
	 */
	private const OWN_HOOK_EVENTS = array( 'scan', 'db_scan', 'scan_chunk', 'db_scan_chunk', 'digest', 'feed' );

	/**
	 * Engine option keys, resolved through HostInterface::optionName().
	 *
	 * @var array<int, string>
	 */
	private const OWN_OPTION_KEYS = array(
		'chunked_enabled',
		'cron_config_hash',
		'cron_migrated',
		'scans_migrated',
		'scan_state_meta',
		'feed_meta',
		'verdict_epoch',
		'guarded_storage_v3',
		'feed_hashes_purged',
		'verdict_warmup',
		'custom_signatures',
		'db_whitelist',
	);

	/**
	 * Engine transient keys, resolved through HostInterface::optionName(); stored as _transient_<name> rows.
	 *
	 * @var array<int, string>
	 */
	private const OWN_TRANSIENT_KEYS = array(
		'last_scan',
		'last_db_scan',
		'scan_lock',
		'db_scan_lock',
		'core_checksums',
		'verify_cache',
		'verify_failures',
		'lookup_failures',
		'submit_dedup',
		'submit_failures',
		'submit_content_dedup',
		'submit_content_failures',
		'feed_health_notified',
	);

	/**
	 * Prefixes of the host's own options and cron hooks, never reported as findings.
	 *
	 * Defaults to the engine's own hook, option and transient names as the host resolves them. A host with further own
	 * options or hooks adds their prefixes through the reportedip_scanner_own_prefixes filter.
	 *
	 * @return array<int, string>
	 */
	private function own_prefixes() {
		if ( $this->own_prefixes === null ) {
			$host     = \ReportedIP\Scanner\Engine\Runtime::host();
			$prefixes = array();
			foreach ( self::OWN_HOOK_EVENTS as $event ) {
				$prefixes[] = $host->hookName( $event );
			}
			foreach ( self::OWN_OPTION_KEYS as $key ) {
				$prefixes[] = $host->optionName( $key );
			}
			foreach ( self::OWN_TRANSIENT_KEYS as $key ) {
				$name = $host->optionName( $key );
				if ( $name !== '' ) {
					$prefixes[] = '_transient_' . $name;
				}
			}
			$prefixes           = (array) apply_filters( 'reportedip_scanner_own_prefixes', $prefixes );
			$this->own_prefixes = array_values(
				array_filter(
					$prefixes,
					static function ( $prefix ) {
						return is_string( $prefix ) && $prefix !== '';
					}
				)
			);
		}

		return $this->own_prefixes;
	}

	/**
	 * Is the address on a mail domain the host trusts for new administrators?
	 *
	 * The engine trusts no domain. A host lists its team domains through the reportedip_scanner_trusted_admin_domains filter
	 * (for example example.com).
	 *
	 * @param string $email Lower-case mail address.
	 * @return bool
	 */
	private function is_trusted_admin_email( $email ) {
		foreach ( (array) apply_filters( 'reportedip_scanner_trusted_admin_domains', array() ) as $domain ) {
			$domain = ltrim( strtolower( trim( (string) $domain ) ), '@' );
			if ( $domain === '' ) {
				continue;
			}
			$suffix = '@' . $domain;
			if ( substr( (string) $email, -strlen( $suffix ) ) === $suffix ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Does the name start with one of the host's own prefixes?
	 *
	 * @param string $name Option name or cron hook.
	 * @return bool
	 */
	private function has_own_prefix( $name ) {
		foreach ( $this->own_prefixes() as $prefix ) {
			if ( stripos( (string) $name, $prefix ) === 0 ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Get value preview (truncated)
	 *
	 * @param string $value Full value
	 * @return string Preview
	 */
	private function get_value_preview( $value ) {
		if ( strlen( $value ) > 200 ) {
			return substr( $value, 0, 200 ) . '...';
		}
		return $value;
	}
}
