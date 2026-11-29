<?php
/**
 * Content fingerprints for database scan findings.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Database
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Database;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Creates stable content fingerprints for database scan findings.
 *
 * Normalizes matched content snippets from the database scanner so that the same injected code produces the same
 * fingerprint across sites and locations: whitespace collapse, replacement of the own host (including www and scheme
 * variants) with the placeholder {SITE_URL}, then lowercasing.
 */
class FindingNormalizer {

	/**
	 * Maximum input length in characters: longer content is hard capped before normalization, so fingerprints stay stable
	 * regardless of the truncation details of the callers.
	 */
	public const INPUT_CAP = 2000;

	/**
	 * Placeholder that replaces all variants of the own host. After the final lowercasing it appears in the normalized
	 * string as "{site_url}".
	 */
	public const SITE_URL_PLACEHOLDER = '{SITE_URL}';

	/**
	 * Normalizes a content snippet for fingerprint creation.
	 *
	 * Steps: cap to 2000 characters, trim, collapse whitespace runs into a single space, replace own host variants (full
	 * home_url() string, scheme plus optional www, bare host with and without www) case-insensitively with {SITE_URL} BEFORE
	 * lowercasing, then strtolower.
	 *
	 * @param string $content Matched content excerpt.
	 * @return string Normalized string.
	 */
	public function normalize( string $content ): string {
		$content = mb_substr( $content, 0, self::INPUT_CAP );
		$content = trim( $content );

		/**
		 * Byte based collapse without the /u modifier: preg_replace with /u would return null for invalid UTF-8, and whitespace
		 * is ASCII anyway.
		 */
		$collapsed = preg_replace( '/\s+/', ' ', $content );
		if ( is_string( $collapsed ) ) {
			$content = $collapsed;
		}

		$content = $this->replaceSiteHost( $content );

		return strtolower( $content );
	}

	/**
	 * Computes the content fingerprint of a snippet.
	 *
	 * The return value is the bare 32 character hex MD5 of the normalized content. The prefix "dbv2:" is NOT part of the
	 * fingerprint: only consumers (FindingsLedger) use it as a key prefix in the ledger store.
	 *
	 * @param string $content Matched content excerpt.
	 * @return string 32 character hex MD5 fingerprint.
	 */
	public function fingerprint( string $content ): string {
		return md5( $this->normalize( $content ) );
	}

	/**
	 * Derives the display identifier of a database finding from the existing finding fields (post:ID / option:name /
	 * user:login / cron:hook).
	 *
	 * The identifier is a pure display attribute, never a key.
	 *
	 * @param string               $category Category (posts|options|users|crons).
	 * @param array<string, mixed> $finding  Finding-Item.
	 * @return string Identifier, or the whitelist_key as fallback.
	 */
	public static function identifierFor( string $category, array $finding ): string {
		switch ( $category ) {
			case 'posts':
				if ( isset( $finding['post_id'] ) ) {
					return 'post:' . $finding['post_id'];
				}
				break;
			case 'options':
				if ( isset( $finding['option_name'] ) ) {
					return 'option:' . $finding['option_name'];
				}
				break;
			case 'users':
				if ( isset( $finding['user_login'] ) ) {
					return 'user:' . $finding['user_login'];
				}
				break;
			case 'crons':
				if ( isset( $finding['hook'] ) ) {
					return 'cron:' . $finding['hook'];
				}
				break;
		}

		return isset( $finding['whitelist_key'] ) ? (string) $finding['whitelist_key'] : '';
	}

	/**
	 * Returns the pattern ID of a database finding (the field differs per category: posts/options carry 'pattern', crons
	 * 'pattern_found', users only 'type').
	 *
	 * @param array<string, mixed> $finding Finding-Item.
	 * @return string Pattern ID (empty when no field exists).
	 */
	public static function patternIdFor( array $finding ): string {
		foreach ( array( 'pattern', 'pattern_found', 'type' ) as $key ) {
			if ( isset( $finding[ $key ] ) && is_string( $finding[ $key ] ) && $finding[ $key ] !== '' ) {
				return $finding[ $key ];
			}
		}

		return '';
	}

	/**
	 * Replaces all variants of the own site host with the placeholder.
	 *
	 * Order: (1) the full home_url() string, (2) scheme variants (http/https/protocol relative, optional www) by regex, (3)
	 * bare host occurrences (www.host before host, so the www prefix does not stay behind as a remainder). All
	 * case-insensitive.
	 *
	 * @param string $content Content to clean.
	 * @return string Content with the host variants replaced.
	 */
	private function replaceSiteHost( string $content ): string {
		$homeUrl = (string) home_url();
		$host    = wp_parse_url( $homeUrl, PHP_URL_HOST );

		if ( ! is_string( $host ) || $host === '' ) {
			return $content;
		}

		$bareHost = preg_replace( '/^www\./i', '', $host );
		if ( ! is_string( $bareHost ) || $bareHost === '' ) {
			$bareHost = $host;
		}

		if ( $homeUrl !== '' ) {
			$content = str_ireplace( $homeUrl, self::SITE_URL_PLACEHOLDER, $content );
		}

		/**
		 * Scheme variants: https://, http://, protocol relative (//), each with optional www; otherwise http and https
		 * occurrences of the same code would produce different fingerprints.
		 */
		$pattern  = '~(?:https?:)?//(?:www\.)?' . preg_quote( $bareHost, '~' ) . '~i';
		$replaced = preg_replace( $pattern, self::SITE_URL_PLACEHOLDER, $content );
		if ( is_string( $replaced ) ) {
			$content = $replaced;
		}

		return str_ireplace(
			array( 'www.' . $bareHost, $bareHost ),
			self::SITE_URL_PLACEHOLDER,
			$content
		);
	}
}
