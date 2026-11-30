# Changelog

## [1.0.5] - 2026-11-30

### Security
- A store file in the old var_export format (up to 6.5.15 of the predecessor) is read with the tokenizer instead of `include`: only literal arrays, strings, numbers, true, false and null count, anything else is refused, so no store file under `wp-content` is ever run as code. The migration into the guarded format stays lossless.

### Fixed
- The URL check of the database scan decodes numeric character references with its own UTF-8 encoder instead of `mb_chr()`, so it runs on hosts without the mbstring extension (WordPress brings `mb_chr()` only from 7.1). The bytes are those of `mb_chr()`, a surrogate or a value past U+10FFFF gives U+FFFD as before.
- The weekly overview and the new-findings block of the mails fall back to `strtoupper()` and `strtolower()` without the mbstring extension instead of ending in a fatal error.
- A state file that cannot be encoded is reported through the host log at level error instead of a direct `error_log()`.

### Changed
- wordpress.org review: the signature file template of `SignatureLinter` is a plain string instead of a nowdoc (the output is byte-identical), the CLI command filter is named literally in `apply_filters()`, and the three prepared queries of the database scan pass `prepare()` straight to `get_results()` on a local `$wpdb`, so Plugin Check reads them as prepared.

## [1.0.4] - 2026-11-30

### Fixed
- A PHP file that only returns literal data, such as the `.l10n.php` translation files of WordPress and the asset manifests of build tools, is no longer reported as obfuscated for its long lines. Only a file that consists of `return`, one literal and `;` counts as data: strings, numbers, true, false, null, strings joined with a dot, and arrays of these. Any call (also of a string, a joined string, a parenthesised expression or an array), name, variable or interpolated string keeps the check. The file is read in place without the tokenizer, so its memory stays flat; a file with more than 200,000 separators keeps the check.
- A file the scan dies on (memory, time, a fatal error) no longer stops the file scan for good: the chunk after a dead one saves its state before each file, and the next chunk skips the file it died on with the finding `scan_aborted` (high, mailed as unconfirmed, the scan status stays warning) and scans the rest. A death after the last file of such a chunk blames no file, and the checksum slugs the chunk found missing survive its death.
- A signature is checked at its first 25 hits without building the list of all hits: 5 MB of a short pattern needed several hundred MB (272 MB on PHP 8.4, 440 MB on 7.4) and now about 5 MB.
- Files up to 128 KB, instead of 512 KB, are tokenized for the comment and string ranges of the signature check; larger files go to the lexer. A file of short tokens costs up to 35 MB at 128 KB (the measured worst case), where 512 KB could kill a chunk on a host with 128M.
- On PHP 7, an attribute `#[...]` is no longer taken for a comment by the signature check, so a call behind it on the same line is checked.

### Changed
- `doctor` names a cloud verifier as AI-assisted verification by the central service.
- Without a verdict service, a database finding with a high or critical pattern hit (not `recent_admin`) is marked `unknown` like a strong file signature, so the alert mail names it.

## [1.0.3] - 2026-11-29

### Fixed
- Database scan with a feed: a lazy loaded embed whose placeholder is a raster `data:image` (gif, png, jpeg, webp) or a file on the own host or a safe CDN is approved again when the whitelist approves the video, as before 1.0.2. A tag is approved when the whitelist approves at least one of its sources and every other source loads from the own host or a safe CDN.
- An inline script with `eval(`, `atob(`, `fromCharCode` or `document.write(unescape` stays a finding even when a code pattern of the whitelist matches it.
- `srcdoc` and event handler attributes keep a tag a finding also when every source loads from the own host or a safe CDN. The feed may list embed hosts such as youtube.com as safe CDN, and that list let `<iframe src="https://www.youtube.com/embed/x" srcdoc="...">` or a script with `onload` code pass the benign stage.

## [1.0.2] - 2026-11-29

### Fixed
- Database scan: the whitelist judges an `<iframe>` or `<script>` only by what it loads. Every attribute ending in `src` that carries a host (the real `src` and the `data-src` of lazy loaders) has to be approved on its own, a script without one by its inline code; `srcdoc`, event handlers and opaque URLs are never approved. Before, a feed pattern for YouTube also matched `data-src="https://www.youtube.com/..."`, and an iframe with that `data-src` and a foreign `src` stayed without a finding.
- Scripts with a source are approved by the script domains only, no longer by a code pattern that happens to match the URL or another attribute.
- Domain entries of type `exact` match the host itself or a subdomain, below the path of the entry, without userinfo, another port or dot segments, no longer any URL that contains the entry as text.
- `doctor` warns about a stalled chunk chain: a chunk event of a running scan due for more than an hour.
- `doctor` advises to check the system cron job when `DISABLE_WP_CRON` is set, instead of opening the site.
- `wp help` shows the short description of `doctor` in one line and names no product.

### Changed
- `DbWhitelistManager::get_default_whitelist()` is back as a deprecated alias of `get_whitelist()` (operator entries only), so a host on `^1.0` does not fail. It and `WhitelistManager::get_all_whitelist()` call `_deprecated_function()` when WordPress provides it.
- New public helper `DbWhitelistManager::url_matches_entry()`.

## [1.0.1] - 2026-11-29

### Fixed
- Lists and exports of the file and the database whitelist carry only what the operator approved on the site, never the entries of a whitelist feed. `WhitelistManager::get_all_whitelist()` returns the operator entries (deprecated, use `get_user_whitelist()`), `DbWhitelistManager::get_default_whitelist()` is gone. The scan still uses the feed.
- `doctor` warns when a planned scanner event (file scan, database scan, weekly overview, feed sync) is due for more than an hour and names the event, instead of calling the cron fine while WP-Cron does not run.

### New
- Filter `reportedip_scanner_doctor_checks`: add-ons append their own rows to the doctor and to the status pages of the hosts. `Doctor::feedRow()` builds the row of a rule feed in the texts of the engine catalog, `Doctor::command()` the next step.

### Changed
- The Composer dist leaves out `bin/`, `tests/` and the configuration of the dev tools.

## [1.0.0] - 2026-11-29

- First release.
