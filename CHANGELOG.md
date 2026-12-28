# Changelog

## [1.0.12] - 2026-12-28

### Fixed
- Long lines (`long_line_obfuscation`, `long_line_obfuscation_high_risk`, `php_suspicious_long_line`) are a finding only with a sign of obfuscation in the line: a dangerous or dynamic call in code, text written as escapes, an opaque block in a file that can decode it, or no readable text at all in a file that runs text as code or decodes and stores something. Descriptions, option arrays, translations, markup, certificates and inline pictures are none. The three measure the same thing and no longer confirm each other.
- Calls that old or administrative code uses as well are rated by what they run. `create_function()` and the `/e` modifier with a literal body that only computes (a list of allowed functions, not of forbidden ones) and `passthru()` with the fixed command of a build tool are left out at the standard sensitivity. Code or a command from own variables and `eval` inside a block are medium as long as no request data, option, session, decoder or remote source is nearby or behind the variable. Everything else keeps its severity.
- `php_backdoor_preg_replace_e` reads the modifiers instead of any letter `e` behind a slash, so `'/<\/details>/'` is no finding any more; a pattern joined from several strings still is.
- `php_obfuscate_chr_concat`, `php_obfuscate_chr_underscore`, `php_obfuscate_array_access_concat`, `php_obfuscate_infection_marker` and `php_backdoor_base64_decode_concat` leave out file heads of PDF and picture libraries, barcode tables, hex colors, regex groups, plain word comments, inline pictures, keys and signatures.
- PHP files in uploads that cannot do anything (logs that end themselves, font metrics, icon maps, plain text), compatibility patches of Borlabs Cookie, demo pages of Avada and adapters of Redux are no `php_in_uploads` finding.
- A `wp-config.php` inside a plugin or theme is no finding when it only sets constants (backup plugins ship such a template), and low when it is a page whose PHP only computes and prints; in uploads it is always high.
- The administrator created by the installation of a new site is no `recent_admin` finding.
- `binary_string` needs at least 16 bytes and four different ones; bit masks are none.

### Added
- Signatures `php_obfuscate_eval_escaped_string` and `php_obfuscate_eval_dynamic_result` (both critical): `eval` or `assert` of a string written as escape sequences, or of the result of a function whose name is in a variable. 78 basic signatures.

## [1.0.11] - 2026-12-12

### Fixed
- The cron check of the database scan flags a hook only when its name or its arguments call `eval`, `base64_decode`, `system`, `exec` or `shell_exec` (the word followed by a parenthesis). Before, a plain substring match reported harmless hooks as critical, among them `mainwp_child_system_monitor_cron` of MainWP Child on every site it runs on.

## [1.0.10] - 2026-12-02

### Fixed
- Multisite: a site no longer resumes or runs a scan another site started. The scan state records its site (`blog_id`); `resumeLostChunks()` and `runChunk()` leave a state of another site alone, so a sub site whose WP-Cron fires plans no chunk of the main site's scan and never scans its own tables under the cursor of the main site's database scan. The database scan of a sub site keeps its state and lock in files of its own (`db-scan-state-<id>`, `db-scan-<id>.lock`), so the database scans of several sites run side by side instead of turning each other away as "already running". The file scan keeps one state per network. A state written by an earlier version carries no site: on a network no site runs it and it ends as stale (the scan starts again on its next schedule), outside a network it stays the site's.
- `storage size` and `storage prune` treat a directory they cannot list as empty; before, `size` walked such a directory again as its own child until the path got too long.

### Changed
- `composer.json` requires `ext-mbstring`: a host without it gets a Composer error instead of a fatal error in the scan.

## [1.0.9] - 2026-12-02

### Added
- Filter `reportedip_scanner_network_owns_file_scan` (default `true`) and `ScanController::defersFileScan()`: a host whose plugin is not active on the main site of a network returns `false`, then a sub site keeps and runs its own scheduled file scan as before 1.0.8.

### Changed
- Doctor `cron`: a sub site that leaves the scheduled file scan to the main site needs no own file scan event; the row stays ok and says "Next file scan on the main site". A missing scan advises `scan schedule` without a frequency, so the configured frequency of the database scan stays.
- `scan schedule` on such a sub site reports the database scan it planned instead of failing for the missing file scan.

## [1.0.8] - 2026-12-02

### Added
- `checksums verify --format=json` names the paths behind the counts: `modified_paths` and `added_paths`, at most 50 per package; `modified_files` and `added_files` keep the full count. The table output is unchanged.
- `WhitelistManager::slug_mismatches()`: plugins whose folder holds another package than the wordpress.org plugin of their name, from the cached sets only.

### Changed
- The weekly overview follows `auto_email` like the immediate and the priority mail: with mails off nothing goes out.
- Multisite: one scheduled file scan per network. The sites share the file tree and the findings ledger, so a scheduled (`cron`) file scan only runs on the main site; on a sub site it removes its own file scan event the first time it fires and does nothing. Manual file scans and the database scans of every site run as before. The scheduled file scan uses the settings of the main site: when it leaves uploads out, `uploads/sites/<n>` of the sub sites stays out too.
- `checksums verify`: the `wp-config-sample.php` of an English core package on a site in another language is also compared with the core set of the site language (asked once, cached for a day), so the localized sample of an earlier install is no change. Without that set, on an English site and for a localized package it stays modified.
- `checksums verify`: a plugin folder that holds another package than the wordpress.org plugin of its name (a vendor build that reuses a closed wordpress.org slug) is `no_checksums` with the reason `slug_mismatch` and a warning, instead of `modified`. All three must hold: the update data of WordPress does not list the folder as `w.org/plugins/<slug>`, no plugin header names wordpress.org (Plugin URI, Author URI, Update URI), and more than half of the PHP files of the wordpress.org set are missing from the folder (deleted styles, images or language files do not count). A forged header on an intact package keeps the comparison. Its PHP files that differ from the set are still listed as modified and make the command exit with 1, like a modified package. The scan itself is unchanged: the set stays in use, the files run through signatures and heuristics, a file the set does not list keeps its severity. The doctor row `wporg` names such plugins and warns, with the command that lists their differing files; it reads a cached set only for plugins neither the update data nor a header ties to wordpress.org.

## [1.0.7] - 2026-12-02

### Added
- `ScanController::resumeLostChunks()` plans the next chunk of a running file or database scan again when its WP-Cron event got lost (a plugin that rewrites the cron option drops single events). It only plans, once per scan: a scan whose event exists and a scan whose chunk holds the lock are skipped, the check repeats under the lock. A host calls it on admin and cron requests.
- `WhitelistManager::checksums_pending_for()`: a wordpress.org plugin (update data `w.org/plugins/<slug>`, its listed version not older than the installed one) whose release got its first "no set" answer within two days waits for the set. The window counts from that first answer per plugin, kept across versions and expired markers in `checksums/plugins/<slug>.since` until wordpress.org delivers a set for any version, not from file times; a version wordpress.org does not know and a main file dated in the future never wait. Its flagged files get `verify_reason` `checksums_pending` and `verify_status` `unverified` like the files of a package skipped by the per-scan cap, and the package counts in `verification.checksums_pending`; signatures and heuristics run as before, a hit of the categories `backdoor` and `shell`, a feed hash and `scan_aborted` are untouched. `checksums verify` shows such a plugin as `no_checksums` with reason `checksums_pending`, the doctor row `last_scan` names the waiting packages.

### Changed
- `php_backdoor_passthru` matches the function only: `fpassthru()`, methods (`->passthru(`, `::passthru(`), variables and longer names no longer hit. A feed entry with the same ID still replaces the bundled pattern.
- A single high signature of the category `obfuscation` with no further hit in the file is capped at medium (Rule 2b): string building with `chr()` or array lookups alone matched PDF libraries and regex code. Only in a package without a checksum set or in a file its set lists; a file dropped into a package with a set, critical obfuscation, the categories `backdoor` and `shell`, every signature with `backdoor` or `shell` in its ID, feed hashes and every file with a second hit keep their severity.
- A "no checksum set" answer (404) is kept for two hours instead of a day, plugins and themes alike, so the set of a new release is fetched on the same day.
- Doctor `open_findings`: open findings that are all `low` keep the row `ok` with their number; medium and high warn, critical fails as before.
- Doctor `cron`: a running scan without a planned next chunk for more than five minutes, or without progress for more than 30 minutes, counts as overdue with its chunk hook and the time since its last progress.
- An option finding is approved by its option name (`option_<name>_<pattern>`), so the approval survives a transient written again under a new `option_id`. This is a deliberate trade-off: the approval also survives deleting the option and creating it again with other content under the same name. Keys by `option_id` move to the name once, on the first load of the database whitelist (flag option `db_whitelist_option_names`); a key whose option is gone is dropped. Later loads ask the database nothing, so an option named only with digits is never mistaken for an old key.

## [1.0.6] - 2026-12-01

### Added
- Eight bundled signatures for web shells seen in the wild: a bare request parameter that logs the caller in as the first administrator (high, a development login helper can look alike), an upload stored under the name the client sent, a shell started with a command from a variable, the markers of two known web shells (a file manager with a terminal and a family behind a fake 403 login), a browser shell console, a crawler check (a crawler word such as googlebot or bingbot, not robots or bottom) that serves remotely fetched content and stops (SEO cloaking, also in changed core files) and a payload unpacked through base64, reversal and hex decoding. The bundled set grows from 68 to 76.
- `checksums verify` names PHP files in `wp-admin` and `wp-includes` that the core release does not ship (column `added_files`, warning `not in the release`) and counts core as modified with them. The `.l10n.php` language packs in `wp-includes/languages` and `WP_LANG_DIR` and files PHP does not run stay out; any other PHP file there counts.
- `checksums verify` exits with 3 when nothing is modified but at least one package was unreachable.
- Signature matches carry the `category` of their signature.
- `WhitelistManager::is_known_package_path()` tells whether wordpress.org could vouch for a file.
- The verification block of a file result carries `checksums_unavailable` (number of findings) and `checksums_unavailable_reason` when wordpress.org did not answer; `WhitelistManager::get_checksum_outage_reason()` returns the reason.
- Theme checksums from a provider: `Contracts\ThemeChecksumsInterface` (`themeChecksums( $slug, $version )`, status `ok`, `none` or `unavailable`) and `WhitelistManager::set_theme_checksums_provider()`. With a provider theme files are compared like plugin files: the scan clears an original file (source `wp_theme`), caps a signature hit in a changed file of a theme with a set at medium, and a checksum outage caps only paths of a set (never `backdoor`, `shell`, feed hashes or `scan_aborted`). `checksums verify` compares themes (`verified`, `modified`, code files outside the set as `added`). Sets are cached as `checksums/themes/<slug>-<version>.json` for a week, a "none" answer as `.fail` for a day. Child themes and themes without a version are never asked for. Without a provider everything stays as before: themes are `no_checksums`, only checked for findings.
- `checksums verify` has the column `reason` (`no_provider`, `child_theme`, `no_version`, `not_listed`) and, without a provider, a line that themes are checked for findings only (filter `reportedip_scanner_theme_checksums_note`).
- Doctor row `themes`: without a provider "checked for findings only; theme checksums need the Business plan", with one how many themes have a set at hand. No request. `WhitelistManager::theme_checksum_state()` returns the counts.

### Changed
- Kept core sets: writing the set of a new release or locale leaves only it and the set used before it in `checksums/core/`; a kept set is decoded once per `WhitelistManager` instance.
- The alert mails read sober. Subjects follow one pattern: `[example.com] Malware Scanner: 2 files to review`, `... confirmed findings in 2 files` (only with a malware verdict of the central service), `... scan stopped at 1 file` (only files the scan stopped at), `database entries` for database findings, `... weekly overview of open findings`. No `[URGENT]`, no "Suspected attack", no words in capitals. The text says what was found, how certain each finding is (confirmed, unconfirmed, unchecked, with counts) and the next steps for exactly these groups; the priority mail with a verdict only adds a backup step. The report below the mail and the weekly overview drop their capital headings and severities (`Critical (2):`, `[high]`). When and to whom a mail goes is unchanged.

### Fixed
- A signature hit in a comment or string no longer hides a real hit that starts inside it: the next candidate is searched from one byte after the start of the last hit instead of its end, so a pattern spanning several lines that begins in a bait comment still finds the code behind it (at most 25 candidates as before).
- The medium cap for a signature hit in a package with a checksum set applies only when the set lists exactly that path and no hit is `backdoor`, `shell`, a feed hash or `scan_aborted`. A web shell dropped into a plugin or theme folder, or one in a changed original file, keeps its severity.
- Theme files are matched to their theme by its stylesheet directory, so themes in a folder registered with `register_theme_directory()` are compared in their own folder; a theme whose folder is missing is `no_checksums` (`no_folder`) without a request. File keys of the theme provider with `..`, a backslash or a leading slash are dropped. The doctor row `themes` and the line of `checksums verify` can be worded by the host through `reportedip_scanner_theme_checksums_note` (context `doctor` or `cli`).
- Without any core checksum set, no core path counts as one wordpress.org could vouch for: a checksum outage no longer caps a hit in an unknown `wp-admin` or `wp-includes` file. Every core set the scanner loads is kept as `checksums/core/<version>-<locale>.json`, and a path that a kept set of any release or locale lists still counts after a core update.
- A cached plugin checksum set counts only for exactly its plugin: `checksums/plugins/<slug>-<version>.json` with a version of digits and dots and an optional letter suffix, so the sets of `contact-form-7` no longer vouch for files of a plugin named `contact` or `contact-form`.
- A file the scan stopped at (`scan_aborted`) is never capped at medium by a checksum outage, like the strong categories.
- The core checksums are fetched for the locale of the installed package (`$wp_local_package`, en_US when unset or not a string) instead of the site language. An English install switched to German, or a de_DE package switched to de_DE_formal, reported `wp-config-sample.php` and `wp-includes/version.php` as modified. A 200 without a set for that locale asks for en_US too.
- The plugin and core checksum URLs and the cache file names encode slug and version; a cache name longer than 200 bytes becomes its md5. A folder with a space or a version header such as `1.0/../x` was sent raw and wrote its 404 marker outside the cache folder.
- A 403 from wordpress.org counts as no checksums only when slug or version hold characters outside `A-Z a-z 0-9 . _ -` (a name it cannot route); for a plain name it is an outage like 408, 429 and server errors, and the files stay unverified instead of being cleared for a day.
- Without a verdict service, a file finding whose package checksums did not arrive (`verify_reason` `checksums_unavailable`) is capped at medium: a host that cannot reach wordpress.org showed signature hits in unmodified core and plugin files as high or critical. Only a file wordpress.org could vouch for qualifies (a core path of the release, any wp-admin or wp-includes path while no core set is at hand, a plugin path of a set it delivered for this or another version); a foreign file in a package folder, premium code, uploads, root and mu-plugins never wait, and neither does a hit of the categories `backdoor` and `shell` or a feed hash. On a host that never reaches wordpress.org such code stays critical and is mailed.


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
