# Changelog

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
