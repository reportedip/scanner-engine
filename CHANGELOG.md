# Changelog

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
