# ReportedIP Scanner Engine

Host independent malware scanner engine for WordPress. It scans the files and
the database of a site in time-boxed chunks, compares core and plugins with the
wordpress.org checksums (wordpress.org publishes none for themes), matches a bundled set of base signatures and
heuristics, keeps a findings ledger, sends alert mails and an overview, renders
reports and ships a complete WP-CLI command set. Everything the engine needs
from its surroundings (settings, names, logging, storage location) comes from a
host through a small interface, so the same code runs inside a plugin of its own
and inside other plugins.

The engine contains no client for a remote review service. Those clients live in
the separate package `reportedip/scanner-cloud`, which plugs into the engine
through its interfaces. Without it the engine works locally: a finding with a
strong signature hit is alerted, everything else waits for the weekly overview.

## Requirements

- PHP 8.1 or newer
- WordPress 6.0 or newer (the engine runs inside a plugin, not standalone)

## Installation

The package is not on Packagist. A host adds the repository of this package as a
Composer repository and requires it:

```
composer config repositories.scanner-engine vcs https://github.com/reportedip/scanner-engine
composer require reportedip/scanner-engine
```

Inside the `reportedip/hive-suite` monorepo the plugin uses a path repository
instead (`../../packages/scanner-engine`).

## Integrating the engine in a host plugin

1. Implement `ReportedIP\Scanner\Engine\Contracts\HostInterface`: settings
   (`setting()`), the stored names of options, transients and cron hooks
   (`optionName()`, `hookName()`), logging, brand name, log prefix, mail
   recipients, the folder name of the host plugin (the scanner skips it) and the
   absolute storage directory.
2. Register the host once per request, before any engine class is used:
   `ReportedIP\Scanner\Engine\Runtime::setHost( $host )`. Without a host the
   engine throws a `LogicException`. Optionally register an event sink with
   `Runtime::setEventSink()` (default: drop every event).
3. Build the scan controller and hand it the optional collaborators:

   ```php
   $whitelist  = new WhitelistManager();
   $controller = new ScanController(
       new ScannerEngine( new SignatureDatabase(), $whitelist ),
       new DatabaseScanner(),
       $whitelist,
       null,
       null,
       $verifier,  // optional VerifierInterface, default NullVerifier
       $verdicts   // optional VerdictProviderInterface, default NullVerdictProvider
   );
   ```

   `WhitelistManager` and `DatabaseScanner` take an optional
   `WhitelistFeedInterface` for centrally maintained whitelists; without one
   there are no feed whitelists.
4. Wire the cron events whose names `hookName()` returns (`scan`, `db_scan`,
   `scan_chunk`, `db_scan_chunk`, `digest`, `schedule`) to
   `ScanController::start( ScanState::KIND_FILE, 'cron' )`, `start( ScanState::KIND_DB, 'cron' )`
   and `runChunk( $kind, $scanId )`. Set a finalize callback with
   `ScanController::setFinalizeCallback()` to update the `FindingsLedger` and mail
   through `NotificationManager::dispatch()` after each scan, and call
   `NotificationManager::sendWeeklyDigest()` from the `digest` event (the free
   scanner plugin in the monorepo is a complete example).
   The engine plans no recurring event itself: the
   action `schedule` fires with `( string $frequency, bool $disabled )` when the
   command `scan schedule` runs, and the host plans its jobs there.
5. Load the translations: the text domain is `reportedip-malware-scanner`
   (`ReportedIP\Scanner\Engine\I18n::DOMAIN`). The engine never loads a catalog
   itself; the host loads `languages/*.mo`.

### WP-CLI

The commands live once in the engine (`ReportedIP\Scanner\Engine\Cli\`). The host
registers them under its own name:

```php
ReportedIP\Scanner\Engine\Cli\Registrar::register( 'my-scanner', static fn(): ScanController => $controller );
```

This defines `wp my-scanner scan run`, `scan status`, `scan abort`, `scan schedule`,
`findings`, `whitelist`, `db-whitelist`, `report`, `checksums verify`,
`signatures`, `storage`, `settings` and `doctor`. Call `register()` on every
request, not only under WP-CLI: outside WP-CLI it only remembers the prefix, so
mails sent from cron can name the command. The filter
`reportedip_scanner_cli_commands` receives the map of command groups before
registration. `scan run` exits with 0 (no finding at or above `--fail-on`,
default `high`), 1 (findings) or 2 (not started, the message names the command
that solves it). `settings set` needs a host that implements
`Contracts\SettingsWriterInterface`. `doctor` and `Diagnostics\Doctor::checks()`
(for a status page) append the rows an add-on returns from the filter
`reportedip_scanner_doctor_checks`. Lists and exports of the whitelists carry
only what the operator approved, never entries of a whitelist feed.

### Optional collaborators

| Interface | Default | Purpose |
|---|---|---|
| `Contracts\VerifierInterface` | `NullVerifier` | Verifies findings and tells whether a scan may start. |
| `Contracts\VerdictProviderInterface` | `NullVerdictProvider` | Answers whether a file hash or content fingerprint is known as clean or as malware. |
| `Contracts\WhitelistFeedInterface` | none | Supplies centrally maintained whitelist entries. |
| `Contracts\EventSinkInterface` | `NullEventSink` | Receives events such as `feed_health`. |

## Storage

All state lives below `HostInterface::storageDir()`: PHP files that start with an
exit guard, so a request by URL ends with a 404 on nginx hosts as well, plus an
`.htaccess` and an empty `index.php` for Apache. The directory is created on the
first write.

## Signatures

The package ships the base signatures only, encoded (`p64`, `d64`), so hosting
virus scanners do not flag the package itself. Edit them with
`php bin/signatures.php decode|encode|lint`.

## Development

```
composer install
composer test
composer lint
composer analyse
```

- `composer test` runs PHPUnit with Brain Monkey, no WordPress test install needed.
- `composer lint` runs PHPCS with the WordPress Coding Standards on `src`.
- `composer analyse` runs PHPStan on `src`.
- `composer signatures:lint` checks the shipped signatures.
- `composer make-pot` extracts the translatable strings (text domain `reportedip-malware-scanner`, set by `I18n::DOMAIN`). The source strings are English.
- `composer i18n:build` compiles `languages/*.po` to `.mo` and `.l10n.php`. The catalogs cover seven locales: `de_DE` (informal, as on wordpress.org), `de_DE_formal`, `de_AT`, `de_CH`, `de_CH_informal`, `fr_FR` and `es_ES`. They are generated from the catalogs of the free plugin, so every host says the same thing; edit the plugin catalogs, not these.
- `composer i18n:check` runs the catalog and source language tests, including the check that the POT lists exactly the strings of `src`.

## Source and contributions

This repository is a read-only subtree split of `packages/scanner-engine` in
[`reportedip/hive-suite`](https://github.com/reportedip/hive-suite). Do not open
pull requests here: issues and changes go to the monorepo, which publishes this
split on every change.

## License

GPL-2.0-or-later. See https://www.gnu.org/licenses/gpl-2.0.html
