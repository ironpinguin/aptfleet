# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-17

### Added
- CVE ignore list (`ignore-cves.txt` in the config directory, or `--ignore-cves PATH`):
  listed CVEs are left out of the open vulnerabilities, the counts and the exit code,
  and the report names them in a separate "Ignored CVEs" section.
- `--kernel-cves` lists every open kernel CVE.

### Changed
- Open kernel CVEs are combined into one line per host, also with `--details`. The
  line says how many are fixed by a newer kernel that is installed or pending, and how
  many have no fix. KEV entries keep their own line.
- `--details` no longer fetches descriptions for kernel CVEs in a summary line.
- CVE lookups at the Ubuntu security API use 4 instead of 8 parallel requests and are
  repeated after a timeout or an HTTP 429/5xx answer.
- The section is now titled "Open vulnerabilities" (was "Open vulnerabilities (no fix
  available yet)").

## [1.0.1] - 2026-12-17

### Changed
- The KEV catalog falls back to CISA's GitHub mirror
  ([cisagov/kev-data](https://github.com/cisagov/kev-data)) when `cisa.gov` is
  unreachable or returns an invalid feed. The timeout per source is now 15 s.

## [1.0.0] - 2026-11-17

First public release as a standalone project.

### Added
- Report of pending apt updates for many Ubuntu hosts over SSH (Ansible-style
  INI inventory, SSH config) or for the local machine (`--local`).
- Fixed CVEs per update from the package changelogs, with Ubuntu priorities.
- CISA KEV (Known Exploited Vulnerabilities) markers and a list of recently
  added KEV entries.
- Open vulnerabilities without a fix yet, from Ubuntu OVAL data, including
  checks for superseded package versions and an outdated running kernel.
- Terminal output and a self-contained HTML report (`--html`).
- `aptfleet-mail`: cron wrapper that mails the report via sendmail or SMTP.
- `.deb` package built with `make package`.

[Unreleased]: https://github.com/ironpinguin/aptfleet/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/ironpinguin/aptfleet/releases/tag/v1.1.0
[1.0.1]: https://github.com/ironpinguin/aptfleet/releases/tag/v1.0.1
[1.0.0]: https://github.com/ironpinguin/aptfleet/releases/tag/v1.0.0
