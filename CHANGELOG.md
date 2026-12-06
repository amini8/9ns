# Changelog

Notable changes to 9NS are recorded here.

## [1.2.4] - 2026-12-06

- move live metrics to the status bar and improve resolver and pool selection

## [1.2.3] - 2026-12-06

- Import public resolver and relay lists from Markdown, CSV, or TXT files. Use Refresh from Web to restore the built-in catalog.
- Sort latency results numerically in the Public Resolvers dialog and keep each result on the correct row when entries share a DNS stamp.
- Remove the duplicate Protection panel from Overview. Start/Stop, Save, and Flush Cache remain available in the main window header.
- Add a shared helper for classifying native Windows, Winsock, and WinHTTP errors, with regression tests.
- Keep the packet-loss benchmark available locally, but stop running it in GitHub Actions.

## [1.2.2] - 2026-12-05

- Fix the Rules tooltip test to expect the localized “[Hosts File]” label when the rule has a hosts file. No application behavior changes.

## [1.2.1] - 2026-12-05

- Add checkboxes beside resolver and relay names so users can select multiple entries without holding Ctrl.
- Keep checkboxes in sync with row selection and preserve selections that remain visible when filtering.
- Replace the MSI’s placeholder agreement with the full GNU AGPL v3.0 text from the repository’s LICENSE file.
- Add regression tests for checkbox selection, filtering, and importing checked entries.

## [1.2.0] - 2026-12-05

### Added

- Added a language selector with saved preference and English fallback, plus translations for German, Arabic, Persian, Chinese, Korean, Japanese, Spanish, Russian, Hindi, Malay, Armenian, Turkish, and French.
- Added right-to-left layout support for Arabic and Persian, with explicit left-to-right direction on supported technical address and input fields.
- Expanded the DNS Query Inspector with separate query/response views, CNAME, MX, and SRV decoding, raw packet hex, and decoded-field and hex-dump filters.
- Routed proxied plain-DNS queries through SOCKS5 and HTTP CONNECT TCP tunnels without falling back to direct UDP; added negotiation-failure and authentication-rejection regression tests.
- Made A/AAAA block rules family-scoped and allow an available IPv4 answer after transient AAAA lookup failures, while keeping security and malformed-response failures fail-closed.

### Improved

- Hardened Windows service install, rollback, and lifecycle handling, with expanded fake-SCM regression coverage.
- Added resolver packet-loss benchmark tooling and Windows/MSYS2 UCRT64 validation for translation extraction, localization, RTL, service-install, and Query Inspector targets.
- Updated native installer, MSI, package output names, and documentation to version 1.2.0.