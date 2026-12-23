# Changelog

All notable project changes are recorded here.

## [0.1.0] - 2026-12-23

### Added
- Implemented a C++17 IPv4 TCP connect inventory scanner.
- Restricted scan targets to RFC1918 private ranges and loopback.
- Added bounded host, port, probe, concurrency, and timeout limits.
- Added service labels, conservative review indicators, and versioned JSON reports.
- Added offline Python report validation and severity summaries.
- Added analyzer unit tests, loopback scanner integration tests, and cross-platform CI.
- Added build, usage, configuration, safety, architecture, and troubleshooting documentation.

### Notes
- No cloud deployment is applicable to this local command-line utility.
- Findings are review indicators and do not establish compromise or exploitability.
