# Changelog

All notable project changes are recorded here.

## [0.1.1] - 2026-12-23

### Fixed
- Command-line values now override their corresponding environment defaults without parsing invalid overridden values.
- Numeric arguments and port lists now use strict decimal parsing and reject empty/trailing list items.
- Analyzer validation now checks UTC timestamps, non-negative scan duration, full target-host coverage, exact summary integer types and severity field types.
- Worker thread startup now joins already-started threads if later thread creation fails.
- Per-host open-port vectors reserve bounded capacity before workers start.
- An empty JSON output path and unknown CLI options without values now produce direct validation errors.
- Added Git ignore rules for the documented local inventory-report filenames.
- Added a CMake install target and verified installation in CI.
- Added a security policy covering authorization and sensitive inventory reports.

### Added
- Regression tests for environment precedence, invalid environment defaults, malformed port lists, timestamp and duration validation, host coverage and malformed report fields.
- Cross-platform CMake configure steps that avoid passing the single-configuration build type to Visual Studio generators.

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
