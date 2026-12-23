# SNAKE progress

## Current status

- Version: 0.1.1.
- Default branch: \`main\`.
- This refinement adds strict CLI parsing, correct CLI-over-environment precedence, stricter offline report validation, regression tests, revised operating documentation, and a cleaner cross-platform CMake workflow.
- Analyzer unit tests: 15 cases.
- Scanner integration tests: 7 cases, including loopback discovery and configuration precedence.
- The latest CI run for commit \`3d6eba5d61687730dec2a988a1829d4a23252676\` passed Ruff and CMake configuration on Ubuntu and Windows, then failed during the C++ build because the anonymous namespace closing brace was missing. The brace is restored in this refinement commit. macOS remained queued.
- Earlier CI on commit \`13b13dd1d041a5f76d563ffcfd33c02a1f75e261\` passed all steps on Ubuntu and Windows; macOS was queued.

## Completed work

- Implemented the C++17 IPv4 TCP inventory scanner, restricted to RFC1918 private ranges and loopback.
- Enforced limits for target addresses, ports, total probes, worker count and connection timeout.
- Added bounded worker execution and safe joining if thread creation fails.
- Added strict base-10 numeric parsing and strict comma-separated port-list validation.
- Fixed CLI precedence: explicit command-line values now override the corresponding environment defaults without parsing overridden values.
- Added an offline Python report analyzer with strict scope, complete target-host coverage, timestamp, duration, port, severity and summary validation.
- Added 15 analyzer unit tests and 7 scanner integration tests.
- Added CMake/CTest, compiler warnings-as-errors, Ruff linting and a Linux/Windows/macOS Actions matrix.
- Added README, PLAN, CHANGELOG and environment example documentation.
- Added \`backup-before-agent\` branch, which points to original commit \`6792e68fb4372b1d6d1c98305fcf0f11e8b23022\`.

## CI findings and corrections

- Ruff initially identified import ordering and invalid exception-type handling for a malformed report summary. These are corrected; a regression test now covers non-object summaries.
- The following CI build exposed a missing namespace-closing brace after the parser replacement. The C++ source now explicitly closes the anonymous namespace before the global \`main\` function.
- The Windows CMake workflow now uses a Visual Studio configure step without the unsupported \`CMAKE_BUILD_TYPE\` argument.
- The latest changes still require a fresh hosted CI run before they can be considered verified.

## Engineering decisions

- C++17 remains the scanner implementation.
- The scanner allows RFC1918 private IPv4 and loopback only; no public-scan override is provided.
- The Python component remains offline-only.
- Open ports and service labels are review indicators, not proof of compromise or vulnerability.
- SNAKE remains a local CLI; no hosted deployment is appropriate.

## Pending work and limitations

- Confirm the latest Linux, Windows and macOS workflow run passes all steps.
- Complete a clean checkout/build/test verification. A local \`git clone\` is blocked in this execution environment by GitHub DNS resolution, but GitHub Actions performs fresh remote checkouts.
- The requested \`backup-before-agent\` tag could not be created because the available GitHub connector does not expose tag creation. The branch of the same name preserves the original commit.
- A release tag is subject to the same tag-creation limitation.
- No live URL is expected because there is no server component.

## Preservation reference

- Original default-branch commit: \`6792e68fb4372b1d6d1c98305fcf0f11e8b23022\`.
- Backup branch: \`backup-before-agent\`.
- All changes have been applied as non-force, expected-head updates. The original branch history was not rewritten.

## Final CLI and report-handling hardening

- Reject empty JSON output paths and report unknown options before checking for option values.
- Added integration tests for empty output paths, unknown options and missing values.
- Added Git ignore patterns for local inventory-report filenames because reports may disclose private host and service information.
- macOS CI remains queued by GitHub; Linux and Windows passed the prior `f5c07e4` revision.

## Packaging and security documentation

- Added a standard CMake install target to stage the scanner under the platform `bin` directory.
- Added an install verification step to GitHub Actions.
- Added `SECURITY.md` for authorized use and safe handling of reports containing private network inventory.
- Documentation and CI for the install target are committed in the current packaging refinement; hosted verification is pending.

## CI reproducibility refinement

- Ruff is pinned to the verified `0.17.8` release for repeatable lint behavior.
- CI now runs the installed scanner's `--version` command from the staging prefix, verifying the executable is runnable after installation.
- Fresh Linux, Windows and macOS validation for this install check is pending.
