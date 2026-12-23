# SNAKE implementation plan

## Purpose and safety boundary

SNAKE is a defensive network inventory and review tool for networks the operator is authorized to assess. The first release performs bounded IPv4 TCP connect checks inside RFC1918 private ranges and loopback only, then produces a machine-readable report. It does not perform stealth scanning, exploitation, credential testing, packet crafting, service-banner collection, or public-address scanning. Findings are indicators for human review, not proof of compromise.

## Definition of done

- [x] Build a C++17 command-line scanner with clear help, version, validation, and error messages.
- [x] Restrict targets to RFC1918 private IPv4 or loopback and enforce host, port, probe, timeout, and worker limits.
- [x] Perform bounded TCP connect checks with deterministic output and an explicit scan disclaimer.
- [x] Emit versioned JSON reports with port metadata and conservative review indicators.
- [x] Provide an offline Python report validator and summary command.
- [x] Add unit and loopback integration tests without external network dependencies.
- [x] Add CI for C++ configure/build/CTest and Python tests on supported runners.
- [x] Document scope, installation, examples, output schema, safety, troubleshooting, and limitations.
- [x] Add changelog, environment example, security policy, install target, and appropriate ignore rules.
- [x] Fix command-line/environment precedence and strict input parsing.
- [x] Strengthen report validation and add regression tests for malformed reports.
- [ ] Verify the current revision on all hosted CI runners and complete a clean remote checkout.

## Prioritized milestones

1. **Core engine**: IPv4/CIDR parser, scope enforcement, resource limits, bounded TCP connect worker pool, risk annotations, JSON serialization. **Complete.**
2. **Offline analysis**: validate generated report structure and summarize host/port indicators. **Complete.**
3. **Quality gates**: unit and loopback integration tests, CMake/CTest, Python standard-library test suite and Ruff. **Expanded tests added; hosted CI is running.**
4. **Delivery**: CI workflow, README, changelog, environment sample, ignore rules, and release metadata. **Version 0.1.1 metadata and operator documentation prepared; clean remote verification and release tag pending.**

## Engineering decisions

- C++17 remains the primary scanner implementation because the repository already uses CMake and C++17.
- The Python entry point is an offline report analyzer; it never initiates network connections.
- The scanner defaults to RFC1918 and loopback scope. It rejects other address ranges rather than offering an unsafe opt-out.
- Limits are deliberately conservative: at most 1,024 target addresses, 256 unique ports, 32,768 host-port probes, 64 workers, and a 5,000 ms per-port timeout.
- Only TCP connect results are collected. Open ports are not equivalent to vulnerabilities.
- No deployment target is appropriate for this local command-line security utility.

## Baseline

- Starting default branch: `main`
- Starting commit: `6792e68fb4372b1d6d1c98305fcf0f11e8b23022`
- Starting tree: `e38bd129afaddb98d7ea8648e275c1a84938fe9d`
- Starting repository contained five files: a minimal CMake target, a C++ greeting stub, a Python greeting stub, a one-line README, and a basic gitignore.
- No tests, CI workflows, releases, open issues, or pull requests were present.
- Baseline execution and a fresh remote clone could not be run because this execution environment cannot resolve github.com; the source was inspected through the authenticated GitHub API.
