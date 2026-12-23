# SNAKE

**Suspicious Network Discovery and Analysis Engine** is a defensive IPv4 TCP inventory utility. It checks explicitly selected TCP ports on authorized RFC1918 private or loopback addresses and writes a versioned JSON report for offline review.

TCP connect attempts may be recorded by target systems and network monitoring. An open port is an observation, not proof of a vulnerability or compromise.

## Features

- C++17 TCP connect scanner with bounded parallel host workers.
- IPv4 CIDR validation restricted to RFC1918 private ranges and loopback.
- Explicit TCP ports and port ranges, with configurable connection timeout.
- Versioned JSON reports with scan metadata, complete host coverage, open ports and review indicators.
- Offline Python report validation and summary output.
- CMake/CTest integration, Python unit and loopback integration tests, Ruff linting, and GitHub Actions for Linux, Windows and macOS.

## Safety boundary and resource limits

Only scan systems and networks you own or are explicitly authorized to assess.

The scanner permits only:

- \`10.0.0.0/8\`
- \`172.16.0.0/12\`
- \`192.168.0.0/16\`
- \`127.0.0.0/8\`

There is no public-address override. The scanner does not perform UDP discovery, operating-system fingerprinting, banner grabbing, exploitation, credential testing, password guessing, packet crafting, or stealth/evasion.

| Limit | Maximum |
|---|---:|
| Target addresses | 1,024 |
| Unique TCP ports | 256 |
| Host-port probes per scan | 32,768 |
| Concurrent host workers | 64 |
| TCP connect timeout per port | 5,000 ms |

A failed connection does not prove that a host is offline. Firewalls, routing, service state and timeouts affect results. Service names and severity labels are port-based review hints, not verified service fingerprints.

## Requirements

- CMake 3.20 or newer.
- A C++17 compiler: GCC, Clang or MSVC.
- Python 3.10 or newer for the offline analyzer and tests.

No third-party C++ or Python package is required to run the scanner or analyzer. CI installs Ruff for linting.

## Build

### Linux and macOS

\`\`\`bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
\`\`\`

### Windows PowerShell

\`\`\`powershell
cmake -S . -B build
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
\`\`\`

The executable is \`build/snake-scanner\` on Linux/macOS and normally \`build/Release/snake-scanner.exe\` with the Visual Studio CMake generator.

## Usage

Show help or the executable version:

\`\`\`bash
./build/snake-scanner --help
./build/snake-scanner --version
\`\`\`

Scan an authorized private subnet and save a JSON report:

\`\`\`bash
./build/snake-scanner --target 192.168.1.0/24 --json scan-results.json
\`\`\`

Scan one authorized host on a limited port set:

\`\`\`bash
./build/snake-scanner --target 192.168.1.25/32 --ports 22,80,443,3389 --timeout-ms 500 --workers 8 --json host-report.json
\`\`\`

Port ranges are supported:

\`\`\`bash
./build/snake-scanner --target 10.10.0.0/24 --ports 8000-8010,8443
\`\`\`

On Windows PowerShell, use the executable path:

\`\`\`powershell
.\\build\\Release\\snake-scanner.exe --target 127.0.0.1/32 --ports 22,80,443 --json scan-results.json
\`\`\`

### Analyze an existing report

The Python analyzer is offline-only. It does not make network connections.

\`\`\`bash
python main.py scan-results.json
\`\`\`

It validates the schema, report timestamps and duration, allowed scope, complete target-host coverage, requested ports, per-port fields and summary counts before printing a severity breakdown.

## Configuration

Command-line arguments take precedence over environment defaults. Environment values are read only for settings not supplied on the command line.

| Variable | Meaning | Default |
|---|---|---|
| \`SNAKE_DEFAULT_PORTS\` | Comma-separated TCP ports and ranges | Common-port list below |
| \`SNAKE_TIMEOUT_MS\` | Connection timeout, 50-5,000 ms | \`300\` |
| \`SNAKE_WORKERS\` | Concurrent host workers, 1-64 | \`32\` |

The default TCP port list is:

\`\`\`text
21,22,23,25,53,80,110,139,143,443,445,993,995,1433,3306,3389,5432,5900,6379,8080,8443,9200,11211,27017
\`\`\`

\`.env.example\` documents optional values. SNAKE does not load \`.env\` automatically; export the variables in the process environment.

PowerShell:

\`\`\`powershell
$env:SNAKE_DEFAULT_PORTS = "22,80,443"
$env:SNAKE_TIMEOUT_MS = "500"
$env:SNAKE_WORKERS = "8"
\`\`\`

Linux/macOS:

\`\`\`bash
export SNAKE_DEFAULT_PORTS="22,80,443"
export SNAKE_TIMEOUT_MS=500
export SNAKE_WORKERS=8
\`\`\`

## JSON report

Schema version 1 includes:

- Scanner mode, scope policy and target CIDR.
- UTC start and completion timestamps, duration, timeout and worker count.
- Requested TCP ports.
- Summary counts for hosts scanned, hosts with open ports and open ports found.
- One result entry for every scannable host in the target, including its open ports.
- Port-based service labels, review severity and a human-review indicator.

A valid report must cover the complete scannable target range. Open-port indicators are starting points for an administrator to review service identity, business need, patch status, authentication and network controls. Inventory reports can reveal internal addressing and service exposure; keep them in a controlled location and review them before sharing. The example output filenames are ignored by Git. See [SECURITY.md](SECURITY.md) for the project security and report-handling policy.

## Architecture

- \`main.cpp\`: CLI and environment parsing, CIDR/scope validation, bounded TCP connect workers, classification and JSON serialization.
- \`main.py\`: offline report validation and summary generation.
- \`tests/test_analyzer.py\`: report schema, field, scope and summary unit tests.
- \`tests/test_scanner_integration.py\`: loopback discovery, environment precedence, CLI validation and unsafe-scope rejection.
- \`CMakeLists.txt\`: C++17 build and CTest registration.
- \`.github/workflows/ci.yml\`: cross-platform build, lint and test workflow.

## Tests and quality checks

\`\`\`bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
python -m unittest discover -s tests -p "test_analyzer.py" -v
python -m py_compile main.py tests/test_analyzer.py tests/test_scanner_integration.py
\`\`\`

The analyzer unit suite contains 15 cases. The scanner integration suite contains 7 cases and uses loopback only. CI also runs Ruff and builds on supported operating systems.

## Troubleshooting

- **Target rejected:** use an IPv4 CIDR inside one of the four allowed ranges. A single host must use \`/32\`.
- **Target too large:** divide an authorized network into smaller CIDRs. Each run is limited to 1,024 scannable addresses.
- **Probe limit exceeded:** reduce the target size or number of requested ports.
- **Invalid port list:** use comma-separated positive decimal ports or ascending ranges, for example \`22,80,443,8000-8010\`. Empty items and trailing commas are rejected.
- **No open ports shown:** no requested TCP connect completed before its timeout. This does not prove that the host is offline or that unscanned services are absent.
- **Environment value rejected:** check the documented bounds. A valid command-line option overrides its corresponding environment value.
- **Report rejected:** keep the original JSON generated by SNAKE. The analyzer rejects malformed timestamps, incomplete target coverage and inconsistent summary counts.

## Deployment and current version

SNAKE is a local command-line utility. It has no server component, credentials, hosted endpoint or cloud runtime. Deployment means building the executable on the target operating system and running it only within an authorized scope.

Current version: **0.1.1**. Distributed scanning, UDP discovery and vulnerability verification remain outside the project scope.
