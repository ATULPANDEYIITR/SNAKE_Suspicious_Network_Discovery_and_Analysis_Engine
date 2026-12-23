# SNAKE

Suspicious Network Discovery and Analysis Engine is a defensive IPv4 TCP inventory tool. It checks selected TCP ports on authorized RFC1918 private or loopback addresses and writes versioned JSON for offline review. TCP attempts may be logged. An open port is an observation, not proof of vulnerability or compromise.

## Features and safety

C++17 scanner with bounded parallel workers; IPv4 CIDR scope validation; explicit ports and ranges; conservative service labels; JSON reporting; offline Python report analysis; CMake tests and GitHub Actions.

Only scan systems you own or are explicitly authorized to assess. Only 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, and 127.0.0.0/8 are allowed. There is no public-address override. Limits: 1,024 addresses, 256 unique ports, 32,768 host-port probes, 64 concurrent workers, 5,000 ms per-port timeout. No UDP discovery, fingerprinting, banner grabbing, exploitation, credential testing, or stealth scanning.

## Requirements and build

CMake 3.20+, a C++17 compiler (GCC, Clang, or MSVC), and Python 3.10+ for tests/analyzer. No third-party packages.

Linux/macOS: cmake -S . -B build -DCMAKE_BUILD_TYPE=Release; cmake --build build --parallel; ctest --test-dir build --output-on-failure.

Windows PowerShell: cmake -S . -B build -DCMAKE_BUILD_TYPE=Release; cmake --build build --config Release --parallel; ctest --test-dir build -C Release --output-on-failure.

The executable is build/snake-scanner on Linux/macOS and normally build/Release/snake-scanner.exe with Visual Studio CMake generators.

## Usage

Examples:
- ./build/snake-scanner --help
- ./build/snake-scanner --target 192.168.1.0/24 --json scan.json
- ./build/snake-scanner --target 192.168.1.25/32 --ports 22,80,443 --timeout-ms 500 --workers 8 --json host.json
- ./build/snake-scanner --target 10.10.0.0/24 --ports 8000-8010,8443
- python main.py scan.json

Defaults cover common TCP ports 21,22,23,25,53,80,110,139,143,443,445,993,995,1433,3306,3389,5432,5900,6379,8080,8443,9200,11211,27017. The Python command validates and summarizes an existing report and makes no network connections.

## Configuration and reports

Command-line arguments override SNAKE_DEFAULT_PORTS, SNAKE_TIMEOUT_MS (50-5000, default 300), and SNAKE_WORKERS (1-64, default 32). .env.example documents optional values. SNAKE does not load .env automatically; export variables in the process environment.

JSON schema version 1 records scan mode, scope policy, target CIDR, start/completion timestamps, duration, timeout, workers, requested ports, summary counts, and each host's open ports. Entries include service labels, info/medium/high severity hints, and review indicators. They are not proof of exploitable weaknesses.

## Architecture, tests, and deployment

main.cpp implements validation, TCP connect workers, classification, and JSON output. main.py validates reports offline. tests/test_analyzer.py tests report validation. tests/test_scanner_integration.py verifies a loopback listener and invalid scopes. CMakeLists.txt builds and registers CTest suites. .github/workflows/ci.yml tests Linux, Windows, and macOS.

Run Python checks with: python -m unittest discover -s tests -p test_analyzer.py -v; python -m py_compile main.py tests/test_analyzer.py tests/test_scanner_integration.py. Integration tests use loopback only.

Troubleshooting: use an allowed IPv4 CIDR; split targets exceeding limits; reduce ports or timeout for slow scans; no open result only means no selected TCP connect completed before timeout.

SNAKE is a local CLI with no server, hosted URL, credentials, or cloud runtime. Build it on the target OS and run only against authorized scope. Current version: 0.1.0. Distributed scanning and vulnerability verification are out of scope.
