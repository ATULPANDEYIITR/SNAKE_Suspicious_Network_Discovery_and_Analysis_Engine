import unittest

from main import format_summary, validate_report


def valid_report():
    return {
        "schema_version": 1,
        "scanner": "SNAKE",
        "scan_mode": "TCP connect",
        "scope_policy": "RFC1918 private IPv4 and loopback only",
        "target_cidr": "127.0.0.1/32",
        "started_at": "2026-12-22T23:59:59Z",
        "completed_at": "2026-12-23T00:00:00Z",
        "duration_ms": 125,
        "timeout_ms": 300,
        "workers": 4,
        "requested_ports": [22, 443],
        "summary": {
            "hosts_scanned": 1,
            "hosts_with_open_ports": 1,
            "open_ports_found": 1,
        },
        "hosts": [
            {
                "ip": "127.0.0.1",
                "open_ports": [
                    {
                        "port": 443,
                        "service": "https",
                        "severity": "info",
                        "indicator": "Review service exposure and access controls",
                    }
                ],
            }
        ],
    }


class AnalyzerTests(unittest.TestCase):
    def test_rejects_non_object_root(self):
        with self.assertRaisesRegex(TypeError, "root must be a JSON object"):
            validate_report([])

    def test_rejects_non_string_target(self):
        report = valid_report()
        report["target_cidr"] = 123
        with self.assertRaisesRegex(TypeError, "target_cidr must be a string"):
            validate_report(report)

    def test_rejects_incomplete_target_host_coverage(self):
        report = valid_report()
        report["target_cidr"] = "127.0.0.0/30"
        with self.assertRaisesRegex(ValueError, "all 2 addresses"):
            validate_report(report)

    def test_rejects_invalid_timestamp_format(self):
        report = valid_report()
        report["completed_at"] = "2026-12-23T00:00:00+00:00"
        with self.assertRaisesRegex(ValueError, "UTC format"):
            validate_report(report)

    def test_rejects_negative_duration(self):
        report = valid_report()
        report["duration_ms"] = -1
        with self.assertRaisesRegex(ValueError, "non-negative integer"):
            validate_report(report)

    def test_rejects_boolean_summary_count(self):
        report = valid_report()
        report["summary"]["hosts_scanned"] = True
        with self.assertRaisesRegex(ValueError, "summary does not match"):
            validate_report(report)

    def test_rejects_non_string_severity(self):
        report = valid_report()
        report["hosts"][0]["open_ports"][0]["severity"] = {"high": True}
        with self.assertRaisesRegex(ValueError, "Invalid severity"):
            validate_report(report)

    def test_valid_report_summary(self):
        report = validate_report(valid_report())
        summary = format_summary(report)
        self.assertIn("Hosts scanned: 1", summary)
        self.assertIn("Open TCP ports: 1", summary)

    def test_rejects_public_scope(self):
        report = valid_report()
        report["target_cidr"] = "8.8.8.8/32"
        with self.assertRaisesRegex(ValueError, "outside RFC1918"):
            validate_report(report)

    def test_rejects_host_outside_target(self):
        report = valid_report()
        report["hosts"][0]["ip"] = "127.0.0.2"
        with self.assertRaisesRegex(ValueError, "outside target_cidr"):
            validate_report(report)

    def test_rejects_unrequested_open_port(self):
        report = valid_report()
        report["hosts"][0]["open_ports"][0]["port"] = 80
        with self.assertRaisesRegex(ValueError, "not in requested_ports"):
            validate_report(report)

    def test_rejects_non_object_summary(self):
        report = valid_report()
        report["summary"] = []
        with self.assertRaisesRegex(TypeError, "summary must be an object"):
            validate_report(report)

    def test_rejects_inconsistent_summary(self):
        report = valid_report()
        report["summary"]["open_ports_found"] = 99
        with self.assertRaisesRegex(ValueError, "summary does not match"):
            validate_report(report)

    def test_rejects_invalid_workers(self):
        report = valid_report()
        report["workers"] = True
        with self.assertRaisesRegex(ValueError, "workers must be an integer"):
            validate_report(report)

    def test_rejects_duplicate_ports(self):
        report = valid_report()
        report["requested_ports"] = [443, 443]
        with self.assertRaisesRegex(ValueError, "duplicates"):
            validate_report(report)


if __name__ == "__main__":
    unittest.main()
