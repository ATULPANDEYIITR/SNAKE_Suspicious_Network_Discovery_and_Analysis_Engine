import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class ScannerIntegrationTests(unittest.TestCase):
    def test_finds_loopback_listener_and_writes_valid_json(self):
        binary = Path(sys.argv[1]).resolve()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            with tempfile.TemporaryDirectory() as directory:
                report_path = Path(directory) / "scan.json"
                result = subprocess.run(
                    [str(binary), "--target", "127.0.0.1/32", "--ports", str(port),
                     "--timeout-ms", "500", "--workers", "1", "--json", str(report_path)],
                    check=False, capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0, msg=result.stderr + result.stdout)
                report = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(report["schema_version"], 1)
                self.assertEqual(report["summary"]["hosts_scanned"], 1)
                self.assertEqual(report["hosts"][0]["ip"], "127.0.0.1")
                self.assertEqual([item["port"] for item in report["hosts"][0]["open_ports"]], [port])
                analyzer = Path(__file__).resolve().parents[1] / "main.py"
                analysis = subprocess.run(
                    [sys.executable, str(analyzer), str(report_path)],
                    check=False, capture_output=True, text=True, timeout=5,
                )
                self.assertEqual(analysis.returncode, 0, msg=analysis.stderr)
                self.assertIn("Open TCP ports: 1", analysis.stdout)

    def test_rejects_public_target(self):
        binary = Path(sys.argv[1]).resolve()
        result = subprocess.run(
            [str(binary), "--target", "8.8.8.8/32", "--ports", "443"],
            check=False, capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("outside the allowed", result.stderr)

    def test_rejects_excessive_target(self):
        binary = Path(sys.argv[1]).resolve()
        result = subprocess.run(
            [str(binary), "--target", "10.0.0.0/8", "--ports", "80"],
            check=False, capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("too many usable addresses", result.stderr)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]])
