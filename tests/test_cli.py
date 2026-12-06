"""CLI smoke tests: exit codes, JSON output, severity gating."""

import contextlib
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from steal_audit.cli import main

ROOT = os.path.join(os.path.dirname(__file__), "..")
VULNERABLE = os.path.join(ROOT, "samples", "vulnerable")
FIXED = os.path.join(ROOT, "samples", "fixed")
SAMPLES = os.path.join(ROOT, "samples")


def run_cli(argv):
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = main(argv)
    return code, buffer.getvalue()


class TestCliScan(unittest.TestCase):
    def test_vulnerable_dir_fails_gate(self):
        code, out = run_cli(["scan", VULNERABLE])
        self.assertEqual(code, 1)
        self.assertIn("# Direct-Steal Audit Report", out)
        self.assertIn("CRITICAL", out)

    def test_fixed_dir_passes_gate(self):
        code, out = run_cli(["scan", FIXED])
        self.assertEqual(code, 0)
        self.assertIn("Findings: 0", out)

    def test_samples_dir_scan(self):
        code, out = run_cli(["scan", SAMPLES])
        self.assertEqual(code, 1)
        self.assertIn("Files scanned: 20", out)

    def test_json_output(self):
        code, out = run_cli(["scan", "--json", VULNERABLE])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertGreater(len(payload), 0)
        first = payload[0]
        for key in ("detector_id", "severity", "file", "line", "function", "title", "scenario", "fix"):
            self.assertIn(key, first)
        self.assertEqual(first["severity"], "critical")

    def test_fail_on_low_catches_medium(self):
        target = os.path.join(VULNERABLE, "unchecked_call.sol")
        code_default, _ = run_cli(["scan", target])
        self.assertEqual(code_default, 0)  # medium is below the critical gate
        code_low, _ = run_cli(["scan", "--fail-on", "low", target])
        self.assertEqual(code_low, 1)

    def test_single_file_scan(self):
        code, out = run_cli(["scan", os.path.join(VULNERABLE, "reentrancy.sol")])
        self.assertEqual(code, 1)
        self.assertIn("reentrancy", out)


if __name__ == "__main__":
    unittest.main()
