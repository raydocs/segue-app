#!/usr/bin/env python3
"""Fail-count for the AI-lock matrix JSON. SUMMARY fails= is this number."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import report


def _add(path, name, result, evidence="evidence", blocked_by=""):
    old = sys.stdin
    sys.stdin = io.StringIO(evidence)
    argv = ["report.py", "add", path, name, result]
    if blocked_by:
        argv.append(blocked_by)
    try:
        return report.main(argv)
    finally:
        sys.stdin = old


class ReportFailsTest(unittest.TestCase):
    def test_two_fails_are_two_not_a_boolean(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "matrix.json")
            self.assertEqual(
                report.main(
                    ["report.py", "init", path, "0", "all", "1", "core", "app", "satellite"]
                ),
                0,
            )
            self.assertEqual(_add(path, "armed-kernel-not-running", "PASS"), 0)
            self.assertEqual(_add(path, "restore-via-release-daemon", "FAIL", "no restore"), 0)
            self.assertEqual(_add(path, "expected-leak-doh-quic", "FAIL", "timeout"), 0)
            self.assertEqual(_add(path, "reboot-armed", "SKIP"), 0)
            self.assertEqual(_add(path, "reboot-clear", "PREPARED"), 0)
            self.assertEqual(_add(path, "dry", "DRY-RUN"), 0)

            document = report.load(path)
            self.assertEqual(report.count_fails(document), 2)
            self.assertEqual(document["host_kind"], "satellite")

            old_out = sys.stdout
            sys.stdout = io.StringIO()
            try:
                status = report.main(["report.py", "fails", path])
                printed = sys.stdout.getvalue().strip()
            finally:
                sys.stdout = old_out
            self.assertEqual(status, 0)
            self.assertEqual(printed, "2")

    def test_dump_wraps_the_document(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "matrix.json")
            self.assertEqual(
                report.main(["report.py", "init", path, "1", "all", "0", "", "", "vm"]),
                0,
            )
            self.assertEqual(_add(path, "one", "FAIL"), 0)
            text = report.dump_text(path)
            self.assertTrue(text.startswith("BEGIN-MATRIX-JSON\n"))
            self.assertTrue(text.endswith("END-MATRIX-JSON\n"))
            body = text[len("BEGIN-MATRIX-JSON\n") : -len("END-MATRIX-JSON\n")]
            document = json.loads(body)
            self.assertEqual(report.count_fails(document), 1)
            self.assertEqual(document["rows"][0]["name"], "one")

    def test_zero_rows_is_zero_fails(self):
        self.assertEqual(report.count_fails({"rows": []}), 0)
        self.assertEqual(report.count_fails({}), 0)

    def test_blocked_rows_are_fails_that_carry_the_arm_step(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "matrix.json")
            self.assertEqual(
                report.main(
                    ["report.py", "init", path, "0", "all", "1", "core", "app", "satellite"]
                ),
                0,
            )
            # A failed arm step no longer skips the later rows: each is a
            # FAIL that names the step in blocked_by.
            self.assertEqual(
                _add(path, "connected", "FAIL", "kernel never came up", "helper_kernel_up"),
                0,
            )
            self.assertEqual(
                _add(path, "kill-kernel", "FAIL", "no kernel pid file", "helper_kernel_up"),
                0,
            )
            self.assertEqual(_add(path, "expected-leak-doh-quic", "PASS"), 0)
            self.assertEqual(_add(path, "restore-via-release-daemon", "SKIP"), 0)

            document = report.load(path)
            rows = {row["name"]: row for row in document["rows"]}
            self.assertEqual(rows["connected"]["blocked_by"], "helper_kernel_up")
            self.assertEqual(rows["kill-kernel"]["blocked_by"], "helper_kernel_up")
            self.assertNotIn("blocked_by", rows["expected-leak-doh-quic"])
            self.assertNotIn("blocked_by", rows["restore-via-release-daemon"])
            # Blocked rows count in SUMMARY like any other FAIL.
            self.assertEqual(report.count_fails(document), 2)


class VerdictTest(unittest.TestCase):
    """`report.py verdict` decides the run's exit status from the JSON."""

    ROWS = ["connect", "disconnect"]

    def _verdict(self, path, rows):
        old_out = sys.stdout
        sys.stdout = io.StringIO()
        try:
            return report.main(["report.py", "verdict", path] + rows)
        finally:
            sys.stdout = old_out

    def _init(self, tmp):
        path = os.path.join(tmp, "app-e2e.json")
        report.main(["report.py", "init", path, "0", "app-e2e", "1", "", "", "vm"])
        return path

    def test_every_row_passed_is_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._init(tmp)
            _add(path, "connect", "PASS")
            _add(path, "disconnect", "PASS")
            self.assertEqual(self._verdict(path, self.ROWS), 0)

    def test_a_row_that_never_recorded_fails_the_run(self):
        # A row that exits before `record` leaves no row and no FAIL.
        with tempfile.TemporaryDirectory() as tmp:
            path = self._init(tmp)
            _add(path, "disconnect", "PASS")
            self.assertEqual(report.count_fails(report.load(path)), 0)
            self.assertEqual(self._verdict(path, self.ROWS), 1)

    def test_an_unreadable_json_fails_the_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self._verdict(os.path.join(tmp, "missing.json"), self.ROWS), 1)
            bad = os.path.join(tmp, "bad.json")
            with open(bad, "w", encoding="utf-8") as handle:
                handle.write("{not json")
            self.assertEqual(self._verdict(bad, self.ROWS), 1)

    def test_a_fail_row_fails_the_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._init(tmp)
            _add(path, "connect", "FAIL")
            _add(path, "disconnect", "PASS")
            self.assertEqual(self._verdict(path, self.ROWS), 1)


class ResolveFakeOnlyTest(unittest.TestCase):
    """lib.sh's Connect check: a fake-IP and no real address."""

    def _fake_only(self, probe_output):
        vm_dir = os.path.dirname(os.path.abspath(__file__))
        script = 'source "$VM_DIR/lib.sh"; resolve_fake_only "$1"'
        env = dict(os.environ, DRY_RUN="1", WORK=tempfile.gettempdir(), VM_DIR=vm_dir)
        return subprocess.run(["bash", "-c", script, "bash", probe_output], env=env).returncode == 0

    def test_mixed_fake_and_real_answers_are_not_fake_only(self):
        self.assertTrue(self._fake_only("resolved=yes\nfake=yes\nreal=no"))
        self.assertFalse(self._fake_only("resolved=yes\nfake=yes\nreal=yes"))
        self.assertFalse(self._fake_only("resolved=yes\nfake=no\nreal=yes"))
        self.assertFalse(self._fake_only("resolved=no"))


if __name__ == "__main__":
    unittest.main()
