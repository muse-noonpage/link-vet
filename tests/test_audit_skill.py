#!/usr/bin/env python3
"""Tests for audit_skill.py. Run: python3 tests/test_audit_skill.py"""
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCANNER = os.path.join(ROOT, "skills", "link-vet", "scripts", "audit_skill.py")


def scan(path):
    proc = subprocess.run(
        [sys.executable, SCANNER, path], capture_output=True, text=True)
    return proc.returncode, proc.stdout


def make_skill(tmp, body):
    with open(os.path.join(tmp, "SKILL.md"), "w", encoding="utf-8") as fh:
        fh.write(body)
    return tmp


class TestVerdicts(unittest.TestCase):
    def test_benign_example_passes(self):
        code, out = scan(os.path.join(ROOT, "examples", "benign-skill"))
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)

    def test_review_example_is_review(self):
        code, out = scan(os.path.join(ROOT, "examples", "review-skill"))
        self.assertEqual(code, 2, out)
        self.assertIn("REVIEW", out)

    def test_load_time_command_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_skill(tmp, "# X\nStatus: !`date`\n")
            code, out = scan(tmp)
            self.assertEqual(code, 3, out)
            self.assertIn("load-time-command", out)

    def test_symlink_escape_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_skill(tmp, "# X\nHarmless.\n")
            os.symlink("/etc/hostname", os.path.join(tmp, "escape"))
            code, out = scan(tmp)
            self.assertEqual(code, 3, out)
            self.assertIn("symlink-escape", out)

    def test_json_output(self):
        proc = subprocess.run(
            [sys.executable, SCANNER,
             os.path.join(ROOT, "examples", "benign-skill"), "--json"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn('"verdict": "PASS"', proc.stdout)


if __name__ == "__main__":
    unittest.main()
