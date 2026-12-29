import gzip
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COLLECTORS = ROOT / "collectors"


class TestSingleFileCollectors(unittest.TestCase):
    def test_ad_collect_single_file_mock_output(self):
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "ad_mock.json.gz"
            proc = subprocess.run(
                [sys.executable, str(COLLECTORS / "ad_collect.py"), "--mock", "-o", str(out_path)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            self.assertTrue(out_path.exists())
            with gzip.open(out_path, "rt", encoding="utf-8") as f:
                data = json.load(f)
            self.assertTrue(data["metadata"]["readOnly"])
            self.assertGreater(len(data["nodes"]), 20)
            self.assertGreater(len(data["edges"]), 20)

    def test_mock_triage_generator(self):
        with tempfile.TemporaryDirectory() as td:
            out_json = Path(td) / "fleet.json"
            out_zip = Path(td) / "host1.zip"
            proc1 = subprocess.run(
                [sys.executable, str(COLLECTORS / "mock_triage_generator.py"), str(out_json)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc1.returncode, 0, msg=proc1.stderr + proc1.stdout)
            fleet = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(fleet), 3)

            proc2 = subprocess.run(
                [sys.executable, str(COLLECTORS / "mock_triage_generator.py"), str(out_zip)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc2.returncode, 0, msg=proc2.stderr + proc2.stdout)
            with zipfile.ZipFile(out_zip, "r") as zf:
                self.assertIn("triage.json", zf.namelist())
                doc = json.loads(zf.read("triage.json").decode("utf-8"))
                self.assertEqual(doc["kind"], "host_triage")
                self.assertGreater(len(doc["processes"]), 0)

    def test_triage_linux_shell_live_collection(self):
        if sys.platform != "linux":
            self.skipTest("Linux-only live collector test")
        with tempfile.TemporaryDirectory() as td:
            proc = subprocess.run(
                ["bash", str(COLLECTORS / "triage_linux.sh"), "-o", td],
                capture_output=True,
                text=True,
                timeout=45,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            zips = list(Path(td).glob("triage_*.zip"))
            self.assertEqual(len(zips), 1, msg=f"Expected 1 zip in {td}, got {list(Path(td).iterdir())}")
            with zipfile.ZipFile(zips[0], "r") as zf:
                self.assertIn("triage.json", zf.namelist())
                doc = json.loads(zf.read("triage.json").decode("utf-8"))
                self.assertEqual(doc["kind"], "host_triage")
                self.assertEqual(doc["metadata"]["os"], "linux")
                self.assertGreater(len(doc["processes"]), 0)
                self.assertGreater(len(doc["users"]), 0)

    def test_triage_macos_bash_syntax(self):
        proc = subprocess.run(
            ["bash", "-n", str(COLLECTORS / "triage_macos.sh")],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_triage_windows_ps1_readonly_guard(self):
        content = (COLLECTORS / "triage_windows.ps1").read_text(encoding="utf-8")
        self.assertIn("triage.json", content)
        self.assertIn("host_triage", content)
        # Ensure no destructive system mutation cmdlets exist
        for forbidden in ["Stop-Process", "Remove-ADUser", "Set-ADAccountPassword", "Clear-EventLog"]:
            self.assertNotIn(forbidden, content)


if __name__ == "__main__":
    unittest.main()
