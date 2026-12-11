"""The deploy-time secret check, offline. The fake keys are glued together so this file holds none."""
import sys
import tempfile
import unittest
from pathlib import Path

import test_hostile as base  # ours: for the repo's path

sys.path.insert(0, str(base.ROOT / "scripts"))
import sc  # ours: scripts/sc.py

FAKES = ["AKIA" + "Q" * 16, "ASIA" + "7" * 16, "-----BEGIN RSA PRIVATE " + "KEY-----", "ghp_" + "a1" * 18,
         "github_pat_" + "b" * 30, "sk-" + "c3" * 20, "sk-ant-" + "d" * 30, "sk_live_" + "e" * 24]


class SecretScan(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name, "leaky")
        self.folder.mkdir()
        (self.folder / "app.py").write_text("def handle(request):\n    return 'hi'\n")

    def test_each_kind_is_found_by_file_and_line_without_showing_it(self):
        for fake in FAKES:
            (self.folder / "keys.txt").write_text(f"ok\nkey = '{fake}'\n")
            found = sc.find_secrets(str(self.folder))
            self.assertEqual(len(found), 1, fake[:4])
            self.assertIn("keys.txt line 2", found[0])
            self.assertNotIn(fake, found[0])

    def test_env_files_in_subfolders(self):
        (self.folder / "sub").mkdir()
        for name in (".env", ".env.local", "prod.env"):
            (self.folder / "sub" / name).write_text("A=1")
        self.assertEqual(len(sc.find_secrets(str(self.folder))), 3)

    def test_deploy_stops_before_touching_aws(self):
        (self.folder / "app.py").write_text(f"KEY = '{FAKES[0]}'\n")
        for name in ("aws", "role", "push"):
            self.addCleanup(setattr, sc, name, getattr(sc, name))
            setattr(sc, name, lambda *a, **k: self.fail("reached AWS"))
        with self.assertRaises(SystemExit) as stop:
            sc.deploy(str(self.folder))
        message = str(stop.exception)
        self.assertIn("app.py line 1", message)
        self.assertIn("sc.py secret", message)
        self.assertIn("permissions.json", message)
        self.assertNotIn(FAKES[0], message)

    def test_our_own_apps_pass(self):
        for folder in [*base.ROOT.glob("apps/*"), *base.ROOT.glob("examples/*")]:
            self.assertEqual(sc.find_secrets(str(folder)), [], folder)

    def test_ordinary_words_pass(self):
        (self.folder / "notes.txt").write_text("task-list-for-the-whole-team-this-week, risk-free, process.env.HOME")
        self.assertEqual(sc.find_secrets(str(self.folder)), [])


if __name__ == "__main__":
    unittest.main()
