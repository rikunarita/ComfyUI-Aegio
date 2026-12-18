from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


@unittest.skipIf(sys.version_info < (3, 11), "version check requires Python 3.11+")
class RegistryVersionTests(unittest.TestCase):
    def test_only_version_changes_trigger_publish(self) -> None:
        script = Path(__file__).resolve().parent.parent / "scripts" / "registry_version_changed.py"
        with tempfile.TemporaryDirectory() as directory:
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=directory, text=True).strip()

            git("init", "-q")
            git("config", "user.email", "test@example.invalid")
            git("config", "user.name", "Test")
            project = Path(directory) / "pyproject.toml"
            project.write_text('[project]\nversion = "1.0.0"\n', encoding="utf-8")
            git("add", "pyproject.toml")
            git("commit", "-qm", "initial")
            before = git("rev-parse", "HEAD")
            project.write_text('[project]\nversion = "1.0.0"\ndescription = "changed"\n', encoding="utf-8")
            git("commit", "-qam", "metadata")
            output = Path(directory) / "output"
            env = os.environ | {"BEFORE_SHA": before, "GITHUB_SHA": git("rev-parse", "HEAD"),
                                "GITHUB_OUTPUT": str(output)}
            subprocess.run([sys.executable, str(script)], cwd=directory, env=env, check=True)
            self.assertEqual(output.read_text(), "changed=false\n")
            project.write_text('[project]\nversion = "1.0.1"\n', encoding="utf-8")
            git("commit", "-qam", "version")
            env["GITHUB_SHA"] = git("rev-parse", "HEAD")
            output.write_text("")
            subprocess.run([sys.executable, str(script)], cwd=directory, env=env, check=True)
            self.assertEqual(output.read_text(), "changed=true\n")


if __name__ == "__main__":
    unittest.main()
