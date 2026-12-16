"""Run the bundled installer with an isolated HOME and a disposable app."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class InstallMkmsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.home = root / "test user"
        self.home.mkdir()
        self.link = self.home / ".local/bin/mkms"
        contents = root / "Test's MacKMS.app/Contents"
        self.installer = contents / "Resources/install-mkms.sh"
        self.installer.parent.mkdir(parents=True)
        shutil.copyfile(Path(__file__).with_name("install-mkms.sh"), self.installer)
        self.cli = contents / "Helpers/mkms"
        self.cli.parent.mkdir()
        self.cli.write_text("#!/bin/sh\necho v1\n")
        self.cli.chmod(0o755)
        self.env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin", "LC_ALL": "C"}

    def invoke(self, *args, status=0):
        result = subprocess.run(["/bin/bash", self.installer, *args], env=self.env,
                                text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, status, result)
        return result.stdout

    def test_install_upgrade_and_uninstall(self):
        rc = self.home / ".zshrc"
        rc.write_text("# existing user settings\n")
        self.assertIn('export PATH="$HOME/.local/bin:$PATH"', self.invoke())
        self.assertEqual(os.readlink(self.link), str(self.cli))
        self.env["PATH"] = f"{self.link.parent}:/usr/bin:/bin"
        self.env["LC_ALL"] = "zh_CN.UTF-8"
        output = self.invoke("install")
        self.assertIn("已安装", output)
        self.assertNotIn("export PATH", output)
        self.assertEqual(subprocess.check_output(["mkms"], env=self.env, text=True), "v1\n")
        self.cli.unlink()
        self.cli.write_text("#!/bin/sh\necho v2\n")
        self.cli.chmod(0o755)
        self.assertEqual(subprocess.check_output(["mkms"], env=self.env, text=True), "v2\n")
        self.invoke("--uninstall")
        self.invoke("--uninstall")
        self.assertFalse(os.path.lexists(self.link))
        self.assertTrue(self.cli.is_file())
        self.assertEqual(rc.read_text(), "# existing user settings\n")

    def test_no_overwrites_or_foreign_deletions(self):
        self.link.parent.mkdir(parents=True)
        for target in (str(self.cli) + "\n", str(self.home / "missing"), str(self.home)):
            self.link.symlink_to(target)
            self.invoke(status=1)
            self.invoke("--uninstall", status=1)
            self.assertEqual(os.readlink(self.link), target)
            self.link.unlink()
        self.link.write_text("unrelated")
        self.invoke(status=1)
        self.invoke("--uninstall", status=1)
        self.assertEqual(self.link.read_text(), "unrelated")
        self.link.unlink()
        self.link.mkdir()
        self.invoke(status=1)
        self.invoke("--uninstall", status=1)
        self.assertEqual(list(self.link.iterdir()), [])

    def test_missing_cli_and_dangling_link(self):
        self.invoke()
        self.cli.unlink()
        self.invoke("uninstall")
        self.invoke(status=1)
        self.assertFalse(os.path.lexists(self.link))

    def test_help_and_invalid_arguments_change_nothing(self):
        self.assertIn("--uninstall", self.invoke("--help"))
        self.invoke("--unknown", status=2)
        self.invoke("--uninstall", "other", status=2)
        self.env.pop("HOME")
        self.invoke(status=1)
        self.assertFalse(self.link.parent.exists())
