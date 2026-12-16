"""Offline tests for release selection and Apple notarization retries."""
from datetime import datetime, timedelta
import json
from pathlib import Path
import plistlib
import re
from string import Template
from subprocess import CalledProcessError, CompletedProcess, check_output
import tempfile
import unittest
from unittest.mock import ANY, patch

import bump_version
import package_dmg
import python_cache
import release


class PackageVersionTests(unittest.TestCase):
    def test_bump_patch_updates_cli_and_xcode_without_rolling_minor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "macos/KMS.xcodeproj/project.pbxproj"
            project.parent.mkdir(parents=True)
            project.write_text("  MARKETING_VERSION = 1.4.9;\n  CURRENT_PROJECT_VERSION = 19;\n")
            cli = root / "main.go"
            cli.write_text('var buildVersion = "1.4.9-beta-dev"\n')
            self.assertEqual(bump_version.bump_patch(root), ("1.4.10", 20))
            updated = project.read_text()
            self.assertIn("MARKETING_VERSION = 1.4.10;", updated)
            self.assertIn("CURRENT_PROJECT_VERSION = 20;", updated)
            self.assertIn('"1.4.10-beta-dev"', cli.read_text())
            cli.write_text('var buildVersion = "1.5.0-beta-dev"\n')
            with self.assertRaises(SystemExit):
                bump_version.bump_patch(root)
            self.assertEqual(project.read_text(), updated)

    def test_app_metadata_matches_cli_and_image(self):
        root = Path(__file__).resolve().parents[1]
        project = (root / "macos/KMS.xcodeproj/project.pbxproj").read_text()
        version = bump_version.read_field(project, "MARKETING_VERSION", r"[0-9]+\.[0-9]+\.[0-9]+")
        build = bump_version.read_field(project, "CURRENT_PROJECT_VERSION", r"[0-9]+")
        self.assertIn(f'var buildVersion = "{version}-beta-dev"', (root / "main.go").read_text())
        script = Path(__file__).with_name("build.sh").read_text()
        template = Template(script.split("<<PLIST\n", 1)[1].split("\nPLIST", 1)[0])
        suffixes = re.findall(r"^ *suffix=(.*)$", script, re.MULTILINE)
        self.assertEqual(suffixes, ["-beta-dev", "-beta"])
        self.assertIn("-X main.buildVersion=$version$suffix", script)
        for suffix in suffixes:
            plist = template.substitute(base="dev.machms.TEST", version=version, build_number=build, suffix=suffix)
            info = plistlib.loads(plist.encode())
            self.assertEqual(info["CFBundleShortVersionString"], version)
            self.assertEqual(info["CFBundleVersion"], build)
            self.assertEqual(set(info["CFBundleLocalizations"]), {"en", "zh-Hans"})
            self.assertEqual(info["MacKMSVersion"], version + suffix)
            self.assertEqual(package_dmg.package_version(info, suffix == "-beta"), version + suffix)

    def test_release_and_development_versions(self):
        for release, suffix in ((True, ""), (False, "-dev")):
            info = {"CFBundleShortVersionString": "0.1.0"}
            self.assertEqual(package_dmg.package_version(info, release), "0.1.0" + suffix)
            info["MacKMSVersion"] = "0.1.0-beta" + suffix
            self.assertEqual(package_dmg.package_version(info, release), info["MacKMSVersion"])
            with self.assertRaises(SystemExit):
                package_dmg.package_version(info, not release)


class PythonCacheTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.previous = Path(tmp.name) / "old" / "math.so"
        self.fresh = Path(tmp.name) / "new" / "math.so"
        for path in (self.previous, self.fresh):
            path.parent.mkdir()
        self.previous.write_bytes(b"original|signed")
        self.fresh.write_bytes(b"original|unsigned")

    def restore(self):
        return python_cache.restore(self.fresh, self.previous, "A" * 40, "A123456789")

    @patch("python_cache.subprocess.run")
    @patch("python_cache.subprocess.check_output")
    def test_reuse_checks_both_slices_and_compares_code(self, output, run):
        def verify_or_normalize(args, **kwargs):
            if args[0] == "codesign":
                self.assertIn("--all-architectures", args)
                self.assertIn("--verify", args)
                self.assertIn("A" * 40, args[-2])
            else:
                self.assertEqual(args[0], "codesign_allocate")
                self.assertIn("x86_64", args)
                self.assertIn("arm64", args)
                source = args[args.index("-i") + 1]
                args[-1].write_bytes(source.read_bytes().split(b"|")[0])

        run.side_effect = verify_or_normalize
        archs = "x86_64 arm64"
        info = "flags=0x10000(runtime)\nTimestamp=valid\n"
        output.side_effect = [archs, archs, info, info]
        self.assertTrue(self.restore())
        self.assertEqual(self.fresh.read_bytes(), b"original|signed")
        self.assertEqual([c.args[0][3] for c in output.call_args_list[2:]], archs.split())
        for fresh, checks in (
            (b"changed|unsigned", [archs, archs, info, info]),
            (b"original|unsigned", [archs, "arm64"]),
            (b"original|unsigned", [archs, archs, info, "(runtime)"]),
            (b"original|unsigned", [archs, archs, "\nTimestamp=valid"]),
        ):
            with self.subTest(checks=checks):
                self.fresh.write_bytes(fresh)
                output.side_effect = checks
                self.assertFalse(self.restore())
                self.assertEqual(self.fresh.read_bytes(), fresh)
                self.assertEqual(self.previous.read_bytes(), b"original|signed")

    @patch("python_cache.architectures", return_value=["arm64"])
    @patch("python_cache.subprocess.run", side_effect=CalledProcessError(1, ["codesign", "--verify"]))
    def test_invalid_signature_or_missing_cache_leaves_fresh_file(self, run, archs):
        self.assertFalse(self.restore())
        self.previous.unlink()
        self.assertFalse(self.restore())
        run.assert_called_once()
        self.assertEqual(self.fresh.read_bytes(), b"original|unsigned")


class DiskImageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="MacKMS package ")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.app = root / "MacKMS.app"
        self.icon = self.app / "Contents/Resources/AppIcon.icns"
        self.icon.parent.mkdir(parents=True)
        self.icon.write_bytes(b"fixture")
        self.stage = root / "staged files"
        self.image = root / "MacKMS Development.dmg"

    def test_make_selects_layout_and_can_resume_packaging(self):
        root = Path(__file__).resolve().parents[1]
        tools = self.app.parent / "bin"
        tools.mkdir()
        env = {"PATH": str(tools), "TMPDIR": str(tools), "NOTARY_PROFILE": "unused"}
        probe = self.app.parent / "mode.mk"
        probe.write_text('mode:\n\t@echo "$$DMG_NO_FINDER"\n')

        def make(*args):
            return check_output(["/usr/bin/make", "-s", "-f", "Makefile", "-f", probe, *args],
                                text=True, cwd=root, env=env).strip()

        self.assertEqual(make("mode"), "0")
        (tools / "uv").symlink_to("/usr/bin/true")
        self.assertEqual(make("mode"), "1")
        self.assertEqual(make("mode", "DMG_NO_FINDER=0"), "0")
        self.assertIn("uv run", make("-n", "dmg-preview"))
        self.assertNotIn("uv run", make("-n", "dmg-preview", "DMG_NO_FINDER=0"))
        resume = make("-n", "release-dmg")
        self.assertIn("NOTARY_PROFILE= uv run", resume)
        self.assertIn("scripts/package_dmg.py --release", resume)
        self.assertNotIn("scripts/release.py", resume)

    @patch.dict("os.environ", {"DMG_NO_FINDER": "0"})
    @patch("package_dmg.check_call")
    @patch("package_dmg.shutil.which", return_value="/mock tools/create-dmg")
    def test_finder_layout_and_paths_with_spaces(self, which, call):
        package_dmg.create_dmg(self.app, self.stage, self.image)
        which.assert_any_call("create-dmg")
        commands = [list(map(str, c.args[0])) for c in call.call_args_list]
        args, = [cmd for cmd in commands if cmd[0] == which.return_value]
        self.assertEqual(args[-2:], [str(self.image), str(self.stage)])
        self.assertFalse({"--codesign", "--notarize", "--sandbox-safe", "--skip-jenkins"} & set(args))

        def values(flag, count=1):
            start = args.index(flag) + 1
            return args[start:start + count]

        prepared = commands[:commands.index(args)]
        self.assertTrue(any(str(self.app) in c and str(self.stage / self.app.name) in c for c in prepared))
        background, = values("--background")
        self.assertTrue(any(background in c for c in prepared))
        self.assertEqual(values("--volicon"), [str(self.icon)])
        self.assertNotIn("--hide-extension", args)
        width, height = map(int, values("--window-size", 2))
        name, x, y = values("--icon", 3)
        self.assertEqual(name, self.app.name)
        app, link = (int(x), int(y)), tuple(map(int, values("--app-drop-link", 2)))
        self.assertNotEqual(app, link)
        for x, y in (app, link):
            self.assertTrue(0 < x < width and 0 < y < height)

    @patch.dict("os.environ", {"DMG_NO_FINDER": "1"})
    @patch("package_dmg.finish_without_finder")
    @patch("package_dmg.check_call")
    @patch("package_dmg.shutil.which", return_value="/mock tools/create-dmg")
    def test_headless_layout_uses_intermediate_image(self, which, call, finish):
        package_dmg.create_dmg(self.app, self.stage, self.image)
        args = call.call_args.args[0]
        self.assertEqual(args[0], which.return_value)
        self.assertIn("--skip-jenkins", args)
        self.assertIn("--skip-finalize", args)
        self.assertNotEqual(args[-2], self.image)
        finish.assert_called_once_with(args[-2], self.image)

    @patch("package_dmg.check_call")
    @patch("package_dmg.shutil.which", return_value=None)
    def test_missing_create_dmg_offers_install_command(self, which, call):
        with self.assertRaisesRegex(SystemExit, "brew install create-dmg"):
            package_dmg.create_dmg(self.app, self.stage, self.image)
        which.assert_any_call("create-dmg")

    @patch("sys.argv", ["package_dmg.py", "--preview"])
    @patch.dict("os.environ", {"NOTARY_PROFILE": "unused"}, clear=True)
    @patch("package_dmg.notarize")
    @patch("package_dmg.publish")
    @patch("package_dmg.verify_image")
    @patch("package_dmg.create_dmg")
    @patch("package_dmg.check_output", return_value="arm64 x86_64\n")
    @patch("package_dmg.check_call")
    def test_preview_checks_layout_without_signing_or_submitting(
            self, call, output, create, verify, publish, notarize):
        info = {"CFBundleExecutable": "MacKMS", "CFBundleShortVersionString": "1.2.3"}
        with patch.object(package_dmg, "BUILD", self.app.parent), \
                patch.object(Path, "read_bytes", return_value=b"fixture"), \
                patch("package_dmg.plistlib.loads", return_value=info):
            package_dmg.main()
        image = create.call_args.args[2]
        create.assert_called_once_with(self.app, ANY, image)
        self.assertEqual(image.name, "MacKMS-1.2.3-dev-preview-arm64-x86_64.dmg")
        verify.assert_called_once_with(image, ANY, ANY, "1.2.3-dev", release=False,
                                       check_layout=True, preview=True)
        publish.assert_called_once_with(image)
        notarize.assert_not_called()
        for command in call.call_args_list + output.call_args_list:
            self.assertFalse({"--sign", "-s", "notarytool"} & set(command.args[0]))


class ReleaseTests(unittest.TestCase):
    @patch("package_dmg.check_call")
    @patch("package_dmg.check_output")
    def test_verification_checks_each_architecture(self, output, call):
        path = Path("component.so")
        info = "flags=0x10000(runtime)\nTimestamp=valid\n"
        for second in (info, "flags=(runtime)", "\nTimestamp=valid"):
            output.reset_mock()
            output.side_effect = ["arm64 x86_64", info, second]
            if second == info:
                package_dmg.verify(path, "-R=mock", release=True)
            else:
                with self.assertRaisesRegex(SystemExit, "x86_64"):
                    package_dmg.verify(path, "-R=mock", release=True)
            self.assertIn("get-task-allow", call.call_args.args[0][-2])
            self.assertEqual([c.args[0][3] for c in output.call_args_list[1:]], ["arm64", "x86_64"])
        output.side_effect = [info]
        package_dmg.verify(Path("fixture.dmg"), "-R=mock", release=True, image=True)
        self.assertNotIn("--arch", output.call_args.args[0])

    @patch("package_dmg.time.sleep")
    @patch("package_dmg.check_call")
    def test_detach_retries_transient_errors(self, call, sleep):
        call.side_effect = [CalledProcessError(1, ["hdiutil"]), None]
        package_dmg.detach(Path("mount"))
        self.assertEqual(call.call_count, 2)
        sleep.assert_called_once()

    @patch.dict("os.environ", {}, clear=True)
    def test_local_release_selectors_and_explicit_override(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            release, "__file__", str(Path(tmp) / "scripts/release.py")
        ):
            self.assertEqual(release.release_selectors(), (None, None, ""))
            local = Path(tmp) / ".env.release"
            local.write_text("# local only\nRELEASE_PROFILE=profile\nRELEASE_IDENTITY=abc\n")
            self.assertEqual(release.release_selectors(), (None, "profile", "ABC"))
            with patch.dict("os.environ", {"RELEASE_IDENTITY": "def"}):
                self.assertEqual(release.release_selectors(), (None, None, "DEF"))
            for bad in ("NOTARY_PROFILE=test", "RELEASE_IDENTITY=", "RELEASE_PROFILE=a\nRELEASE_PROFILE=b"):
                local.write_text(bad)
                with self.assertRaisesRegex(SystemExit, ".env.release"):
                    release.release_selectors()

    @patch("release.subprocess.run")
    def test_profile_must_authorize_this_service_for_distribution(self, x509):
        now = datetime(2026, 1, 2)
        team = "A123456789"
        entitlements = {
            "com.apple.developer.team-identifier": team,
            "com.apple.application-identifier": f"{team}.dev.machms.{team}.kmsd",
            "keychain-access-groups": [team + ".*"],
        }
        profile = dict(TeamIdentifier=[team], Platform=["OSX"], UUID="profile",
                       ProvisionsAllDevices=True, DeveloperCertificates=[b"fixture"],
                       CreationDate=now - timedelta(days=1), ExpirationDate=now + timedelta(days=1),
                       Entitlements=entitlements)
        x509.return_value = CompletedProcess([], 0, b"Developer ID Application: Test")
        self.assertEqual(len(list(release.signing_options(profile, now))), 1)
        for change in (dict(ProvisionsAllDevices=False), dict(ExpirationDate=now),
                       dict(Platform=["iOS"]), dict(TeamIdentifier=["B123456789"]),
                       dict(Entitlements={**entitlements, "keychain-access-groups": []}),
                       dict(Entitlements={**entitlements, "com.apple.security.get-task-allow": True})):
            with self.subTest(change=change):
                self.assertFalse(list(release.signing_options({**profile, **change}, now)))
        x509.return_value = CompletedProcess([], 0, b"Apple Development: Test")
        self.assertFalse(list(release.signing_options(profile, now)))

    @patch("package_dmg.check_call")
    @patch("package_dmg.check_output")
    def test_notary_wait_can_resume_without_another_upload(self, output, call):
        with tempfile.TemporaryDirectory() as tmp, patch.object(package_dmg, "BUILD", Path(tmp)):
            image = Path(tmp) / "test.dmg"
            image.write_bytes(b"signed")
            output.side_effect = [b'{"id": "abc"}', CalledProcessError(1, ["wait"]),
                                  b'{"status":"Accepted"}']
            with self.assertRaises(CalledProcessError):
                package_dmg.notarize(image, "test")
            call.assert_not_called()

            def staple(args):
                if args[2] == "staple":
                    image.write_bytes(b"stapled")
            call.side_effect = staple
            package_dmg.notarize(image, "test")
            package_dmg.notarize(image, "test")
            self.assertEqual([c.args[0][2] for c in output.call_args_list], ["submit", "wait", "wait"])
            self.assertEqual([c.args[0][2] for c in call.call_args_list], ["staple", "validate", "validate"])
            self.assertEqual(json.loads((Path(tmp) / "test.dmg.notary.json").read_text())["id"], "abc")

    @patch("package_dmg.check_call")
    @patch("package_dmg.check_output")
    def test_rejected_submission_does_not_get_stapled(self, output, call):
        with tempfile.TemporaryDirectory() as tmp, patch.object(package_dmg, "BUILD", Path(tmp)):
            image = Path(tmp) / "test.dmg"
            image.write_bytes(b"signed")
            output.side_effect = [b'{"id":"abc"}', b'{"status":"Invalid"}']
            with self.assertRaisesRegex(SystemExit, "Invalid"):
                package_dmg.notarize(image, "test")
            with self.assertRaisesRegex(SystemExit, "Invalid"):
                package_dmg.notarize(image, "test")
            self.assertEqual(output.call_count, 2)
            call.assert_not_called()
