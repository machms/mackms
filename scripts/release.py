"""Build a clean, Developer ID signed app using an installed kmsd profile."""
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import plistlib
import re
import subprocess
from tempfile import TemporaryDirectory

if __package__:
    from .package_dmg import DEVELOPER_ID, verify_components
else:
    from package_dmg import DEVELOPER_ID, verify_components


def signing_options(profile, now):
    teams = profile.get("TeamIdentifier", [])
    if len(teams) != 1 or not re.fullmatch(r"[A-Z0-9]{10}", teams[0]):
        return
    team = teams[0]
    ent = profile["Entitlements"]
    app_id = f"{team}.dev.machms.{team}.kmsd"
    groups = ent.get("keychain-access-groups", [])
    if not (profile.get("ProvisionsAllDevices") and "OSX" in profile["Platform"]
            and profile["CreationDate"] <= now < profile["ExpirationDate"]
            and ent.get("com.apple.application-identifier") == app_id
            and ent.get("com.apple.developer.team-identifier") == team
            and (app_id in groups or team + ".*" in groups)
            and not ent.get("com.apple.security.get-task-allow")):
        return

    # The modern keychain can sign with identities not listed by security find-identity.
    for cert in profile["DeveloperCertificates"]:
        result = subprocess.run(
            ["openssl", "x509", "-inform", "der", "-noout", "-subject", "-checkend", "0"],
            input=cert, capture_output=True,
        )
        if result.returncode == 0 and b"Developer ID Application:" in result.stdout:
            yield team, hashlib.sha1(cert).hexdigest().upper(), profile["UUID"]


def release_selectors():
    # Treat explicit selectors as one override, so a local UUID cannot
    # accidentally constrain a different certificate supplied on the CLI.
    keys = ("DEVELOPMENT_TEAM", "RELEASE_PROFILE", "RELEASE_IDENTITY")
    options = {k: os.environ[k] for k in keys if os.environ.get(k)}
    local = Path(__file__).resolve().parents[1] / ".env.release"
    if not options and local.is_file():
        # Only read literal identifiers. Never source this file or forward
        # its contents to subprocesses as environment variables.
        for number, line in enumerate(local.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if key not in keys or key in options or not value:
                raise SystemExit(f".env.release 第 {number} 行的发行签名选项无效或重复")
            options[key] = value
    return options.get("DEVELOPMENT_TEAM"), options.get("RELEASE_PROFILE"), options.get("RELEASE_IDENTITY", "").upper()


def select_profile():
    wanted_team, wanted_profile, wanted_identity = release_selectors()
    candidates = set()
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    for folder in ("Developer/Xcode/UserData", "MobileDevice"):
        directory = Path.home() / "Library" / folder / "Provisioning Profiles"
        for path in directory.glob("*.provisionprofile"):
            result = subprocess.run(["security", "cms", "-D", "-i", path], capture_output=True)
            if result.returncode:
                continue
            try:
                profile = plistlib.loads(result.stdout)
                if wanted_profile and wanted_profile not in (profile["UUID"], profile.get("Name")):
                    continue
                options = list(signing_options(profile, now))
            except (plistlib.InvalidFileException, KeyError, TypeError, ValueError, AttributeError):
                # The system profile directories also contain unrelated app profiles.
                continue
            for team, identity, uuid in options:
                if wanted_team and wanted_team != team:
                    continue
                if wanted_identity and wanted_identity != identity:
                    continue
                candidates.add((team, identity, uuid))
    if not candidates:
        raise SystemExit("未找到有效的 kmsd 发行描述文件。请在 Xcode 安装匹配的 Developer ID 描述文件并检查筛选条件。")
    if len(candidates) != 1:
        raise SystemExit("有多个发行签名选项，请指定 RELEASE_PROFILE 和 RELEASE_IDENTITY。\n"
                         + "\n".join(f"团队 {t}  描述文件 {p}  证书 {i}" for t, i, p in sorted(candidates)))
    return candidates.pop()


def main():
    team, identity, uuid = select_profile()
    print(f"Developer ID Application · {team} · {identity[-8:]}", flush=True)
    root = Path(__file__).resolve().parents[1]
    out = root / "build/release"
    out.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory(dir=out) as work:
        subprocess.run(
            ["bash", "scripts/build.sh", "--release", work, uuid], check=True, cwd=root,
            env=dict(os.environ, SIGN_IDENTITY=identity, DEVELOPMENT_TEAM=team),
        )
        app = Path(work) / "MacKMS.app"
        daemon = app / "Contents/Helpers/kmsd.app"
        embedded = daemon / "Contents/embedded.provisionprofile"
        data = subprocess.check_output(["security", "cms", "-D", "-i", embedded])
        if plistlib.loads(data)["UUID"] != uuid:
            raise SystemExit("kmsd 未嵌入选定的发行描述文件")
        group = f"{team}.dev.machms.{team}.kmsd"
        subprocess.check_call([
            "codesign", "--verify", "--strict",
            f'-R=certificate leaf = H"{identity}" and entitlement["keychain-access-groups"] = "{group}"'
            f' and entitlement["com.apple.application-identifier"] = "{group}"', daemon,
        ])
        verify_components(app, f'-R=anchor apple generic and {DEVELOPER_ID} and certificate leaf = H"{identity}"')
        target = out / app.name
        previous = Path(work) / "previous.app"
        if target.exists():
            target.rename(previous)
        try:
            app.rename(target)
        except OSError:
            if previous.exists():
                previous.rename(target)
            raise
    print("已生成 build/release/MacKMS.app")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"发行构建失败（退出码 {error.returncode}）。如未找到签名身份，请检查钥匙串是否解锁并确认私钥可用。")
