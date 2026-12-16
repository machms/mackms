"""Sign, mount and test a MacKMS disk image. Notarization is explicit and resumable."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import time
import shutil
from subprocess import CalledProcessError, STDOUT, TimeoutExpired, check_call, check_output
from tempfile import TemporaryDirectory

BUILD = Path(__file__).resolve().parents[1] / "build"
WINDOW = (240, 140, 660, 432)  # 660 x 400 artwork plus the Finder title bar
APP_POSITION, DROP_POSITION = (160, 170), (500, 170)
ICON_SIZE, TEXT_SIZE = 112, 14
DEVELOPER_ID = ("certificate 1[field.1.2.840.113635.100.6.2.6] exists and "
                "certificate leaf[field.1.2.840.113635.100.6.1.13] exists")


def verify(path, requirement, *, release, image=False):
    if release and not image:
        requirement += ' and ! (entitlement["com.apple.security.get-task-allow"] exists)'
    check_call(["codesign", "--verify", "--strict", "--all-architectures", requirement, path])
    if not release:
        return
    if image:
        arches = [None]
    else:
        binary = path
        if path.is_dir():
            info = plistlib.loads((path / "Contents/Info.plist").read_bytes())
            binary = path / "Contents/MacOS" / info["CFBundleExecutable"]
        arches = check_output(["lipo", "-archs", binary], text=True).split()
        if not arches:
            raise SystemExit(f"无法确认发行组件架构 {path.name}")
    for arch in arches:
        flags = ["--arch", arch] if arch else []
        details = check_output(["codesign", "-dvvv", *flags, path], stderr=STDOUT, text=True)
        if "\nTimestamp=" not in details or (not image and "(runtime)" not in details):
            raise SystemExit(f"发行签名缺少安全时间戳或 Hardened Runtime：{path.name} {arch or ''}")


def verify_components(app, requirement):
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    base, _, role = info["CFBundleIdentifier"].rpartition(".")
    if role != "gui" or not re.fullmatch(r"dev\.machms\.[A-Z0-9]{10}", base):
        raise SystemExit("应用标识无效")
    requirement += f' and certificate leaf[subject.OU] = "{base.rsplit(".", 1)[1]}"'
    helpers = app / "Contents/Helpers"
    roles = {app: "gui", helpers / "kmsd.app": "kmsd", helpers / "kms-python": "python",
             helpers / "kms-proxy": "proxy", helpers / "mkms": "cli"}
    for code, role in roles.items():
        verify(code, f'{requirement} and identifier "{base}.{role}"', release=True)
    for code in [*helpers.iterdir(), *(app / "Contents/Frameworks").iterdir()]:
        if code not in roles:
            verify(code, requirement, release=True)


def detach(mount):
    for attempt in range(3):
        try:
            check_call(["hdiutil", "detach", "-quiet", mount])
            return
        except CalledProcessError:
            if attempt == 2:
                raise
            time.sleep(0.5)


@contextmanager
def mounted(image, mount, *, writable=False):
    check_call(["hdiutil", "attach", "-quiet", "-readwrite" if writable else "-readonly",
                "-nobrowse", "-noautoopen", "-mountpoint", mount, image])
    try:
        yield
    finally:
        detach(mount)


def finish_without_finder(writable, image):
    """Set Finder's icon view on the actual volume so the background alias stays valid."""
    from ds_store import DSStore
    from mac_alias import Alias

    print("正在写入安装窗口背景和图标位置，无需 Finder 自动化权限。", flush=True)
    mount = image.parent / "layout"
    mount.mkdir()
    with mounted(writable, mount, writable=True):
        background = Alias.for_file(str(mount / ".background/install.tiff"))
        # Don't encode a build machine's temporary path in a distributed image.
        background.volume.posix_path = b"/Volumes/MacKMS"
        with DSStore.open(str(mount / ".DS_Store"), "w+") as store:
            store["."]["vSrn"] = ("long", 1)
            store["."]["icvl"] = ("type", b"icnv")
            store["."]["bwsp"] = {
                "WindowBounds": "{{%d, %d}, {%d, %d}}" % WINDOW,
                "ContainerShowSidebar": False, "ShowSidebar": False, "SidebarWidth": 0,
                "ShowToolbar": False, "ShowStatusBar": False, "ShowPathbar": False, "ShowTabView": False,
            }
            store["."]["icvp"] = {
                "viewOptionsVersion": 1, "backgroundType": 2, "backgroundImageAlias": background.to_bytes(),
                "backgroundColorRed": 1., "backgroundColorGreen": 1., "backgroundColorBlue": 1.,
                "gridOffsetX": 0., "gridOffsetY": 0., "gridSpacing": 100., "arrangeBy": "none",
                "showIconPreview": True, "showItemInfo": False, "labelOnBottom": True,
                "textSize": float(TEXT_SIZE), "iconSize": float(ICON_SIZE),
                "scrollPositionX": 0., "scrollPositionY": 0.,
            }
            store["MacKMS.app"]["Iloc"] = APP_POSITION
            store["Applications"]["Iloc"] = DROP_POSITION
    check_call(["hdiutil", "convert", writable, "-format", "UDZO", "-imagekey", "zlib-level=9", "-o", image])


def create_dmg(app, stage, image):
    tool = shutil.which("create-dmg")
    if not tool:
        raise SystemExit("缺少 create-dmg，请先运行 brew install create-dmg")
    stage.mkdir()
    check_call(["ditto", "--norsrc", app, stage / app.name])
    background = stage.parent / "install.tiff"
    check_call(["swift", "-module-cache-path", BUILD / "ModuleCache",
                Path(__file__).with_name("dmg_background.swift"), background])
    # Hiding .app writes FinderInfo to the signed bundle and breaks strict verification.
    # Keep signing and notarization outside create-dmg so retries use the same bytes.
    args = [
        tool, "--volname", "MacKMS", "--volicon", app / "Contents/Resources/AppIcon.icns",
        "--background", background, "--window-pos", *map(str, WINDOW[:2]),
        "--window-size", *map(str, WINDOW[2:]), "--icon-size", str(ICON_SIZE), "--text-size", str(TEXT_SIZE),
        "--icon", app.name, *map(str, APP_POSITION), "--app-drop-link", *map(str, DROP_POSITION),
        "--format", "UDZO", "--filesystem", "HFS+",
    ]
    no_finder = os.environ.get("DMG_NO_FINDER") == "1"
    output = image
    if no_finder:
        args.extend(["--skip-jenkins", "--skip-finalize"])
        output = image.with_name("writable.dmg")
    try:
        check_call([*args, output, stage], timeout=240)
    except TimeoutExpired:
        raise SystemExit("create-dmg 超时，请检查上方输出。")
    except CalledProcessError as error:
        if not no_finder and error.returncode == 64:
            raise SystemExit("Finder 排版失败。可安装 uv（brew install uv）并用 DMG_NO_FINDER=1 重试。"
                             "已有签名发行应用时，只需运行 make release-dmg DMG_NO_FINDER=1。")
        raise
    if no_finder:
        finish_without_finder(output, image)


def verify_image(image, mount, requirement, version, release, notarized=False, *,
                 check_layout=False, preview=False):
    if not preview:
        verify(image, requirement, release=release, image=True)
    check_call(["hdiutil", "verify", "-quiet", image])
    with mounted(image, mount):
        if os.readlink(mount / "Applications") != "/Applications":
            raise SystemExit("镜像内的 Applications 快捷方式无效")
        if check_layout:
            for asset in (".DS_Store", ".background/install.tiff", ".VolumeIcon.icns"):
                path = mount / asset
                if not path.is_file() or not path.stat().st_size:
                    raise SystemExit(f"镜像内缺少 Finder 布局资源 {asset}")
        app = mount / "MacKMS.app"
        check_call(["codesign", "--verify", "--deep", "--strict", requirement, app])
        helpers = app / "Contents/Helpers"
        if release:
            verify_components(app, requirement)
        if check_output([helpers / "mkms", "version"], text=True).strip() != f"mkms {version}":
            raise SystemExit("镜像内 CLI 版本与应用不一致")
        if notarized:
            check_call(["spctl", "--assess", "-vv", "--type", "open",
                        "--context", "context:primary-signature", image])
            check_call(["spctl", "--assess", "-vv", "--type", "execute", app])


def sha256(image):
    digest = hashlib.sha256()
    with image.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_receipt(receipt, data):
    with TemporaryDirectory(dir=receipt.parent) as work:
        temp = Path(work) / receipt.name
        temp.write_text(json.dumps(data) + "\n")
        temp.replace(receipt)


def publish(image):
    digest = sha256(image)
    checksum = image.with_name(image.name + ".sha256")
    checksum.write_text(f"{digest}  {image.name}\n", encoding="ascii")
    check_call(["shasum", "-a", "256", "-c", checksum.name], cwd=image.parent)
    image.replace(BUILD / image.name)
    checksum.replace(BUILD / checksum.name)


def notarize(image, profile):
    # Keep the submission ID even if the connection or the local wait is interrupted.
    receipt = BUILD / (image.name + ".notary.json")
    digest = sha256(image)
    previous = json.loads(receipt.read_text()) if receipt.exists() else {}
    if previous.get("stapled_sha256") == digest:
        check_call(["xcrun", "stapler", "validate", image])
        return
    auth = ["--keychain-profile", profile, "--output-format", "json", "--no-progress"]
    tool = ["xcrun", "notarytool"]
    if previous.get("sha256") == digest:
        submission = previous["id"]
    else:
        print(f"正在向 Apple 提交 {image.name}", flush=True)
        data = check_output([*tool, "submit", image, "--no-wait", *auth])
        submission = json.loads(data)["id"]
        previous = {"sha256": digest, "id": submission}
        write_receipt(receipt, previous)
    print(f"Apple 公证任务 {submission}", flush=True)
    status = previous.get("status")
    if status != "Invalid":
        status = json.loads(check_output([*tool, "wait", submission, *auth]))["status"]
        if status == "Invalid":
            previous["status"] = status
            write_receipt(receipt, previous)
    if status != "Accepted":
        raise SystemExit(f"公证结果为 {status}，请用 xcrun notarytool log "
                         f"{submission} --keychain-profile {profile} 查看详情")
    check_call(["xcrun", "stapler", "staple", image])
    check_call(["xcrun", "stapler", "validate", image])
    previous["stapled_sha256"] = sha256(image)
    write_receipt(receipt, previous)


def package_version(info, release):
    # Keep the version of an already signed app when repackaging older builds.
    number = info["CFBundleShortVersionString"]
    suffix = "" if release else "-dev"
    version = info.get("MacKMSVersion", number + suffix)
    if version not in (number + suffix, number + "-beta" + suffix):
        raise SystemExit("应用版本与打包模式不一致")
    return version


def main():
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--release", action="store_true")
    modes.add_argument("--notarize", action="store_true")
    modes.add_argument("--preview", action="store_true",
                       help="使用现有开发版应用生成独立预览，不构建、不签名、不公证")
    args = parser.parse_args()
    release = args.release or args.notarize
    profile = os.environ.get("NOTARY_PROFILE", "") if release else ""
    app = (BUILD / "release" if release else BUILD) / "MacKMS.app"
    if not app.is_dir():
        raise SystemExit(f"找不到 {app}，请先构建应用")
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    version = package_version(info, release)
    binary = app / "Contents/MacOS" / info["CFBundleExecutable"]
    arch = check_output(["lipo", "-archs", binary], text=True).strip().replace(" ", "-")
    variant = "-preview" if args.preview else ""
    name = f"MacKMS-{version}{variant}-{arch}.dmg"
    with TemporaryDirectory(dir=BUILD, prefix="dmg-") as work:
        temp = Path(work)
        stage, mount, image = temp / "stage", temp / "mount", temp / name
        mount.mkdir()
        check_call(["codesign", "--verify", "--deep", "--strict", app])
        check_call(["codesign", "-d", f"--extract-certificates={temp}/cert", app])
        identity = hashlib.sha1((temp / "cert0").read_bytes()).hexdigest().upper()
        requirement = f'-R=anchor apple generic and certificate leaf = H"{identity}"'
        if release:
            requirement += " and " + DEVELOPER_ID
        verify(app, requirement, release=release)

        if args.notarize:
            check_call(["shasum", "-a", "256", "-c", name + ".sha256"], cwd=BUILD)
            check_call(["ditto", BUILD / name, image])
            verify_image(image, mount, requirement, version, release=True)
        else:
            create_dmg(app, stage, image)
            if args.preview:
                verify_image(image, mount, requirement, version, release=False,
                             check_layout=True, preview=True)
                publish(image)
                print(f"已验证本地预览 build/{name}（镜像未签名）")
                return
            flags = ["--timestamp"] if release else []
            check_call(["codesign", *flags, "--sign", identity, "--identifier",
                        info["CFBundleIdentifier"] + ".dmg", image])
            verify_image(image, mount, requirement, version, release, check_layout=True)
            publish(image)
            print(f"已签名并验证 build/{name}", flush=True)
            if not profile:
                if release:
                    print("未提交公证。可使用 make notarize 单独提交此镜像。")
                return
            check_call(["ditto", BUILD / name, image])

        try:
            notarize(image, profile or "KMS-NOTARY")
        except CalledProcessError:
            raise SystemExit("Apple 公证或票据验证失败。签名镜像已保留，检查公证配置后可用 make notarize 重试。")
        verify_image(image, mount, requirement, version, release=True, notarized=True)
        publish(image)
        print(f"公证、票据和 Gatekeeper 验证通过 build/{name}")


if __name__ == "__main__":
    try:
        main()
    except CalledProcessError as error:
        raise SystemExit(f"镜像打包或验证失败，{error.cmd[0]} 退出码为 {error.returncode}。")
