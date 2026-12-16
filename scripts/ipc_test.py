"""Ephemeral smoke test for both signed XPC roles. No agent is installed."""
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
from uuid import uuid4

bundle = Path("build/MacKMS.app/Contents").resolve()
helpers = bundle / "Helpers"
uid = f"gui/{os.getuid()}"
job = plistlib.loads((bundle / "Library/LaunchAgents/kmsd.plist").read_bytes())
job["Program"] = str(bundle.parent / job.pop("BundleProgram"))
if subprocess.run(["launchctl", "print", uid + "/" + job["Label"]],
                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
    raise SystemExit("已有正在使用的服务，跳过临时加载")
job["Label"] += ".test." + uuid4().hex
with tempfile.TemporaryDirectory(dir="build") as root:
    path = Path(root).resolve() / "test.plist"
    path.write_bytes(plistlib.dumps(job))
    subprocess.run(["launchctl", "bootstrap", uid, path], check=True)
    try:
        subprocess.run([helpers / "mkms", "status"], check=True, timeout=12)
        subprocess.run([bundle / "MacOS/MacKMS", "--check-connection"], check=True, timeout=12)
        # Same team, wrong identifier. The CLI must not reach the listener.
        impostor = path.parent / "other"
        impostor.write_bytes((helpers / "mkms").read_bytes())
        impostor.chmod(0o700)
        subprocess.run(["codesign", "--force", "--options", "runtime", "--sign",
                        os.environ.get("SIGN_IDENTITY","Apple Development"),
                        "--identifier", "dev.machms.probe.other", impostor], check=True)
        for lang, reason in (("zh_CN.UTF-8", "无法连接"), ("en_US.UTF-8", "Could not connect")):
            result = subprocess.run([impostor, "status"], capture_output=True, timeout=12,
                                    env={**os.environ, "LC_ALL": lang})
            if result.returncode != 1 or reason.encode() not in result.stderr:
                raise SystemExit(f"身份隔离测试失败 ({lang})")
        print("XPC roles OK")
    finally:
        subprocess.run(["launchctl","bootout",uid + "/" + job["Label"]], check=True)
