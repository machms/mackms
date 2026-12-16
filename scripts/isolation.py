"""Run with make isolation. Only the randomly generated probe is queried."""
from pathlib import Path
import re
import select
import subprocess
import sys
from uuid import UUID

daemon = Path(sys.argv[1]).resolve()
signature = subprocess.check_output(["codesign", "-dvv", daemon], stderr=subprocess.STDOUT, text=True)
team = re.search(r"^TeamIdentifier=([A-Z0-9]{10})$", signature, re.M)
if not team or len(sys.argv) < 4:
    raise SystemExit("需要开发签名服务以及两个独立的测试程序")
group = f"{team[1]}.dev.machms.{team[1]}.kmsd"
helpers = daemon.parents[3]
for target in (helpers.parent.parent, helpers / "mkms", helpers / "kms-proxy", helpers / "kms-python", daemon):
    entitlements = subprocess.run(
        ["codesign", "--display", "--entitlements", "-", target],
        capture_output=True, check=True, text=True
    ).stdout
    if target == daemon:
        if "keychain-access-groups" not in entitlements or group not in entitlements:
            raise SystemExit("kmsd 缺少专属 Keychain 访问组")
    elif "keychain-access-groups" in entitlements or group in entitlements:
        raise SystemExit("非服务组件不应声明 Keychain 访问组")
print("Signed Keychain entitlements OK", flush=True)
with subprocess.Popen([daemon, "--check-isolation"], stdin=subprocess.PIPE,
                      stdout=subprocess.PIPE, text=True) as proc:
    try:
        if not select.select([proc.stdout], [], [], 30)[0]:
            raise RuntimeError("等待 Keychain 超时")
        service = proc.stdout.readline().strip()
        if not service.startswith("dev.machms.probe."):
            raise RuntimeError("测试条目未就绪")
        UUID(service.split(".")[-1])
        for observer in sys.argv[2:]:
            print(Path(observer).name, flush=True)
            subprocess.run([Path(observer).resolve(), service, group], check=True, timeout=15)
    finally:
        if proc.poll() is None:
            proc.stdin.write("done\n")
            proc.stdin.flush()
        print(proc.stdout.read().strip())
    if proc.wait() != 0:
        raise SystemExit("服务自检失败")
