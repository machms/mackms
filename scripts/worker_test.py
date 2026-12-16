"""Allocate ephemeral loopback ports for the signed integration test."""
from contextlib import ExitStack
import re
import socket
import subprocess

metadata = subprocess.check_output(
    ["codesign", "-dvv", "build/MacKMS.app"], stderr=subprocess.STDOUT, text=True
)
team = re.search(r"^TeamIdentifier=([A-Z0-9]{10})$", metadata, re.M)
if not team:
    raise SystemExit("请先构建签名版应用")
count = int(subprocess.check_output(["build/worker-tests", "--count"]))
ports = []
with ExitStack() as stack:
    for _ in range(count):
        listener = stack.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        ports.append(str(listener.getsockname()[1]))
subprocess.run(["build/worker-tests", team[1], *ports], timeout=45, check=True)
