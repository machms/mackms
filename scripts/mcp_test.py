"""Exercise the packaged MCP server over stdio without creating a real user draft."""
import hashlib
import json
from pathlib import Path
import plistlib
import signal
import subprocess
import tempfile

APP = Path("build/MacKMS.app/Contents").resolve()
VERSION = plistlib.loads((APP / "Info.plist").read_bytes())["MacKMSVersion"]


def check(client, version):
    seq = 0

    def send(method, params, notify=False):
        nonlocal seq
        request = dict(jsonrpc="2.0", method=method, params=params)
        if not notify:
            seq += 1
            request["id"] = seq
        client.stdin.write(json.dumps(request) + "\n")
        client.stdin.flush()
        if not notify:
            response = json.loads(client.stdout.readline())
            assert response["id"] == seq and "error" not in response, response
            return response["result"]

    def call(name, fail=False, **args):
        answer = send("tools/call", dict(name=name, arguments=dict(protocol="trino", **args)))
        assert answer.get("isError", False) == fail, answer
        if fail:
            return answer["content"][0]["text"]
        return answer["structuredContent"]

    hello = send("initialize", dict(protocolVersion=version, capabilities={},
                                    clientInfo=dict(name="mackms-tests", version="1")))
    assert hello["protocolVersion"] == version
    assert hello["serverInfo"]["version"] == VERSION
    assert set(hello["capabilities"]) == {"tools"}
    send("notifications/initialized", {}, notify=True)
    tools = {t["name"]: t for t in send("tools/list", {})["tools"]}
    assert set(tools) == {"list_protocols", "get_script_spec", "get_script_examples",
                          "analyze_request", "test_script", "save_script"}
    assert "expect" in tools["test_script"]["inputSchema"]["properties"]["cases"]["items"]["required"]
    assert call("get_script_spec")["protocol"] == "trino"
    source = call("get_script_examples")["allowlist.py"]
    assert source == (APP / "Resources/Interceptors/allowlist.py").read_text()
    example = call("analyze_request", sql="SELECT * FROM orders", catalog="Hive", schema="Sales")
    assert example["context"]["tables"] == ["hive.sales.orders"]
    if version == "2025-06-18":
        return

    def sample(sql, expect="deny"):
        return dict(sql=sql, expect=expect, catalog="hive", schema="reports")

    cases = [
        sample("SELECT * FROM report", "allow"),
        sample("SELECT * FROM hive.sales.orders", "allow"),
        sample("SELECT * FROM report JOIN private.users ON TRUE"),
        sample("WITH x AS (SELECT * FROM private.users) SELECT * FROM x"),
        sample("SELECT * FROM report WHERE id IN (SELECT id FROM private.users)"),
        sample("UPDATE report SET x = 1"), sample("DELETE FROM report"),
        sample("DROP TABLE report"),
    ]
    good = call("test_script", source=source, cases=cases)
    assert good["passed"] and good["sha256"] == hashlib.sha256(source.encode()).hexdigest()
    assert [r["status"] for r in good["results"]] == [c["expect"] for c in cases]
    # Never ask to save a valid filename in a real account.
    call("save_script", fail=True, filename="../not-a-filename.py", sha256=good["sha256"])
    broken = call("test_script", source="def intercept(ctx):\n    raise ValueError('hidden marker')",
                  cases=[sample("SELECT 1"), sample("SELECT 1; SELECT 2")])
    assert not broken["passed"] and "sha256" not in broken
    assert [r["status"] for r in broken["results"]] == ["error", "unsupported"]
    assert broken["results"][0]["line"] == 2 and "hidden marker" not in str(broken)
    assert "1" in call("test_script", fail=True, source="def intercept(ctx)", cases=cases)


def timeout(*_):
    raise TimeoutError("mkms mcp did not respond")


signal.signal(signal.SIGALRM, timeout)
for version in ("2025-06-18", "2025-11-25"):
    with tempfile.TemporaryDirectory() as work:
        link = Path(work) / "mkms"
        link.symlink_to(APP / "Helpers/mkms")
        client = subprocess.Popen([link, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  text=True, cwd=work, env={"LC_ALL": "en_US.UTF-8"})
        try:
            signal.alarm(60)
            check(client, version)
            client.stdin.close()
            assert client.wait(timeout=5) == 0
        finally:
            signal.alarm(0)
            if client.poll() is None:
                client.kill()
                client.wait()
    print(f"mkms {VERSION} MCP {version} OK")
