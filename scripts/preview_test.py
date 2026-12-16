"""Verify the documented scripts against the packaged offline inspector."""
import hashlib
import hmac
import json
from pathlib import Path
import re
import subprocess

example = Path("docs/http-usage.md").read_text(encoding="utf-8")
client, pre, post = re.findall(r"```python\n(.*?)```", example, re.S)
compile(client, "orders.py", "exec")
route = dict(id="detail", name="订单详情", method="GET", regex=True,
             path=r"^/(?P<region>[a-z]{2})/orders/(?P<id>[0-9]+)$",
             output="/v2/purchases/${id}", response="stream",
             uses=[dict(name="SIGNATURE", position="header:X-Signature")],
             pre=dict(name="sign_order", source=pre, mode="pooled",
                      read="SIGN_KEY", requestWrites="SIGNATURE"))
login = dict(id="login", name="登录", method="POST", path="/eu/login",
             output="/oauth/token", response="local_ack",
             post=dict(name="save_login", source=post, mode="oneshot",
                       body=True, sessionWrites="ACCESS_TOKEN"))
config = dict(hosts=[dict(id="orders", input="orders.test", origin="https://orders.example.com",
                          routes=[route, login])])


def inspect(action, path, method="GET", **fields):
    arg = dict(action=action, host="orders.test", method=method, path=path, config=config, **fields)
    result = subprocess.run(
        ["build/MacKMS.app/Contents/Helpers/kms-proxy", "--preview"],
        input=json.dumps(arg).encode(), capture_output=True, timeout=10, check=True
    )
    reply = json.loads(result.stdout)
    if reply["Error"]:
        raise RuntimeError(reply["Error"])
    return reply


inspect("validate", "/")
assert inspect("match", "/us/orders/008?tag=a")["Match"]["Captures"] == ["region=us", "id=008"]
assert not inspect("match", "/us/orders/abc")["Match"]["Captures"]
assert not inspect("match", "/health")["Match"]["Scripts"]
signed = inspect("pre", "/xx/orders/42?tag=b&tag=a", variables="SIGN_KEY=demo",
                 headers="X-Signature: [[kms:SIGNATURE]]")
signature = hmac.new(b"demo", b"GET\n/v2/purchases/42?tag=b&tag=a", hashlib.sha256).hexdigest()
assert signature in signed["Output"]
assert signed["Match"]["URL"] == "https://orders.example.com/v2/purchases/42?tag=b&tag=a"
for original in ("", "ACCESS_TOKEN=demo"):
    response = inspect("post", "/eu/login", "POST", session=original, status=200,
                       headers="Content-Type: application/json\nSet-Cookie: private",
                       body='{"code":0,"data":{"token":"demo"}}')
    assert "demo" not in response["Output"] and "private" not in response["Output"]
    assert json.loads(response["Output"].splitlines()[-1]) == {"code": 0, "message": "success", "data": None}
    assert bool(response["Changes"]) == (not original)
print("Documented routes, Python signature, login acknowledgement and change detection OK")
