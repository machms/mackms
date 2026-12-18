"""The preloaded, pipe-only SDK. The Go worker enforces all permissions."""
import ast
import base64
import hashlib
import hmac
import json
import math
import warnings  # hmac imports warnings lazily for non-OpenSSL constructors.
import struct
import sys
import time
from types import SimpleNamespace


def read_frame(reader):
    header = reader.read(4)
    while len(header) < 4:
        chunk = reader.read(4 - len(header))
        if not chunk:
            raise EOFError
        header += chunk
    size, = struct.unpack(">I", header)
    if not 0 < size <= 4 * 1024 * 1024:
        raise ValueError
    parts = bytearray()
    while len(parts) < size:
        data = reader.read(size - len(parts))
        if not data:
            raise EOFError
        parts.extend(data)
    return json.loads(parts)


def write_frame(writer, data):
    body = json.dumps(data, ensure_ascii=False, allow_nan=False).encode()
    if len(body) > 4 * 1024 * 1024:
        raise ValueError
    frame = memoryview(struct.pack(">I", len(body)) + body)
    while frame:
        frame = frame[writer.write(frame):]
    writer.flush()


class Headers(dict):
    # Preserve the list of values for indexing and the first value for get().
    def __contains__(self, name):
        return super().__contains__(name.lower())

    def __getitem__(self, name):
        return super().__getitem__(name.lower())

    def get(self, name, default=None):
        values = super().get(name.lower())
        return values[0] if values else default


class Response:
    def __init__(self, data):
        self.status = data["Status"]
        self.headers = Headers({k.lower(): v for k, v in (data["Headers"] or {}).items()})
        self.body = base64.b64decode(data["Body"]) if data["Body"] is not None else None

    def text(self):
        return self.body.decode("utf-8")

    def json(self):
        return json.loads(self.body)

    def raise_for_status(self):
        if not 200 <= self.status < 300:
            raise ValueError


class Environment:
    def __init__(self, rpc):
        self.rpc = rpc

    def get(self, name, default=None):
        value = self.rpc("get", name=name)
        return default if value is None else value

    def require(self, name):
        value = self.get(name)
        if value is None:
            raise ValueError
        return value

    def set(self, name, value, scope="request", ttl=None):
        if not isinstance(value, str) or (ttl is not None and type(ttl) is not int):
            raise ValueError
        self.rpc("set", name=name, value=value, scope=scope, ttl=ttl)

    def unset(self, name, scope="request"):
        self.rpc("unset", name=name, scope=scope)


def execute(job, read, send):
    run = job["run"]

    def done():
        # Leave a full execution window before the 30-second CPU limit.
        try:
            retire = time.process_time() >= 24
        except OSError:
            retire = True
        send({"run": run, "op": "done", "retire": retire})

    if job.get("check"):
        tree = ast.parse(job["source"])
        functions = [node for node in tree.body
                     if isinstance(node, ast.FunctionDef) and node.name == job["phase"]]
        if len(functions) != 1:
            raise ValueError
        args = functions[0].args
        if len(args.posonlyargs) + len(args.args) != 1 or args.kwonlyargs:
            raise ValueError
        compile(tree, "<script>", "exec")
        if job["phase"] == "intercept":
            if args.vararg or args.kwarg:
                raise ValueError
            send(True)
            return
        done()
        return

    # One request per process. Interceptors only receive protocol metadata
    # and can allow, deny or request local confirmation. There is no host RPC.
    if job["phase"] == "intercept":
        if type(job["input"]) is not dict:
            raise TypeError
        namespace = {"__name__": "kms_interceptor"}
        exec(compile(job["source"], "<script>", "exec"), namespace)
        decision = namespace["intercept"](job["input"])
        if type(decision) is str and decision == "confirm" and job.get("confirmation") is True:
            send(decision)
            return
        if decision is not True and decision is not False:
            raise TypeError
        send(decision)
        return

    sequence = 0

    def rpc(op, **fields):
        nonlocal sequence
        sequence += 1
        send(dict(run=run, id=sequence, op=op, **fields))
        result = read()
        if result["run"] != run or result["id"] != sequence:
            raise ValueError
        return result["result"]

    def helper(method, name, timeout_ms=2000, params=None, headers=None, json=None):
        return Response(rpc("http", method=method, name=name, timeout=timeout_ms,
                            params=params, headers=headers, data=json))

    def render():
        return base64.b64decode(rpc("render") or "")

    request = SimpleNamespace(method=job["method"], host=job["host"],
        path_query=job["path"], headers=Headers({k.lower(): v for k,v in job["headers"].items()}),
        render_body=render, json_template=lambda: json.loads(base64.b64decode(job["template"])))
    ctx = SimpleNamespace(env=Environment(rpc), request=request,
        http=SimpleNamespace(get=lambda name, **kw: helper("GET",name,**kw),
                             post=lambda name, **kw: helper("POST",name,**kw)))
    if job.get("response") is not None:
        ctx.response = Response(job["response"])
    program = compile(job["source"], "<script>", "exec")
    namespace = {"__name__": "kms_script"}
    exec(program, namespace)
    namespace[job["phase"]](ctx)
    done()


def restrict(event, args):
    # Surface denied calls as exceptions even for APIs returning error numbers.
    # OS-level isolation is already installed by the native bootstrap.
    if event == "open" or event.startswith(("os.", "socket.", "ctypes.", "subprocess.", "_thread.")):
        raise PermissionError


def prepare():
    # Only the bootstrap opens descriptors, before applying the native sandbox.
    reader = open(3, "rb", buffering=0)
    writer = open(4, "wb", buffering=0)
    sys.stdin = sys.stdout = sys.stderr = None
    return lambda: main(reader, writer)


def main(reader, writer):
    def read():
        return read_frame(reader)

    def send(data):
        write_frame(writer, data)

    sys.addaudithook(restrict)
    while True:
        try:
            job = read()
        except EOFError:
            return
        try:
            execute(job, read, send)
        except BaseException as exc:
            line = getattr(exc, "lineno", 0) if isinstance(exc, SyntaxError) else 0
            trace = exc.__traceback__
            while trace:
                if trace.tb_frame.f_code.co_filename == "<script>":
                    line = trace.tb_lineno
                trace = trace.tb_next
            send({"run": job["run"], "op": "failed", "line": line})
            return
