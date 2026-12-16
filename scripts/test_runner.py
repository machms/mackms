"""Offline checks for the Python SDK without building or signing an app."""
from io import BytesIO
import unittest
from unittest.mock import patch

from macos.Runner import kms_runner as runner


class RunnerTests(unittest.TestCase):
    def test_interceptor(self):
        messages = []
        job = dict(run="test", phase="intercept", input={"operation": "select"},
                   source="def intercept(ctx): return ctx == {'operation': 'select'}")
        runner.execute(dict(job, check=True, source="raise RuntimeError\n" + job["source"]),
                       None, messages.append)
        runner.execute(job, None, messages.append)
        runner.execute(dict(job, input={"operation": "update"}), None, messages.append)
        self.assertEqual(messages, [True, True, False])
        for value in ("None", "1", "'true'", "{'op': 'allow'}"):
            with self.assertRaises(TypeError):
                runner.execute(dict(job, source=f"def intercept(ctx): return {value}"),
                               None, messages.append)
        self.assertEqual(len(messages), 3)

    def test_request_and_response_headers(self):
        job = dict(run="test", phase="post", method="GET", host="orders.test", path="/",
                   headers={"X-Example": ["one", "two"]},
                   response={"Status": 200, "Headers": {"X-Id": ["3"]}, "Body": None},
                   source="""def post(ctx):
    assert 'X-Example' in ctx.request.headers
    assert ctx.request.headers['X-EXAMPLE'] == ['one', 'two']
    assert ctx.request.headers.get('X-Example') == 'one'
    assert ctx.response.headers.get('X-ID') == '3'
""")
        for check in (True, False):
            for elapsed, retire in ((0, False), (24, True)):
                output = BytesIO()
                with patch.object(runner.time, "process_time", return_value=elapsed):
                    runner.execute(dict(job, check=check), None,
                                   lambda frame: runner.write_frame(output, frame))
                output.seek(0)
                self.assertEqual(runner.read_frame(output),
                                 {"run": "test", "op": "done", "retire": retire})

    def test_ipc_sequencing_and_early_eof(self):
        self.assertFalse(hasattr(runner, "reader"))
        self.assertFalse(hasattr(runner, "writer"))
        with self.assertRaises(EOFError):
            runner.read_frame(BytesIO(b"\x00\x00"))
        messages = []
        job = dict(run="test", phase="pre", method="GET", host="orders.test", path="/",
                   headers={}, source="def pre(ctx):\n    ctx.env.require('ITEM')\n")
        runner.execute(job, lambda: dict(id=1, run="test", result="sample"), messages.append)
        self.assertEqual([frame["op"] for frame in messages], ["get", "done"])
