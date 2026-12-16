"""Exercise a real Trino DB-API client against the local proxy in python_test.go."""

import sys

import requests
from trino.auth import BasicAuthentication
from trino.dbapi import connect
from trino.exceptions import TrinoExternalError, TrinoUserError

port, mode = sys.argv[1:]


class LocalSession(requests.Session):
    def send(self, request, **kwargs):
        # Fail before sending any credentials if nextUri leaves this proxy.
        assert request.url.startswith(f"http://127.0.0.1:{port}/")
        assert "xremote" not in request.url
        return super().send(request, **kwargs)


def connection(secret):
    if mode == "basic":
        credentials = {
            "auth": BasicAuthentication("local", secret),
            "allow_insecure_auth": True,
        }
    else:
        credentials = {"http_headers": {"X-KMS-Session": secret}}
    session = LocalSession()
    session.trust_env = False
    return connect(
        host="127.0.0.1",
        port=int(port),
        user="local",
        http_scheme="http",
        http_session=session,
        max_attempts=1,
        request_timeout=5,
        **credentials,
    )


try:
    with connection("wrong") as conn:
        conn.cursor().execute("SELECT forbidden")
except TrinoExternalError as exc:
    assert exc.error_type == "EXTERNAL"
else:
    raise AssertionError("expected a local authentication error")

with connection("local-pass" if mode == "basic" else "temp-token") as conn:
    if mode == "policy":
        for sql in ("DELETE FROM orders", "SELECT * FROM blocked"):
            try:
                conn.cursor().execute(sql)
            except TrinoExternalError as exc:
                assert exc.error_code == 42008
            else:
                raise AssertionError("expected the statement to be rejected locally")
    cursor = conn.cursor()
    cursor.execute('SELECT id FROM "订单" ORDER BY id')
    assert cursor.fetchall() == [[1], [9007199254740993]]
    cursor.execute("SELECT 3")
    cursor.cancel()
    try:
        cursor.execute("SELECT missing")
    except TrinoUserError as exc:
        assert exc.error_name == "COLUMN_NOT_FOUND" and exc.query_id == "failed"
    else:
        raise AssertionError("expected an upstream Trino query error")
