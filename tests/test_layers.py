"""Each defensive layer is tested on its own.

The API has overlapping defences (middleware AND route both enforce the size limit; the
magic-byte check AND the worker both reject junk). Outcome tests alone cannot tell if the
EARLY layer works, because the later one hides its failure. These tests check the early
layer directly: rejection must happen before the body is read or the worker is spawned.
"""

import asyncio
import os

import pytest

from app.middleware import BodySizeLimitMiddleware, PayloadTooLarge


async def ok_app(scope, receive, send):
    """Stand-in for the real app: reads the whole body, then answers 200."""
    ok_app.called = True
    while (await receive()).get("more_body"):
        pass
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


def drive(middleware, headers, chunks):
    """Run one request through the middleware by hand.
    Returns (sent_messages, number_of_receive_calls, exception_or_None)."""
    sent, calls, pending = [], 0, list(chunks)

    async def receive():
        nonlocal calls
        calls += 1
        body = pending.pop(0) if pending else b""
        return {"type": "http.request", "body": body, "more_body": bool(pending)}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": "/api/analyses", "headers": headers, "client": ("1.2.3.4", 1)}
    ok_app.called = False
    error = None
    try:
        asyncio.run(middleware(scope, receive, send))
    except Exception as exc:  # noqa: BLE001
        error = exc
    return sent, calls, error


def test_declared_oversize_is_refused_without_reading_any_body():
    mw = BodySizeLimitMiddleware(ok_app, max_body_bytes=1000)
    sent, calls, error = drive(mw, [(b"content-length", b"999999")], [b"x" * 600] * 5)
    assert error is None
    assert sent[0]["status"] == 413
    assert calls == 0                  # not one byte of the body was read
    assert ok_app.called is False      # the application never even started


def test_streamed_oversize_is_cut_off_early():
    """No Content-Length (chunked): the cap must trip as bytes arrive, not after the last one."""
    mw = BodySizeLimitMiddleware(ok_app, max_body_bytes=1000)
    _, calls, error = drive(mw, [], [b"x" * 600] * 10)
    assert isinstance(error, PayloadTooLarge) and error.status_code == 413
    assert calls == 2                  # 600 ok, 1200 > 1000: stopped, the other 8 chunks never read


def test_body_within_the_limit_passes_through():
    mw = BodySizeLimitMiddleware(ok_app, max_body_bytes=1000)
    sent, calls, error = drive(mw, [(b"content-length", b"800")], [b"x" * 400] * 2)
    assert error is None and sent[0]["status"] == 200 and ok_app.called


def test_a_lying_content_length_does_not_bypass_the_cap():
    """Header claims 10 bytes, body is 6000: the streamed count still catches it."""
    mw = BodySizeLimitMiddleware(ok_app, max_body_bytes=1000)
    _, _, error = drive(mw, [(b"content-length", b"10")], [b"x" * 600] * 10)
    assert isinstance(error, PayloadTooLarge)


def test_junk_never_reaches_the_worker(client, monkeypatch):
    """The cheap magic-byte check runs first, so garbage never costs a subprocess."""
    spawned = []
    monkeypatch.setattr("app.api.run_analysis", lambda *a, **k: spawned.append(1))
    r = client.post("/api/analyses", files={"file": ("x.pcap", os.urandom(2048))})
    assert r.status_code == 422
    assert spawned == []


def test_valid_capture_does_reach_the_worker(client, upload, monkeypatch):
    """Guards the test above against passing for the wrong reason."""
    spawned = []
    real = __import__("app.api", fromlist=["run_analysis"]).run_analysis

    def spy(*args, **kwargs):
        spawned.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr("app.api.run_analysis", spy)
    assert upload(client).status_code == 201
    assert spawned == [1]


def test_route_enforces_the_limit_even_if_middleware_is_bypassed(make_client, samples):
    """Defence in depth: the route's own streaming check is a real second layer."""
    from app.api import _save_upload

    c = make_client(max_upload_bytes=1000)
    settings = c.app.state.settings
    settings.upload_dir.mkdir(parents=True, exist_ok=True)
    from fastapi import HTTPException, UploadFile

    with open(samples["normal.pcap"], "rb") as f:
        upload_file = UploadFile(file=f, filename="big.pcap")
        with pytest.raises(HTTPException) as excinfo:
            _save_upload(upload_file, settings)
    assert excinfo.value.status_code == 413
    assert os.listdir(settings.upload_dir) == []        # partial file removed
