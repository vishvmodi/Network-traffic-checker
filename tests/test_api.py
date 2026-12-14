"""API tests: behaviour, ownership, upload hardening, limits.

Run on SQLite by default. For the real thing:
    TA_TEST_DATABASE_URL=postgresql+psycopg://postgres@127.0.0.1:5432/trafficdb_test pytest
"""

import json
import os
import uuid
from datetime import timedelta

import pytest

from app.models import Analysis, purge_expired, utcnow


def uploads_left(client):
    return os.listdir(client.app.state.settings.upload_dir)


# ------------------------------------------------------------------------------ basics
def test_health(client):
    assert client.get("/api/health").json() == {"status": "ok", "database": "ok"}


def test_upload_returns_summary_and_sets_cookie(client, upload):
    r = upload(client)
    assert r.status_code == 201
    body = r.json()
    assert body["total_packets"] == 200
    assert body["finding_count"] == 1 and body["high_count"] == 1
    assert "owner_hash" not in body and "report" not in body     # internals never leak
    cookie = r.headers["set-cookie"].lower()
    assert "ta_owner=" in cookie and "httponly" in cookie and "samesite=lax" in cookie


def test_secure_flag_set_when_configured(make_client, upload):
    c = make_client(cookie_secure=True)
    assert "secure" in upload(c).headers["set-cookie"].lower()


def test_detail_contains_full_report(client, upload):
    analysis_id = upload(client).json()["id"]
    detail = client.get(f"/api/analyses/{analysis_id}").json()
    assert detail["report"]["findings"][0]["rule"] == "port_scan"
    assert detail["report"]["summary"]["total_packets"] == 200


def test_list_is_newest_first_and_paginated(client, upload):
    first = upload(client, "normal.pcap").json()["id"]
    second = upload(client, "port_scan.pcap").json()["id"]
    page = client.get("/api/analyses").json()
    assert page["total"] == 2
    assert [i["id"] for i in page["items"]] == [second, first]
    assert len(client.get("/api/analyses?limit=1&offset=1").json()["items"]) == 1


@pytest.mark.parametrize("query", ["limit=0", "limit=101", "offset=-1", "limit=abc"])
def test_bad_pagination_is_rejected(client, query):
    assert client.get(f"/api/analyses?{query}").status_code == 422


def test_report_download_is_an_attachment(client, upload):
    analysis_id = upload(client).json()["id"]
    r = client.get(f"/api/analyses/{analysis_id}/report")
    assert r.headers["content-disposition"].startswith("attachment")
    assert json.loads(r.content)["findings"][0]["rule"] == "port_scan"


def test_delete(client, upload):
    analysis_id = upload(client).json()["id"]
    assert client.delete(f"/api/analyses/{analysis_id}").status_code == 204
    assert client.get(f"/api/analyses/{analysis_id}").status_code == 404
    assert client.get("/api/analyses").json()["total"] == 0


def test_malformed_id_is_422_not_500(client):
    assert client.get("/api/analyses/not-a-uuid").status_code == 422


# ---------------------------------------------------------------------------- ownership
def test_other_visitor_cannot_read_download_or_delete(client, other_client, upload):
    analysis_id = upload(client).json()["id"]
    upload(other_client, "normal.pcap")          # the stranger has a valid session of their own
    for method, path in [
        ("get", f"/api/analyses/{analysis_id}"),
        ("get", f"/api/analyses/{analysis_id}/report"),
        ("delete", f"/api/analyses/{analysis_id}"),
    ]:
        assert getattr(other_client, method)(path).status_code == 404, path
    assert client.get(f"/api/analyses/{analysis_id}").status_code == 200     # still there


def test_lists_are_private(client, other_client, upload):
    upload(client, "port_scan.pcap")
    upload(other_client, "normal.pcap")
    assert client.get("/api/analyses").json()["total"] == 1
    assert other_client.get("/api/analyses").json()["total"] == 1
    mine = client.get("/api/analyses").json()["items"][0]["filename"]
    theirs = other_client.get("/api/analyses").json()["items"][0]["filename"]
    assert mine != theirs


def test_no_cookie_means_no_access(client, other_client, upload):
    analysis_id = upload(client).json()["id"]
    assert other_client.get("/api/analyses").json() == {"items": [], "total": 0}
    assert other_client.get(f"/api/analyses/{analysis_id}").status_code == 404
    assert other_client.delete(f"/api/analyses/{analysis_id}").status_code == 404


def test_forged_cookie_gets_nothing(client, other_client, upload):
    analysis_id = upload(client).json()["id"]
    for forged in ("x" * 43, "short", "A" * 500, "../../etc/passwd"):
        other_client.cookies.clear()
        other_client.cookies.set("ta_owner", forged)
        assert other_client.get(f"/api/analyses/{analysis_id}").status_code == 404


def test_unknown_id_looks_identical_to_someone_elses_id(client, other_client, upload):
    """404 for both: a stranger cannot probe which ids exist."""
    real = upload(client).json()["id"]
    upload(other_client, "normal.pcap")
    a = other_client.get(f"/api/analyses/{real}")
    b = other_client.get(f"/api/analyses/{uuid.uuid4()}")
    assert (a.status_code, a.json()) == (b.status_code, b.json())


def test_owner_token_is_stored_only_as_a_hash(client, upload):
    r = upload(client)
    token = client.cookies.get("ta_owner")
    with client.app.state.sessionmaker() as db:
        row = db.get(Analysis, uuid.UUID(r.json()["id"]))
        assert row.owner_hash != token and len(row.owner_hash) == 64


# -------------------------------------------------------------------- upload hardening
def test_non_pcap_is_rejected_and_nothing_is_kept(client):
    r = client.post("/api/analyses", files={"file": ("evil.pcap", os.urandom(4096))})
    assert r.status_code == 422
    assert uploads_left(client) == []
    assert client.get("/api/analyses").json()["total"] == 0


def test_empty_file_is_rejected(client):
    assert client.post("/api/analyses", files={"file": ("e.pcap", b"")}).status_code == 422


def test_text_file_renamed_to_pcap_is_rejected(client):
    r = client.post("/api/analyses", files={"file": ("notes.pcap", b"hello world, not a capture")})
    assert r.status_code == 422


def test_missing_file_field_is_422(client):
    assert client.post("/api/analyses").status_code == 422


def test_extension_is_not_trusted_content_is(client, upload):
    """A real capture named .txt is accepted; the magic bytes decide, not the name."""
    assert upload(client, filename="capture.txt").status_code == 201


@pytest.mark.parametrize("given,expected", [
    ("../../etc/passwd.pcap", "passwd.pcap"),
    ("..\\..\\windows\\x.pcap", "x.pcap"),
    ("<script>.pcap", "script.pcap"),
    ("normal name.pcap", "normal name.pcap"),
])
def test_filename_is_sanitised_through_the_api(client, upload, given, expected):
    assert upload(client, filename=given).json()["filename"] == expected


def test_safe_filename_edge_cases():
    from app.api import safe_filename

    assert safe_filename(None) == "capture.pcap"
    assert safe_filename("") == "capture.pcap"
    assert safe_filename("   ") == "capture.pcap"
    assert safe_filename("a\x00b\x1b[31m.pcap") == "ab[31m.pcap"      # control characters removed
    assert len(safe_filename("x" * 1000 + ".pcap")) == 255


def test_oversize_declared_length_gets_413(make_client, upload):
    c = make_client(max_upload_bytes=1000)
    assert upload(c).status_code == 413          # port_scan.pcap is ~14 KB
    assert uploads_left(c) == []


def test_oversize_streamed_without_content_length_gets_413(make_client):
    """A client that lies about, or omits, Content-Length is still cut off mid-stream."""
    c = make_client(max_upload_bytes=1000)

    def body():
        yield b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.pcap\"\r\n\r\n"
        for _ in range(50):
            yield b"\xd4\xc3\xb2\xa1" + b"A" * 1000
        yield b"\r\n--b--\r\n"

    r = c.post("/api/analyses", content=body(), headers={"content-type": "multipart/form-data; boundary=b"})
    assert r.status_code == 413
    assert uploads_left(c) == []


def test_raw_capture_is_deleted_after_success(client, upload):
    assert upload(client).status_code == 201
    assert uploads_left(client) == []


def test_raw_capture_is_deleted_after_worker_rejects_it(client, tmp_path):
    """Passes the magic-byte check but has a truncated header: the worker rejects it,
    and the temp file must still be deleted."""
    bad = b"\xd4\xc3\xb2\xa1" + b"\x01\x02\x03\x04\x05\x06"
    r = client.post("/api/analyses", files={"file": ("trunc.pcap", bad)})
    assert r.status_code == 422
    assert uploads_left(client) == []


def test_worker_timeout_returns_422_and_cleans_up(make_client, upload):
    c = make_client(analysis_timeout_seconds=0.01)
    r = upload(c)
    assert r.status_code == 422 and "too long" in r.json()["detail"]
    assert uploads_left(c) == []
    assert c.get("/api/analyses").json()["total"] == 0


def test_passwords_in_a_capture_never_reach_the_api(client, upload):
    r = upload(client, "plaintext_creds.pcap")
    analysis_id = r.json()["id"]
    dump = client.get(f"/api/analyses/{analysis_id}").text + client.get(f"/api/analyses/{analysis_id}/report").text
    for secret in ("S3cretPassw0rd!", "HunterTwo99", "Pa55w0rdXYZ", "hunter2"):
        assert secret not in dump


# ---------------------------------------------------------------------- limits and policy
def test_upload_rate_limit(make_client, upload):
    c = make_client(upload_rate_limit=3)
    codes = [upload(c, "arp_spoof.pcap").status_code for _ in range(5)]
    assert codes == [201, 201, 201, 429, 429]
    r = upload(c, "arp_spoof.pcap")
    assert int(r.headers["retry-after"]) >= 1


def test_rate_limited_upload_is_refused_before_the_body_is_read(make_client):
    c = make_client(upload_rate_limit=1)
    c.post("/api/analyses", files={"file": ("a.pcap", b"junk")})
    r = c.post("/api/analyses", files={"file": ("a.pcap", b"junk")})
    assert r.status_code == 429
    assert uploads_left(c) == []


def test_general_api_rate_limit(make_client):
    c = make_client(api_rate_limit=5)
    codes = [c.get("/api/health").status_code for _ in range(7)]
    assert codes.count(429) == 2


def test_per_owner_quota(make_client, upload):
    c = make_client(max_analyses_per_owner=2)
    assert [upload(c, "arp_spoof.pcap").status_code for _ in range(3)] == [201, 201, 409]


def test_expired_analyses_are_purged(client, upload):
    old_id = upload(client).json()["id"]
    with client.app.state.sessionmaker() as db:
        row = db.get(Analysis, uuid.UUID(old_id))
        row.created_at = utcnow() - timedelta(days=30)
        db.commit()
        assert purge_expired(db, retention_days=7) == 1
    assert client.get(f"/api/analyses/{old_id}").status_code == 404


def test_busy_server_returns_503(make_client, upload):
    c = make_client(max_concurrent_analyses=1, busy_wait_seconds=0.05)
    assert c.app.state.analysis_slots.acquire(timeout=1)       # occupy the only slot
    try:
        r = upload(c)
        assert r.status_code == 503 and r.headers["retry-after"]
    finally:
        c.app.state.analysis_slots.release()
    assert upload(c).status_code == 201                          # slot freed: works again


# -------------------------------------------------------------------- headers and CORS
def test_security_headers_on_every_api_response(client):
    for r in (client.get("/api/health"), client.get("/api/analyses"), client.get("/api/analyses/not-a-uuid")):
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["x-frame-options"] == "DENY"
        assert r.headers["cache-control"] == "no-store"
        assert "default-src 'none'" in r.headers["content-security-policy"]


def test_security_headers_also_on_rejections(make_client, upload):
    c = make_client(max_upload_bytes=1000)
    r = upload(c)
    assert r.status_code == 413 and r.headers["x-content-type-options"] == "nosniff"


def test_cors_allows_only_configured_origin(make_client):
    c = make_client(cors_origins="https://app.example.com")
    ok = c.get("/api/health", headers={"Origin": "https://app.example.com"})
    assert ok.headers["access-control-allow-origin"] == "https://app.example.com"
    assert ok.headers["access-control-allow-credentials"] == "true"
    bad = c.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in bad.headers


def test_no_cors_headers_by_default(client):
    r = client.get("/api/health", headers={"Origin": "https://anything.example"})
    assert "access-control-allow-origin" not in r.headers


def test_docs_can_be_disabled(make_client):
    assert make_client(enable_docs=False).get("/docs").status_code == 404


# ------------------------------------------------------------------------ worker sandbox
def test_worker_environment_contains_no_secrets(monkeypatch):
    from app.worker import child_env

    monkeypatch.setenv("TA_DATABASE_URL", "postgresql://user:hunter2@db/prod")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "topsecret")
    env = child_env()
    assert set(env) == {"PYTHONPATH", "PYTHONDONTWRITEBYTECODE"}
    assert "hunter2" not in json.dumps(env) and "topsecret" not in json.dumps(env)


def test_worker_memory_limit_is_enforced(samples):
    from app.worker import AnalysisFailed, run_analysis

    ok = run_analysis(samples["normal.pcap"], timeout=30, memory_mb=1024, max_bytes=25 * 1024 * 1024)
    assert ok["summary"]["total_packets"] > 0
    with pytest.raises(AnalysisFailed):          # 20 MB cannot even start the interpreter
        run_analysis(samples["normal.pcap"], timeout=30, memory_mb=20, max_bytes=25 * 1024 * 1024)


def test_database_url_from_hosting_providers_is_normalised():
    from app.config import Settings

    assert Settings(_env_file=None, database_url="postgres://u:p@h/db").database_url == "postgresql+psycopg://u:p@h/db"
    assert Settings(_env_file=None, database_url="postgresql://u:p@h/db").database_url == "postgresql+psycopg://u:p@h/db"
