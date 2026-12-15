"""Tests for the signed large-file upload flow (upload.py + /upload endpoint).

Unit tests cover signing/verification and filename sanitization. Integration tests boot the
real MCP server as a subprocess (dummy OAuth creds, a known WA_UPLOAD_SECRET, a temp outbox)
and exercise the public /upload endpoint: a good upload succeeds; forged, expired, reused,
wrong-size and path-traversal uploads are rejected; and /mcp still requires GitHub auth.
"""

import os
import socket
import subprocess
import sys
import time
from urllib.parse import quote

import pytest
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER_DIR = os.path.dirname(HERE)
sys.path.insert(0, SERVER_DIR)

import upload  # noqa: E402

SECRET = b"unit-test-secret-0123456789abcdef"


# ----------------------------- unit tests ---------------------------------
def test_sign_verify_roundtrip():
    sig = upload.sign("id1", "f.pdf", 100, 2000000000, SECRET)
    assert upload.verify("id1", "f.pdf", 100, 2000000000, sig, SECRET)


@pytest.mark.parametrize(
    "mut",
    [
        ("id2", "f.pdf", 100, 2000000000),  # id changed
        ("id1", "g.pdf", 100, 2000000000),  # filename changed
        ("id1", "f.pdf", 101, 2000000000),  # size changed
        ("id1", "f.pdf", 100, 2000000001),  # exp changed
    ],
)
def test_verify_fails_on_tamper(mut):
    sig = upload.sign("id1", "f.pdf", 100, 2000000000, SECRET)
    assert not upload.verify(*mut, sig, SECRET)


def test_verify_fails_wrong_secret():
    sig = upload.sign("id1", "f.pdf", 100, 2000000000, SECRET)
    assert not upload.verify("id1", "f.pdf", 100, 2000000000, sig, b"other-secret")


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("../../etc/passwd", "passwd"),
        ("/abs/path/report.pdf", "report.pdf"),
        ("..\\..\\windows\\evil.exe", "evil.exe"),
        ("normal name.pdf", "normal name.pdf"),
        (".hidden", "hidden"),
    ],
)
def test_sanitize_filename(raw, expected):
    assert upload.sanitize_filename(raw) == expected


@pytest.mark.parametrize("bad", ["", "   ", "/", "..", "...", "/../.."])
def test_sanitize_rejects_empty(bad):
    with pytest.raises(ValueError):
        upload.sanitize_filename(bad)


def test_make_url_rejects_oversize():
    os.environ["WA_UPLOAD_SECRET"] = SECRET.decode()
    with pytest.raises(ValueError):
        upload.make_upload_url("http://x", "f.bin", upload.MAX_UPLOAD_BYTES + 1)
    with pytest.raises(ValueError):
        upload.make_upload_url("http://x", "f.bin", 0)


# ----------------------------- integration --------------------------------
def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    port = _free_port()
    outbox = tmp_path_factory.mktemp("outbox")
    env = {
        **os.environ,
        "GITHUB_CLIENT_ID": "x",
        "GITHUB_CLIENT_SECRET": "y",
        "WA_UPLOAD_SECRET": SECRET.decode(),
        "WHATSAPP_OUTBOX_DIR": str(outbox),
        "MCP_HOST": "127.0.0.1",
        "MCP_PORT": str(port),
        "MCP_BASE_URL": f"http://127.0.0.1:{port}",
    }
    proc = subprocess.Popen(
        [sys.executable, os.path.join(SERVER_DIR, "main.py")],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                requests.get(base + "/upload/x", timeout=1)
                break
            except requests.RequestException:
                time.sleep(0.2)
        else:
            raise RuntimeError("server did not start")
        yield base, str(outbox)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def _mint(base, filename, size):
    """Mint a valid signed URL against the server's secret (same as the tool would)."""
    os.environ["WA_UPLOAD_SECRET"] = SECRET.decode()
    return upload.make_upload_url(base, filename, size)


def test_good_upload_then_saved(server):
    base, outbox = server
    body = b"hello pdf bytes" * 10
    info = _mint(base, "good.pdf", len(body))
    r = requests.put(info["url"], data=body, timeout=10)
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True
    saved = os.path.join(outbox, "uploads", info["upload_id"], "good.pdf")
    assert os.path.isfile(saved)
    assert open(saved, "rb").read() == body


def test_forged_signature_rejected(server):
    base, _ = server
    info = _mint(base, "x.pdf", 5)
    bad = info["url"].rsplit("sig=", 1)[0] + "sig=deadbeef"
    r = requests.put(bad, data=b"12345", timeout=10)
    assert r.status_code == 403


def test_expired_rejected(server):
    base, _ = server
    # hand-sign with an expiry in the past
    uid = os.urandom(8).hex()
    exp = int(time.time()) - 10
    sig = upload.sign(uid, "old.pdf", 3, exp, SECRET)
    url = f"{base}/upload/{uid}?name=old.pdf&size=3&exp={exp}&sig={sig}"
    r = requests.put(url, data=b"abc", timeout=10)
    assert r.status_code == 410


def test_reused_rejected(server):
    base, _ = server
    body = b"once"
    info = _mint(base, "once.pdf", len(body))
    assert requests.put(info["url"], data=body, timeout=10).status_code == 200
    # second use of the same link
    assert requests.put(info["url"], data=body, timeout=10).status_code == 409


def test_wrong_size_rejected(server):
    base, _ = server
    info = _mint(base, "size.pdf", 10)
    r = requests.put(info["url"], data=b"too-long-body-way-over-ten", timeout=10)
    assert r.status_code in (400, 413)
    # the id dir must have been unlocked (no leftover file) so a correct retry could work
    r2 = requests.put(info["url"], data=b"ok" * 5, timeout=10)  # exactly 10 bytes
    assert r2.status_code == 200


def test_traversal_signed_name_rejected(server):
    base, _ = server
    # Forge a sig over an UN-sanitized traversal name; server re-sanitizes then verifies,
    # so the signature won't match -> 403 (and nothing is written outside the outbox).
    uid = os.urandom(8).hex()
    exp = int(time.time()) + 600
    evil = "../../pwned.txt"
    sig = upload.sign(uid, evil, 3, exp, SECRET)
    url = f"{base}/upload/{uid}?name={quote(evil)}&size=3&exp={exp}&sig={sig}"
    r = requests.put(url, data=b"abc", timeout=10)
    assert r.status_code == 403


def test_traversal_filename_saved_as_basename(server):
    base, outbox = server
    # Minting sanitizes the name, so a traversal filename lands safely inside the outbox.
    info = _mint(base, "../../escape.txt", 3)
    assert info["filename"] == "escape.txt"
    r = requests.put(info["url"], data=b"abc", timeout=10)
    assert r.status_code == 200
    saved = os.path.join(outbox, "uploads", info["upload_id"], "escape.txt")
    assert os.path.isfile(saved)
    # nothing escaped above the outbox
    assert not os.path.exists(os.path.join(os.path.dirname(outbox.rstrip("/")), "escape.txt"))


def test_mcp_still_requires_github_auth(server):
    base, _ = server
    r = requests.post(
        base + "/mcp/",
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
        data='{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
        timeout=10,
    )
    assert r.status_code == 401
