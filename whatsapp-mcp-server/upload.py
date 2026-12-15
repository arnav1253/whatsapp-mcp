"""Slack-style signed upload flow for large WhatsApp files.

Problem: `send_file` takes the file as base64 inside the MCP tool call, which only works
for tiny files. This adds an out-of-band upload: an MCP tool mints a signed, one-time,
expiring URL; Claude PUTs the bytes there with curl; another MCP tool then sends the saved
file via the existing send path.

Security model — the `/upload/<id>` endpoint is PUBLIC (reachable through Caddy without the
GitHub OAuth gate, which curl can't do). Its protection is an **HMAC-SHA256 signature** over
(id, filename, size, expiry) keyed by ``WA_UPLOAD_SECRET``:
  - A valid URL can only be minted by the OAuth-gated ``get_file_upload_url`` tool.
  - The endpoint verifies the signature (constant-time) BEFORE reading any body — an unsigned
    request is rejected without an upload, so it can't be used as an upload-DoS primitive.
  - One-time (atomic mkdir lock), 15-min expiry, exact declared size, 64 MB hard cap.
  - Saved under ``<outbox>/uploads/<id>/<basename>`` — only the basename is kept, so a crafted
    filename can't escape the outbox.
"""

import hashlib
import hmac
import os
import shutil
import time
from urllib.parse import quote, unquote

from starlette.requests import Request
from starlette.responses import JSONResponse

SIG_VERSION = "v1"
UPLOAD_TTL_SECONDS = 15 * 60
MAX_UPLOAD_BYTES = 64 * 1024 * 1024  # 64 MB
_CHUNK = 1024 * 1024

_OUTBOX_DIR = os.path.expanduser(
    os.environ.get("WHATSAPP_OUTBOX_DIR", "~/.local/share/whatsapp-mcp/outbox")
)


def _uploads_root() -> str:
    return os.path.join(_OUTBOX_DIR, "uploads")


def _secret() -> bytes | None:
    s = os.environ.get("WA_UPLOAD_SECRET", "").strip()
    return s.encode() if s else None


def sanitize_filename(name: str) -> str:
    """Reduce an arbitrary filename to a safe basename that stays inside the outbox.

    Strips any directory components (so ``../../etc/passwd`` -> ``passwd``), control chars,
    and leading dots; raises ValueError if nothing usable remains.
    """
    raw = (name or "").replace("\\", "/")
    base = os.path.basename(raw).strip()
    base = base.replace("\x00", "")
    base = base.lstrip(".")  # no leading-dot files; also kills bare ".." remnants
    base = "".join(ch for ch in base if ch.isprintable() and ch not in '/\x7f')
    if not base or base in (".", ".."):
        raise ValueError("filename reduces to an empty/invalid basename")
    return base[:255]


def _canonical(upload_id: str, filename: str, size: int, exp: int) -> bytes:
    return f"{SIG_VERSION}\n{upload_id}\n{filename}\n{size}\n{exp}".encode()


def sign(upload_id: str, filename: str, size: int, exp: int, secret: bytes) -> str:
    return hmac.new(secret, _canonical(upload_id, filename, size, exp), hashlib.sha256).hexdigest()


def verify(upload_id: str, filename: str, size: int, exp: int, sig: str, secret: bytes) -> bool:
    expected = sign(upload_id, filename, size, exp, secret)
    return hmac.compare_digest(expected, sig or "")


def make_upload_url(base_url: str, filename: str, size: int) -> dict:
    """Mint a signed one-time upload URL. Raises ValueError on bad input / missing secret."""
    secret = _secret()
    if secret is None:
        raise ValueError("WA_UPLOAD_SECRET is not configured on the server")
    if not isinstance(size, int) or size <= 0:
        raise ValueError("size must be a positive integer (bytes)")
    if size > MAX_UPLOAD_BYTES:
        raise ValueError(f"size {size} exceeds the {MAX_UPLOAD_BYTES}-byte (64 MB) limit")
    fn = sanitize_filename(filename)
    upload_id = os.urandom(16).hex()
    exp = int(time.time()) + UPLOAD_TTL_SECONDS
    sig = sign(upload_id, fn, size, exp, secret)
    url = (
        f"{base_url.rstrip('/')}/upload/{upload_id}"
        f"?name={quote(fn)}&size={size}&exp={exp}&sig={sig}"
    )
    return {"upload_id": upload_id, "filename": fn, "size": size, "expires_at": exp, "url": url}


def saved_file_for(upload_id: str) -> str | None:
    """Return the path of the uploaded file for this id, or None if not uploaded."""
    # upload_id comes from the URL path; keep only the basename as defense-in-depth.
    safe_id = os.path.basename(upload_id or "")
    d = os.path.join(_uploads_root(), safe_id)
    if not safe_id or not os.path.isdir(d):
        return None
    for entry in os.listdir(d):
        p = os.path.join(d, entry)
        if os.path.isfile(p):
            return p
    return None


def _json(status: int, **body) -> JSONResponse:
    return JSONResponse(body, status_code=status)


async def handle_upload(request: Request) -> JSONResponse:
    """PUT /upload/{upload_id}?name&size&exp&sig — validate then store the body.

    NOTE: validation (signature, expiry, size header) happens BEFORE the body is read, so an
    unsigned/forged request never gets to stream bytes.
    """
    secret = _secret()
    if secret is None:
        return _json(503, ok=False, error="upload not configured (no WA_UPLOAD_SECRET)")

    upload_id = os.path.basename(request.path_params.get("upload_id", ""))
    q = request.query_params
    name_raw = unquote(q.get("name", ""))
    sig = q.get("sig", "")
    try:
        size = int(q.get("size", ""))
        exp = int(q.get("exp", ""))
    except (TypeError, ValueError):
        return _json(400, ok=False, error="bad or missing size/exp")

    # Re-sanitize the declared name and verify the signature over the sanitized value.
    try:
        filename = sanitize_filename(name_raw)
    except ValueError as e:
        return _json(400, ok=False, error=f"bad filename: {e}")

    if not upload_id or not verify(upload_id, filename, size, exp, sig, secret):
        return _json(403, ok=False, error="invalid or missing signature")
    if time.time() > exp:
        return _json(410, ok=False, error="upload link expired")
    if size <= 0 or size > MAX_UPLOAD_BYTES:
        return _json(413, ok=False, error=f"declared size out of range (max {MAX_UPLOAD_BYTES})")

    # Cheap pre-check on Content-Length when present (authoritative check is bytes read).
    cl = request.headers.get("content-length")
    if cl is not None and cl.isdigit() and int(cl) > size:
        return _json(413, ok=False, error="body larger than declared size")

    # Atomic one-time lock: mkdir fails if this id was already used. Survives restarts.
    id_dir = os.path.join(_uploads_root(), upload_id)
    try:
        os.makedirs(_uploads_root(), exist_ok=True)
        os.mkdir(id_dir)
    except FileExistsError:
        return _json(409, ok=False, error="upload link already used")

    dest = os.path.join(id_dir, filename)
    written = 0
    try:
        with open(dest, "wb") as fh:
            async for chunk in request.stream():
                if not chunk:
                    continue
                written += len(chunk)
                if written > size:
                    raise ValueError("body exceeds declared size")
                fh.write(chunk)
        if written != size:
            raise ValueError(f"body size {written} != declared {size}")
    except Exception as e:  # noqa: BLE001 — any failure unlocks the id for a retry
        shutil.rmtree(id_dir, ignore_errors=True)
        return _json(400, ok=False, error=f"upload rejected: {e}")

    return _json(200, ok=True, upload_id=upload_id, filename=filename, size=written)
