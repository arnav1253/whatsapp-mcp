import base64
import binascii
import logging
import os
import re
import signal
import sys
import uuid
from typing import Any

from fastmcp import FastMCP
from fastmcp.server.auth.providers.github import GitHubProvider
from mcp.types import ContentBlock, TextContent, ToolAnnotations

import upload as wa_upload
from media_convert import build_media_content
from whatsapp import (
    download_media as whatsapp_download_media,
)
from whatsapp import (
    get_chat as whatsapp_get_chat,
)
from whatsapp import (
    get_contact_chats as whatsapp_get_contact_chats,
)
from whatsapp import (
    get_direct_chat_by_contact as whatsapp_get_direct_chat_by_contact,
)
from whatsapp import (
    get_last_interaction as whatsapp_get_last_interaction,
)
from whatsapp import (
    get_media_metadata as whatsapp_get_media_metadata,
)
from whatsapp import (
    get_message_context as whatsapp_get_message_context,
)
from whatsapp import (
    get_sender_name as whatsapp_get_sender_name,
)
from whatsapp import (
    list_chats as whatsapp_list_chats,
)
from whatsapp import (
    list_messages as whatsapp_list_messages,
)
from whatsapp import (
    search_contacts as whatsapp_search_contacts,
)
from whatsapp import (
    send_audio_message as whatsapp_send_audio_message,
)
from whatsapp import (
    send_file as whatsapp_send_file,
)
from whatsapp import (
    send_message as whatsapp_send_message,
)

# NOTE (arnav-send-v1): send_message / send_file / send_audio_message ARE exposed as
# write tools (see bottom of file). Sending is gated by the per-tool "Needs approval"
# setting in the claude.ai connector, not in code. The Go bridge's /api/send +
# /api/typing routes are correspondingly enabled (see whatsapp-bridge/main.go).

logger = logging.getLogger("whatsapp-mcp")


class _AllowlistGitHubProvider(GitHubProvider):
    """GitHubProvider restricted to an explicit set of GitHub logins.

    fastmcp v3's GitHubProvider has NO ``allowed_users`` parameter (it existed in
    2.x). Without a gate, any GitHub account could complete OAuth against our app.
    OAuthProxy validates the upstream GitHub token via its inner token verifier
    both at code-exchange time AND on every request (see oauth_proxy/proxy.py).
    We wrap that verifier so a login outside the allowlist fails validation and
    never holds a usable session.
    """

    def __init__(self, *, allowed_users: list[str], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        allowed = {u.strip().lower() for u in allowed_users if u.strip()}
        if not allowed:
            raise ValueError("allowed_users must contain at least one GitHub login")
        verifier = self._token_validator
        inner_verify = verifier.verify_token

        async def gated_verify(token: str):
            access = await inner_verify(token)
            if access is None:
                return None
            login = (access.claims or {}).get("login")
            if not login or login.lower() not in allowed:
                logger.warning("Denied non-allowlisted GitHub user: %r", login)
                return None
            return access

        verifier.verify_token = gated_verify  # type: ignore[method-assign]


def _build_auth() -> _AllowlistGitHubProvider:
    try:
        client_id = os.environ["GITHUB_CLIENT_ID"]
        client_secret = os.environ["GITHUB_CLIENT_SECRET"]
    except KeyError as missing:
        raise SystemExit(
            f"Missing required env var {missing}. Set GITHUB_CLIENT_ID and "
            "GITHUB_CLIENT_SECRET from the GitHub OAuth app."
        ) from None
    allowed_users = [
        u for u in os.environ.get("MCP_ALLOWED_USERS", "arnav1253").split(",") if u.strip()
    ]
    return _AllowlistGitHubProvider(
        client_id=client_id,
        client_secret=client_secret,
        base_url=os.environ.get("MCP_BASE_URL", "https://whatsapp.arnavdev.com"),
        required_scopes=["user:email"],
        allowed_users=allowed_users,
    )


# Initialize FastMCP server (GitHub OAuth gated to the allowlist)
mcp = FastMCP("whatsapp", auth=_build_auth())


@mcp.tool()
def search_contacts(query: str) -> list[dict[str, Any]]:
    """Search WhatsApp contacts by name or phone number.

    Args:
        query: Search term to match against contact names or phone numbers
    """
    contacts = whatsapp_search_contacts(query)
    return contacts


@mcp.tool()
def get_contact(
    identifier: str | None = None,
    phone_number: str | None = None,
    phone: str | None = None,
) -> dict[str, Any]:
    """Look up a WhatsApp contact by phone number, LID, or full JID.

    Automatically detects the identifier type and queries appropriately.

    Args:
        identifier: Phone number, LID, or full JID. Examples:
                    - "12025551234" (phone number)
                    - "35047067385985" (LID - numeric)
                    - "12025551234@s.whatsapp.net" (phone JID)
                    - "184125298348272@lid" (LID JID)
        phone_number: Backward-compatible alias for `identifier`.
        phone: Backward-compatible alias for `identifier` (matches README parameter name).

    Returns:
        Dictionary with jid, name, display_name, is_lid, and resolved status
    """
    if identifier is None:
        identifier = phone_number
    if identifier is None:
        identifier = phone
    if identifier is None:
        raise ValueError("Missing required argument: identifier (or phone_number / phone)")

    identifier = identifier.strip()
    if not identifier:
        raise ValueError("identifier must be non-empty")

    # Detect identifier type and normalize to JID.
    bare_numeric_digits: str | None = None
    if "@" in identifier:
        # Already a JID - use as-is
        jid = identifier
        is_lid = jid.endswith("@lid") or jid.split("@", 1)[-1] == "lid"
    else:
        digits = "".join(c for c in identifier if c.isdigit())
        if digits:
            # LIDs can overlap phone-number lengths, so bare numeric inputs try phone first.
            jid = f"{digits}@s.whatsapp.net"
            is_lid = False
            if identifier.isdigit():
                bare_numeric_digits = digits
        else:
            # Non-numeric and not a JID; try as-is.
            jid = identifier
            is_lid = False

    jid_user = jid.split("@", 1)[0]

    display_name: str | None = None
    resolved = False

    # Prefer chats table lookup via get_chat (works for both phone and LID contacts).
    candidates: list[tuple[str, bool]] = [(jid, is_lid)]
    if bare_numeric_digits:
        candidates.append((f"{bare_numeric_digits}@lid", True))

    chat = None
    for candidate_jid, candidate_is_lid in candidates:
        chat = whatsapp_get_chat(candidate_jid, include_last_message=False)
        if chat:
            jid = candidate_jid
            is_lid = candidate_is_lid
            jid_user = jid.split("@", 1)[0]
            break

    if chat and chat.get("name"):
        display_name = chat["name"]
        resolved = display_name not in (jid, jid_user)
    else:
        # Fallback: best-effort sender-name resolution (may use fuzzy LIKE lookup).
        display_name = whatsapp_get_sender_name(jid)
        resolved = display_name not in (jid, jid_user, identifier)

    return {
        "identifier": identifier,
        "jid": jid,
        "phone_number": jid_user if not is_lid else None,
        "lid": jid_user if is_lid else None,
        "name": display_name if resolved else jid_user,
        "display_name": display_name,
        "is_lid": is_lid,
        "resolved": resolved,
    }


@mcp.tool()
def list_messages(
    after: str | None = None,
    before: str | None = None,
    sender_phone_number: str | None = None,
    chat_jid: str | None = None,
    query: str | None = None,
    limit: int = 50,
    page: int = 0,
    include_context: bool = True,
    context_before: int = 1,
    context_after: int = 1,
    sort_by: str = "newest",
) -> list[dict[str, Any]]:
    """Get WhatsApp messages matching specified criteria with optional context.

    Each message includes sender_display showing "Name (phone)" for easy identification.
    Media messages also expose has_media=true plus filename and mime; call download_media
    (with the message id + chat_jid) to pull the attachment's content inline.

    Args:
        after: ISO-8601 date string (e.g., "2026-01-01" or "2026-01-01T09:00:00")
        before: ISO-8601 date string (e.g., "2026-01-09" or "2026-01-09T18:00:00")
        sender_phone_number: Phone number to filter by sender (e.g., "12025551234")
        chat_jid: Chat JID to filter by (e.g., "12025551234@s.whatsapp.net" or group JID)
        query: Search term to filter messages by content
        limit: Max messages to return (default 50, max 500)
        page: Page number for pagination (default 0)
        include_context: Include surrounding messages for context (default True)
        context_before: Messages to include before each match (default 1)
        context_after: Messages to include after each match (default 1)
        sort_by: "newest" (default, most recent first) or "oldest" (chronological)
    """
    # Cap limit at 500 to prevent excessive queries
    limit = min(limit, 500)
    messages = whatsapp_list_messages(
        after=after,
        before=before,
        sender_phone_number=sender_phone_number,
        chat_jid=chat_jid,
        query=query,
        limit=limit,
        page=page,
        include_context=include_context,
        context_before=context_before,
        context_after=context_after,
        sort_by=sort_by,
    )
    return messages


@mcp.tool()
def list_chats(
    query: str | None = None,
    limit: int = 50,
    page: int = 0,
    include_last_message: bool = True,
    sort_by: str = "last_active",
) -> list[dict[str, Any]]:
    """Get WhatsApp chats matching specified criteria.

    Args:
        query: Search term to filter chats by name or JID
        limit: Max chats to return (default 50, max 200)
        page: Page number for pagination (default 0)
        include_last_message: Include the last message in each chat (default True)
        sort_by: "last_active" (default, most recent first) or "name" (alphabetical)
    """
    # Cap limit at 200 to prevent excessive queries
    limit = min(limit, 200)
    chats = whatsapp_list_chats(
        query=query, limit=limit, page=page, include_last_message=include_last_message, sort_by=sort_by
    )
    return chats


@mcp.tool()
def get_chat(chat_jid: str, include_last_message: bool = True) -> dict[str, Any]:
    """Get WhatsApp chat metadata by JID.

    Args:
        chat_jid: The JID of the chat to retrieve
        include_last_message: Whether to include the last message (default True)
    """
    chat = whatsapp_get_chat(chat_jid, include_last_message)
    return chat


@mcp.tool()
def get_direct_chat_by_contact(sender_phone_number: str) -> dict[str, Any]:
    """Get WhatsApp chat metadata by sender phone number.

    Args:
        sender_phone_number: The phone number to search for
    """
    chat = whatsapp_get_direct_chat_by_contact(sender_phone_number)
    return chat


@mcp.tool()
def get_contact_chats(jid: str, limit: int = 20, page: int = 0) -> list[dict[str, Any]]:
    """Get all WhatsApp chats involving the contact.

    Args:
        jid: The contact's JID to search for
        limit: Maximum number of chats to return (default 20)
        page: Page number for pagination (default 0)
    """
    chats = whatsapp_get_contact_chats(jid, limit, page)
    return chats


@mcp.tool()
def get_last_interaction(jid: str) -> dict[str, Any]:
    """Get most recent WhatsApp message involving the contact.

    Args:
        jid: The JID of the contact to search for

    Returns:
        Message dictionary with id, timestamp, sender, content, etc. or empty dict if not found.
    """
    message = whatsapp_get_last_interaction(jid)
    return message if message else {}


@mcp.tool()
def get_message_context(message_id: str, before: int = 5, after: int = 5) -> dict[str, Any]:
    """Get context around a specific WhatsApp message.

    Args:
        message_id: The ID of the message to get context for
        before: Number of messages to include before the target message (default 5)
        after: Number of messages to include after the target message (default 5)
    """
    context = whatsapp_get_message_context(message_id, before, after)
    return context


# ---------------------------------------------------------------------------
# Send tools (arnav-send-v1). These send REAL WhatsApp messages from the user's
# personal number. They carry write annotations (readOnlyHint=False,
# destructiveHint=True, openWorldHint=True) so the claude.ai connector UI groups
# them as write tools — set each to "Needs approval" there. There are NO in-code
# safeguards (no allowlist / rate limit / confirm): the approval gate is Claude.
# ---------------------------------------------------------------------------

# Bridge's default allowed media root (see whatsapp-bridge/media_path.go). Claude
# calls these tools from Anthropic's cloud, so content arrives base64-encoded; we
# materialize it to a file under this root (unique subdir keeps the original
# filename intact for WhatsApp) and hand the bridge the path.
_OUTBOX_DIR = os.path.expanduser(
    os.environ.get("WHATSAPP_OUTBOX_DIR", "~/.local/share/whatsapp-mcp/outbox")
)

_SEND_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False, destructiveHint=True, openWorldHint=True
)


def _materialize_upload(filename: str, content_base64: str) -> str:
    """Decode base64 content to a fresh file under the outbox and return its path.

    Each call gets its own uuid subdir so the original filename (and therefore the
    document name shown in WhatsApp, and the extension the bridge routes on) is
    preserved without collisions.
    """
    safe_name = os.path.basename(filename or "").strip() or "file"
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", safe_name)
    try:
        data = base64.b64decode(content_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"content_base64 is not valid base64: {exc}") from None
    sub = os.path.join(_OUTBOX_DIR, uuid.uuid4().hex)
    os.makedirs(sub, exist_ok=True)
    path = os.path.join(sub, safe_name)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


@mcp.tool(annotations=_SEND_ANNOTATIONS)
def send_message(recipient: str, message: str) -> list[ContentBlock]:
    """Send a REAL WhatsApp text message from the user's personal number.

    This is a write action — it sends an actual message that the recipient will
    see as coming from the user. Make sure the recipient and wording are correct.

    Args:
        recipient: Phone number with country code and NO '+' (e.g. "12025551234"),
                   or a chat JID — individual ("12025551234@s.whatsapp.net") or
                   group ("...@g.us").
        message: The text to send.
    """
    success, status = whatsapp_send_message(recipient, message)
    return [TextContent(type="text", text=f"success={success}; {status}")]


@mcp.tool(annotations=_SEND_ANNOTATIONS)
def send_file(
    recipient: str,
    filename: str,
    content_base64: str | None = None,
    file_path: str | None = None,
    caption: str | None = None,
) -> list[ContentBlock]:
    """Send a REAL WhatsApp file/attachment from the user's personal number.

    Write action. Images (jpg/png/gif/webp) are sent as image messages, video
    (mp4/avi/mov) as video, everything else as a document keeping its original
    filename. Provide the bytes via content_base64 + filename (the normal path,
    since Claude runs in Anthropic's cloud and has no file path on this server);
    file_path is only for a file already present on the server.

    Args:
        recipient: Phone number (country code, no '+') or chat JID (individual/group).
        filename: Original filename WITH extension — determines how WhatsApp shows it
                  and whether it's sent as image/video/document.
        content_base64: Base64-encoded file contents (preferred input).
        file_path: Absolute path to a file already on the server (alternative).
        caption: Optional caption (shown with image/video/document).
    """
    if content_base64:
        try:
            media_path = _materialize_upload(filename, content_base64)
        except ValueError as exc:
            return [TextContent(type="text", text=f"success=False; {exc}")]
    elif file_path:
        media_path = file_path
    else:
        return [
            TextContent(
                type="text",
                text="success=False; provide content_base64 (preferred) or file_path",
            )
        ]
    success, status = whatsapp_send_file(recipient, media_path, caption or "")
    return [TextContent(type="text", text=f"success={success}; {status}")]


@mcp.tool(annotations=_SEND_ANNOTATIONS)
def send_audio_message(
    recipient: str,
    content_base64: str | None = None,
    file_path: str | None = None,
) -> list[ContentBlock]:
    """Send a REAL WhatsApp voice note from the user's personal number.

    Write action. Sent as a playable voice note (PTT). Input audio is converted to
    Opus .ogg server-side with ffmpeg if it isn't already; if conversion fails the
    server likely needs ffmpeg installed. Provide bytes via content_base64 (Claude
    runs in Anthropic's cloud); file_path is for a file already on the server.

    Args:
        recipient: Phone number (country code, no '+') or chat JID (individual/group).
        content_base64: Base64-encoded audio contents (preferred input).
        file_path: Absolute path to an audio file already on the server (alternative).
    """
    if content_base64:
        try:
            media_path = _materialize_upload("voice.input", content_base64)
        except ValueError as exc:
            return [TextContent(type="text", text=f"success=False; {exc}")]
    elif file_path:
        media_path = file_path
    else:
        return [
            TextContent(
                type="text",
                text="success=False; provide content_base64 (preferred) or file_path",
            )
        ]
    success, status = whatsapp_send_audio_message(recipient, media_path)
    return [TextContent(type="text", text=f"success={success}; {status}")]


# ---------------------------------------------------------------------------
# Large-file upload flow (arnav-upload-v1) — Slack-style out-of-band upload.
# base64 (above) is fine for tiny files; for large files Claude mints a signed
# one-time URL, PUTs the bytes with curl to the PUBLIC /upload/ endpoint (HMAC-
# gated, no OAuth), then sends the saved file via complete_file_upload.
# ---------------------------------------------------------------------------

_UPLOAD_BASE_URL = os.environ.get("MCP_BASE_URL", "https://whatsapp.arnavdev.com")


@mcp.custom_route("/upload/{upload_id}", methods=["PUT"])
async def _upload_endpoint(request):  # noqa: ANN001 — Starlette Request
    # PUBLIC endpoint (no GitHub OAuth — curl can't do the OAuth dance). Protected by
    # the HMAC signature in the query string; see upload.handle_upload.
    return await wa_upload.handle_upload(request)


@mcp.tool()
def get_file_upload_url(filename: str, size_bytes: int) -> list[ContentBlock]:
    """Mint a one-time signed URL for uploading a LARGE file to WhatsApp (Slack-style).

    Use this instead of send_file's content_base64 when the file is big (base64 only
    works for tiny files). Returns a URL to PUT the raw bytes to with curl; the link is
    signed, expires in 15 minutes, works exactly once, and accepts a file of exactly
    size_bytes (max 64 MB). This tool only mints the link — it does NOT send anything.
    After uploading, call `complete_file_upload` with the returned upload_id to actually
    send it.

    Args:
        filename: Original filename WITH extension (determines how WhatsApp shows/sends it).
        size_bytes: Exact size of the file in bytes (the upload must match exactly).
    """
    try:
        info = wa_upload.make_upload_url(_UPLOAD_BASE_URL, filename, size_bytes)
    except ValueError as exc:
        return [TextContent(type="text", text=f"error: {exc}")]
    curl = f'curl -T "<local-file>" "{info["url"]}"'
    text = (
        f"upload_id: {info['upload_id']}\n"
        f"filename: {info['filename']}\n"
        f"size_bytes: {info['size']}\n"
        f"expires_in: 15 min\n"
        f"url: {info['url']}\n\n"
        f"Upload the file with:\n  {curl}\n"
        f"Then call complete_file_upload(upload_id, recipient[, caption][, as_voice_note])."
    )
    return [TextContent(type="text", text=text)]


@mcp.tool(annotations=_SEND_ANNOTATIONS)
def complete_file_upload(
    upload_id: str,
    recipient: str,
    caption: str | None = None,
    as_voice_note: bool = False,
) -> list[ContentBlock]:
    """Send a file that was already uploaded via get_file_upload_url + curl.

    Write action — sends a REAL WhatsApp message from the user's personal number. Looks up
    the file saved for upload_id and sends it with the normal send path: image/video/
    document by extension (with optional caption), or as a voice note if as_voice_note=True.

    Args:
        upload_id: The id returned by get_file_upload_url (after the curl upload succeeded).
        recipient: Phone number (country code, no '+') or chat JID (individual/group).
        caption: Optional caption (ignored for voice notes).
        as_voice_note: If true, send as a playable voice note (transcoded to Opus if needed).
    """
    media_path = wa_upload.saved_file_for(upload_id)
    if not media_path:
        return [
            TextContent(
                type="text",
                text=(
                    f"success=False; no uploaded file for upload_id={upload_id!r} "
                    "(not uploaded yet, expired, or wrong id)"
                ),
            )
        ]
    if as_voice_note:
        success, status = whatsapp_send_audio_message(recipient, media_path)
    else:
        success, status = whatsapp_send_file(recipient, media_path, caption or "")
    return [TextContent(type="text", text=f"success={success}; {status}")]


@mcp.tool()
def download_media(message_id: str, chat_jid: str) -> list[ContentBlock]:
    """Download a WhatsApp message's attachment and return its CONTENT inline for Claude to read.

    This server is called from Anthropic's cloud (not your device), so a local file path is
    useless. Instead the attachment is converted on the server into model-ingestible content:

      - images (jpg/png/gif/webp) -> image content (Claude vision reads it)
      - PDFs -> BOTH the extracted text (all pages) AND the first 15 pages rasterized to
        images at 150 DPI (scanned PDFs carry their content only in the page images)
      - docx / xlsx / pptx / csv / txt -> extracted plain text / light markdown
      - audio / video / other binaries -> a short text summary only (not inlined)

    Call this when a message returned by list_messages / get_message_context has
    has_media=true. Large PDFs/images are capped (page count, per-image size, text length)
    with explicit notes when a cap fires.

    Args:
        message_id: The ID of the message containing the media
        chat_jid: The JID of the chat containing the message
    """
    path = whatsapp_download_media(message_id, chat_jid)
    if not path:
        return [
            TextContent(
                type="text",
                text=(
                    f"Failed to download media for message {message_id} in chat {chat_jid}. "
                    "The message may contain no media, or its media info is incomplete/expired "
                    "on the bridge."
                ),
            )
        ]
    media_type, filename = whatsapp_get_media_metadata(message_id, chat_jid)
    return build_media_content(path, filename, media_type)


def shutdown_handler(signum, frame):
    """Handle shutdown signals gracefully to prevent zombie processes."""
    sys.exit(0)


if __name__ == "__main__":
    # Register signal handlers for clean shutdown
    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)

    # Initialize and run the server over Streamable HTTP (Caddy proxies to this).
    # Endpoint is served at /mcp/ on the given host:port.
    mcp.run(
        transport="http",
        host=os.environ.get("MCP_HOST", "127.0.0.1"),
        port=int(os.environ.get("MCP_PORT", "8002")),
    )
