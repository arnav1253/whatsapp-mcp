"""Convert a downloaded WhatsApp attachment into model-ingestible MCP content.

Context: this MCP server is reached through an Anthropic custom connector that calls it
from Anthropic's cloud, NOT from the user's device. A local VPS filepath (what the bridge
returns) is therefore useless to the model. The only content that comes back usefully
through the connector is MCP **text** and **image** — there is no "document" content type,
so a raw PDF/office blob would never be read. This module converts each attachment on the
server into text and/or image content blocks:

    images (jpg/png/gif/webp)         -> one ImageContent (Claude vision reads it)
    PDFs                              -> ALWAYS both: extracted text (all pages) as
                                         TextContent, AND the first N pages rasterized to
                                         ImageContent (scanned PDFs carry content only in
                                         the page images)
    office/text (docx/xlsx/pptx/csv/  -> extracted plain text / light markdown as
                 txt/...)                TextContent (text is the faithful representation)
    audio/video/unknown binaries      -> a short text summary only (never inlined)

Rasterization + PDF text extraction both use PyMuPDF (fitz) so there is no poppler/system
dependency. Guardrails below defend the MCP output-size cap; page images are token-heavy.
"""

import base64
import io
import os

import fitz  # PyMuPDF
from mcp.types import ContentBlock, ImageContent, TextContent

# ---------------------------------------------------------------------------
# Guardrails (tune here)
# ---------------------------------------------------------------------------
PDF_PAGE_IMAGE_CAP = 15          # max PDF pages rasterized; full text still returned for all
RASTER_DPI = 150                 # PDF page render DPI (legible, not wasteful)
MAX_IMAGE_BYTES = 1_500_000      # per-image ceiling (~1.5 MB); downscale to fit, else skip
MAX_TEXT_CHARS = 50_000          # extracted-text ceiling; truncate past this
TOTAL_IMAGE_BUDGET = 10_000_000  # aggregate raw image-bytes cap across the whole result
JPEG_QUALITY = 80                # JPEG quality for rasterized/recompressed images

_DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
_XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
_PPTX_MIME = "application/vnd.openxmlformats-officedocument.presentationml.presentation"

_EXT_KIND: dict[str, tuple[str, str]] = {
    ".pdf": ("pdf", "application/pdf"),
    ".jpg": ("image", "image/jpeg"),
    ".jpeg": ("image", "image/jpeg"),
    ".png": ("image", "image/png"),
    ".gif": ("image", "image/gif"),
    ".webp": ("image", "image/webp"),
    ".bmp": ("image", "image/bmp"),
    ".tif": ("image", "image/tiff"),
    ".tiff": ("image", "image/tiff"),
    ".docx": ("docx", _DOCX_MIME),
    ".xlsx": ("xlsx", _XLSX_MIME),
    ".pptx": ("pptx", _PPTX_MIME),
    ".csv": ("csv", "text/csv"),
    ".txt": ("txt", "text/plain"),
    ".text": ("txt", "text/plain"),
    ".md": ("txt", "text/markdown"),
    ".markdown": ("txt", "text/markdown"),
    ".json": ("txt", "application/json"),
    ".log": ("txt", "text/plain"),
    ".mp3": ("audio", "audio/mpeg"),
    ".ogg": ("audio", "audio/ogg"),
    ".opus": ("audio", "audio/opus"),
    ".m4a": ("audio", "audio/mp4"),
    ".wav": ("audio", "audio/wav"),
    ".aac": ("audio", "audio/aac"),
    ".mp4": ("video", "video/mp4"),
    ".mov": ("video", "video/quicktime"),
    ".mkv": ("video", "video/x-matroska"),
    ".webm": ("video", "video/webm"),
    ".avi": ("video", "video/x-msvideo"),
    ".3gp": ("video", "video/3gpp"),
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _human_size(n: int) -> str:
    f = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if f < 1024 or unit == "GB":
            return f"{f:.0f} {unit}" if unit == "B" else f"{f:.1f} {unit}"
        f /= 1024
    return f"{n} B"


def _text(s: str) -> TextContent:
    return TextContent(type="text", text=s)


def _image(data: bytes, mime: str) -> ImageContent:
    return ImageContent(type="image", data=base64.b64encode(data).decode("ascii"), mimeType=mime)


def _truncate(text: str, limit: int = MAX_TEXT_CHARS) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    note = f"\n\n[truncated — {len(text)} chars total, showing first {limit}]"
    return text[:limit] + note, True


def _classify(head: bytes, filename: str | None, media_type: str | None) -> tuple[str, str]:
    """Return (kind, mime). Sniff magic bytes first, then extension, then the WhatsApp
    media_type hint. Routing on bytes matters: the bridge saves every image as ``.jpg``
    even when the bytes are actually PNG/WEBP."""
    ext = os.path.splitext(filename or "")[1].lower()

    if head[:4] == b"%PDF":
        return "pdf", "application/pdf"
    if head[:3] == b"\xff\xd8\xff":
        return "image", "image/jpeg"
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "image", "image/png"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "image", "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image", "image/webp"
    if head[:2] == b"BM":
        return "image", "image/bmp"
    if head[:4] == b"II*\x00" or head[:4] == b"MM\x00*":
        return "image", "image/tiff"
    if head[:4] == b"PK\x03\x04":  # zip container -> office by extension
        if ext == ".docx":
            return "docx", _DOCX_MIME
        if ext == ".xlsx":
            return "xlsx", _XLSX_MIME
        if ext == ".pptx":
            return "pptx", _PPTX_MIME
        return "unknown", "application/zip"

    if ext in _EXT_KIND:
        return _EXT_KIND[ext]

    mt = (media_type or "").lower()
    if mt == "image":
        return "image", "image/jpeg"
    if mt == "audio":
        return "audio", "audio/ogg"
    if mt == "video":
        return "video", "video/mp4"
    return "unknown", "application/octet-stream"


# ---------------------------------------------------------------------------
# Image handling
# ---------------------------------------------------------------------------
def _recompress_image(data: bytes) -> bytes | None:
    """Downscale + re-encode an oversized image to JPEG under MAX_IMAGE_BYTES using fitz.
    Returns None if the image can't be opened. May return slightly-over bytes as a last
    resort (caller decides whether to keep)."""
    try:
        doc = fitz.open(stream=data, filetype=None)
        page = doc[0]
    except Exception:
        return None
    out = None
    scale = 1.0
    for _ in range(6):
        try:
            pix = page.get_pixmap(matrix=fitz.Matrix(scale, scale), alpha=False)
            out = pix.tobytes("jpeg", jpg_quality=JPEG_QUALITY)
        except Exception:
            return out
        if len(out) <= MAX_IMAGE_BYTES:
            return out
        scale *= 0.7
    return out


def _image_blocks(filename: str, mime: str, data: bytes) -> list[ContentBlock]:
    size = len(data)
    notes = [f"[image: {filename} — {mime}, {_human_size(size)}]"]
    if size <= MAX_IMAGE_BYTES:
        return [_text(notes[0]), _image(data, mime)]

    recompressed = _recompress_image(data)
    if recompressed is None:
        notes.append("(too large to inline and could not be recompressed on the server)")
        return [_text("\n".join(notes))]
    notes.append(
        f"(original {_human_size(size)} exceeded the {_human_size(MAX_IMAGE_BYTES)} per-image "
        f"cap; recompressed to JPEG {_human_size(len(recompressed))})"
    )
    return [_text("\n".join(notes)), _image(recompressed, "image/jpeg")]


# ---------------------------------------------------------------------------
# PDF handling (always: full text + first-N page images)
# ---------------------------------------------------------------------------
def _render_page_jpeg(page: "fitz.Page") -> bytes | None:
    """Rasterize a PDF page to JPEG under MAX_IMAGE_BYTES, dropping DPI if needed. Returns
    None if even the lowest DPI can't fit."""
    out = None
    for dpi in (RASTER_DPI, 120, 96, 72):
        try:
            pix = page.get_pixmap(dpi=dpi)
            out = pix.tobytes("jpeg", jpg_quality=JPEG_QUALITY)
        except Exception:
            return None
        if len(out) <= MAX_IMAGE_BYTES:
            return out
    return None  # still over cap at 72 DPI -> skip


def _pdf_blocks(filename: str, data: bytes) -> list[ContentBlock]:
    doc = fitz.open(stream=data, filetype="pdf")
    n = doc.page_count
    size = len(data)

    # (a) extracted text for ALL pages
    page_texts = []
    for i in range(n):
        t = doc[i].get_text().strip()
        if t:
            page_texts.append(f"--- page {i + 1} ---\n{t}")
    full_text = "\n\n".join(page_texts)

    header = [f"[PDF: {filename} — {n} page(s), {_human_size(size)}]"]
    if not full_text.strip():
        header.append("(no extractable text layer — likely scanned; the page images below carry the content)")

    body, _ = _truncate(full_text, MAX_TEXT_CHARS)

    # (b) rasterize first N pages
    pages_to_render = min(n, PDF_PAGE_IMAGE_CAP)
    image_blocks: list[ContentBlock] = []
    total_bytes = 0
    skipped_size: list[int] = []
    budget_stopped_at: int | None = None

    for i in range(pages_to_render):
        jpg = _render_page_jpeg(doc[i])
        if jpg is None:
            skipped_size.append(i + 1)
            continue
        if total_bytes + len(jpg) > TOTAL_IMAGE_BUDGET:
            budget_stopped_at = i + 1
            break
        total_bytes += len(jpg)
        image_blocks.append(_image(jpg, "image/jpeg"))

    # notes about the page-image cap / skips
    notes: list[str] = []
    if pages_to_render < n:
        notes.append(
            f"(showing page images {1}–{pages_to_render} of {n}; full text for all pages "
            f"included above)"
        )
    if budget_stopped_at is not None:
        notes.append(
            f"(stopped rendering page images at page {budget_stopped_at} due to the total "
            f"image-size budget; full text included above)"
        )
    if skipped_size:
        joined = ", ".join(str(p) for p in skipped_size)
        notes.append(f"(page image(s) {joined} skipped — too large to inline even at 72 DPI)")

    # assemble the text block: header, extracted text, then any page-image notes
    text_lines = list(header)
    if body.strip():
        text_lines += ["", body]
    if notes:
        text_lines += ["", *notes]
    doc.close()
    return [_text("\n".join(text_lines))] + image_blocks


# ---------------------------------------------------------------------------
# Office / text handling (text only)
# ---------------------------------------------------------------------------
def _docx_blocks(filename: str, data: bytes) -> list[ContentBlock]:
    import docx

    document = docx.Document(io.BytesIO(data))
    lines: list[str] = []
    for para in document.paragraphs:
        if para.text.strip():
            lines.append(para.text)
    for t_idx, table in enumerate(document.tables, 1):
        lines.append(f"\n[table {t_idx}]")
        for row in table.rows:
            cells = [c.text.strip().replace("\n", " ") for c in row.cells]
            if any(cells):
                lines.append(" | ".join(cells))
    body, _ = _truncate("\n".join(lines), MAX_TEXT_CHARS)
    header = f"[DOCX: {filename} — {_human_size(len(data))}]"
    return [_text(f"{header}\n\n{body}".rstrip())]


def _xlsx_blocks(filename: str, data: bytes) -> list[ContentBlock]:
    import openpyxl

    wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    max_rows, max_cols = 300, 40
    parts: list[str] = []
    try:
        for ws in wb.worksheets:
            parts.append(f"## Sheet: {ws.title}")
            rows_emitted = 0
            truncated_rows = False
            for row in ws.iter_rows(values_only=True):
                if rows_emitted >= max_rows:
                    truncated_rows = True
                    break
                cells = ["" if v is None else str(v).replace("\n", " ") for v in row[:max_cols]]
                if any(c.strip() for c in cells):
                    parts.append(" | ".join(cells))
                    rows_emitted += 1
            if truncated_rows:
                parts.append(f"[... rows beyond {max_rows} truncated ...]")
            parts.append("")
    finally:
        wb.close()
    body, _ = _truncate("\n".join(parts), MAX_TEXT_CHARS)
    header = f"[XLSX: {filename} — {_human_size(len(data))}]"
    return [_text(f"{header}\n\n{body}".rstrip())]


def _pptx_blocks(filename: str, data: bytes) -> list[ContentBlock]:
    from pptx import Presentation

    prs = Presentation(io.BytesIO(data))
    parts: list[str] = []
    for i, slide in enumerate(prs.slides, 1):
        parts.append(f"## Slide {i}")
        for shape in slide.shapes:
            if shape.has_text_frame:
                for para in shape.text_frame.paragraphs:
                    txt = "".join(run.text for run in para.runs) or para.text
                    if txt.strip():
                        parts.append(txt)
            if getattr(shape, "has_table", False):
                for r in shape.table.rows:
                    parts.append(" | ".join(c.text.strip().replace("\n", " ") for c in r.cells))
        parts.append("")
    body, _ = _truncate("\n".join(parts), MAX_TEXT_CHARS)
    header = f"[PPTX: {filename} — {_human_size(len(data))}]"
    return [_text(f"{header}\n\n{body}".rstrip())]


def _plaintext_blocks(filename: str, mime: str, data: bytes) -> list[ContentBlock]:
    text = data.decode("utf-8", errors="replace")
    body, _ = _truncate(text, MAX_TEXT_CHARS)
    header = f"[{filename} — {mime}, {_human_size(len(data))}]"
    return [_text(f"{header}\n\n{body}".rstrip())]


def _summary_block(filename: str, mime: str, size: int, kind: str) -> list[ContentBlock]:
    return [
        _text(
            f"[{kind}: {filename} — {mime}, {_human_size(size)}. Not inlined: this is a "
            f"media type the model can't ingest directly through the connector.]"
        )
    ]


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------
def build_media_content(
    path: str,
    filename: str | None,
    media_type: str | None,
) -> list[ContentBlock]:
    """Read the downloaded attachment off local disk and convert it to MCP content blocks
    (text and/or image) that come back inline through the connector.

    Never raises: any conversion failure degrades to a TextContent describing the file.
    """
    try:
        with open(path, "rb") as f:
            data = f.read()
    except Exception as e:  # noqa: BLE001
        return [_text(f"[download_media: converted bytes unreadable at server path {path!r}: {e}]")]

    filename = filename or os.path.basename(path) or "attachment"
    kind, mime = _classify(data[:32], filename, media_type)

    try:
        if kind == "image":
            return _image_blocks(filename, mime, data)
        if kind == "pdf":
            return _pdf_blocks(filename, data)
        if kind == "docx":
            return _docx_blocks(filename, data)
        if kind == "xlsx":
            return _xlsx_blocks(filename, data)
        if kind == "pptx":
            return _pptx_blocks(filename, data)
        if kind in ("csv", "txt"):
            return _plaintext_blocks(filename, mime, data)
        return _summary_block(filename, mime, len(data), kind)
    except Exception as e:  # noqa: BLE001
        return [
            _text(
                f"[{filename}: failed to convert as {kind} ({mime}): {type(e).__name__}: {e}. "
                f"Size {_human_size(len(data))}.]"
            )
        ]
