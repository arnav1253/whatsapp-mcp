#!/usr/bin/env python3
"""One-time (re-runnable) backfill of WhatsApp media into the local disk cache.

Context: media downloads were broken for ~6 weeks (a stale direct-path bug in the Go
bridge, since fixed), so most historical media was never cached. Now that downloads work,
this script walks the message history DB and downloads anything still retrievable from
WhatsApp's CDN into the bridge's on-disk store, so `download_media` can serve it forever.

BAN SAFETY IS PARAMOUNT (whatsmeow is an unofficial client; bursty downloads risk a number
ban). This script is deliberately conservative and user-run:
  - SERIAL (one request at a time) with a delay + jitter between requests (~1 req / 1.2 s).
  - A per-run cap (--max-per-run, default 300) so catch-up spreads over multiple runs.
  - Skips already-cached media; remembers CDN-expired (403/404/410) message ids in a state
    file so re-runs never re-request them.
  - Aborts if the bridge is disconnected or a run of consecutive errors trips the breaker.

It only fills the disk cache the bridge already serves from — it changes no server code and
needs no restart. Run:
    uv --directory ~/whatsapp-mcp/whatsapp-mcp-server run python backfill_media.py --dry-run
    uv --directory ~/whatsapp-mcp/whatsapp-mcp-server run python backfill_media.py
"""

import argparse
import glob
import os
import sqlite3
import sys
import time

import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import whatsapp  # WHATSAPP_API_BASE_URL, _bridge_headers, MESSAGES_DB_PATH  # noqa: E402

STORE_DIR = os.path.join(os.path.dirname(whatsapp.MESSAGES_DB_PATH))
SKIP_FILE = os.path.join(STORE_DIR, ".backfill_expired.txt")

ALL_TYPES = ["image", "video", "audio", "document"]


def _bridge_connected() -> bool:
    try:
        r = requests.get(
            f"{whatsapp.WHATSAPP_API_BASE_URL}/health", headers=whatsapp._bridge_headers(), timeout=15
        )
        return r.status_code == 200 and r.json().get("connected") is True
    except requests.RequestException:
        return False


def _cached_msgids() -> set[str]:
    """Message ids already present on disk (filenames embed the id as the last _ field)."""
    ids = set()
    for p in glob.glob(os.path.join(STORE_DIR, "*", "*")):
        base = os.path.basename(p)
        if base.startswith(("image_", "video_", "audio_", "document_")):
            stem = os.path.splitext(base)[0]
            ids.add(stem.rsplit("_", 1)[-1])
    return ids


def _load_skip() -> set[str]:
    if not os.path.isfile(SKIP_FILE):
        return set()
    with open(SKIP_FILE) as f:
        return {ln.strip() for ln in f if ln.strip()}


def _append_skip(msgid: str) -> None:
    with open(SKIP_FILE, "a") as f:
        f.write(msgid + "\n")


def _candidates(types: list[str]) -> list[tuple[str, str, str, int]]:
    placeholders = ",".join("?" * len(types))
    conn = sqlite3.connect(whatsapp.MESSAGES_DB_PATH)
    try:
        rows = conn.execute(
            f"""
            SELECT id, chat_jid, media_type, COALESCE(file_length, 0)
            FROM messages
            WHERE media_type IN ({placeholders})
              AND url != '' AND media_key IS NOT NULL
              AND file_enc_sha256 IS NOT NULL AND file_length > 0
            ORDER BY timestamp DESC
            """,
            types,
        ).fetchall()
    finally:
        conn.close()
    return rows


def _classify(resp: requests.Response) -> str:
    if resp.status_code == 200:
        try:
            if resp.json().get("success"):
                return "downloaded"
        except ValueError:
            pass
    body = resp.text
    if any(code in body for code in ("status code 403", "status code 404", "status code 410")):
        return "expired"
    return "error"


def main() -> None:
    ap = argparse.ArgumentParser(description="Ban-safe WhatsApp media backfill")
    ap.add_argument("--dry-run", action="store_true", help="only report counts, download nothing")
    ap.add_argument("--max-per-run", type=int, default=300, help="max downloads this run (default 300)")
    ap.add_argument("--rate", type=float, default=1.2, help="base seconds between requests (default 1.2)")
    ap.add_argument("--types", default=",".join(ALL_TYPES), help="comma list: image,video,audio,document")
    ap.add_argument("--breaker", type=int, default=8, help="abort after this many consecutive errors")
    args = ap.parse_args()

    types = [t.strip() for t in args.types.split(",") if t.strip() in ALL_TYPES]
    if not types:
        sys.exit(f"no valid --types (choose from {ALL_TYPES})")

    if not _bridge_connected():
        sys.exit("Bridge not connected (/api/health). Aborting — will not attempt downloads.")

    cached = _cached_msgids()
    skip = _load_skip()
    rows = _candidates(types)
    todo = [r for r in rows if r[0] not in cached and r[0] not in skip]

    by_type: dict[str, int] = {}
    for _, _, mt, _flen in todo:
        by_type[mt] = by_type.get(mt, 0) + 1
    print(f"Candidates with complete keys: {len(rows)} | already cached: "
          f"{sum(1 for r in rows if r[0] in cached)} | known-expired (skip): "
          f"{sum(1 for r in rows if r[0] in skip)}")
    print(f"To attempt: {len(todo)}  {by_type}")

    if args.dry_run:
        print(f"[dry-run] would attempt up to {min(args.max_per_run, len(todo))} this run "
              f"(rate ~{args.rate}s/req).")
        return

    # deterministic jitter (no Math.random dependency): vary by index
    n_downloaded = n_expired = n_error = consecutive_err = 0
    attempted = 0
    for i, (msgid, chat_jid, mt, flen) in enumerate(todo):
        if attempted >= args.max_per_run:
            break
        if consecutive_err >= args.breaker:
            print(f"\n⚠️  Circuit breaker: {consecutive_err} consecutive errors — aborting run.")
            break
        # periodic connection re-check (cheap insurance against a mid-run logout)
        if attempted and attempted % 50 == 0 and not _bridge_connected():
            print("\n⚠️  Bridge disconnected mid-run — aborting.")
            break

        attempted += 1
        try:
            resp = requests.post(
                f"{whatsapp.WHATSAPP_API_BASE_URL}/download",
                json={"message_id": msgid, "chat_jid": chat_jid},
                headers=whatsapp._bridge_headers(),
                timeout=180,
            )
            outcome = _classify(resp)
        except requests.RequestException as e:
            outcome = "error"
            resp = None
            err = str(e)
        else:
            err = resp.text[:120]

        if outcome == "downloaded":
            n_downloaded += 1
            consecutive_err = 0
        elif outcome == "expired":
            n_expired += 1
            consecutive_err = 0
            _append_skip(msgid)
        else:
            n_error += 1
            consecutive_err += 1

        print(f"[{attempted}/{min(args.max_per_run, len(todo))}] {mt:8} {msgid[:22]:22} "
              f"-> {outcome}" + (f"  ({err})" if outcome == "error" else ""))

        # pace: base rate + small index-derived jitter (0..0.6s), skip after last item
        if attempted < min(args.max_per_run, len(todo)):
            time.sleep(args.rate + (i % 7) * 0.1)

    remaining = len(todo) - attempted
    print("\n=== backfill summary ===")
    print(f"attempted={attempted} downloaded={n_downloaded} expired(skipped)={n_expired} error={n_error}")
    print(f"remaining to attempt in future runs: ~{remaining} (re-run to continue; expired are remembered)")


if __name__ == "__main__":
    main()
