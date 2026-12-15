# CLAUDE.md

This file is here for Claude Code (claude.ai/code), which looks for `CLAUDE.md` by name.

> **Deployment note (arnav's fork, branch `arnav-upload-v1`, 2026-12-15):** this deployment is
> **send-enabled with large-file upload** — 15 tools = 10 read + 3 send (`send_message`,
> `send_file`, `send_audio_message`) + 2 upload (`get_file_upload_url`, `complete_file_upload`).
> They send real WhatsApp messages from the personal number, gated ONLY by the per-tool "Needs
> approval" setting in the claude.ai connector (no in-code safeguards by design). The `/api/send`
> + `/api/typing` 403 guards in the Go bridge are removed. Large files use a signed, one-time,
> 15-min, ≤64 MB `/upload/<id>` endpoint (public, HMAC-keyed by `WA_UPLOAD_SECRET`, NOT behind
> OAuth — see `upload.py`). Lineage: `arnav-readonly-v1` (read-only rollback) → `arnav-send-v1`
> (send) → `arnav-upload-v1` (upload). whatsmeow is unofficial — sending carries WhatsApp ban
> risk; pace it.

The actual contributor + agent guide for this repository lives in **[`AGENTS.md`](./AGENTS.md)**. Read it first.

Companion docs:

- [`ROADMAP.md`](./ROADMAP.md) — what this fork is (and is not) trying to be.
- [`CONTRIBUTING.md`](./CONTRIBUTING.md) — human-facing contribution guide.
- [`README.md`](./README.md) — installation and usage.
