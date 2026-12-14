# CLAUDE.md

This file is here for Claude Code (claude.ai/code), which looks for `CLAUDE.md` by name.

> **Deployment note (arnav's fork, branch `arnav-send-v1`, 2026-12-14):** this deployment is
> **send-enabled** — 10 read tools + 3 write tools (`send_message`, `send_file`,
> `send_audio_message`) that send real WhatsApp messages from the personal number. Sending is
> gated ONLY by the per-tool "Needs approval" setting in the claude.ai connector (no in-code
> safeguards by design). The `/api/send` + `/api/typing` 403 guards in the Go bridge are
> removed. Fully read-only rollback: branch **`arnav-readonly-v1`** (tag `arnav-readonly-v1.0`).
> whatsmeow is unofficial — sending carries WhatsApp ban risk; pace it.

The actual contributor + agent guide for this repository lives in **[`AGENTS.md`](./AGENTS.md)**. Read it first.

Companion docs:

- [`ROADMAP.md`](./ROADMAP.md) — what this fork is (and is not) trying to be.
- [`CONTRIBUTING.md`](./CONTRIBUTING.md) — human-facing contribution guide.
- [`README.md`](./README.md) — installation and usage.
