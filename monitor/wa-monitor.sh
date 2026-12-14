#!/usr/bin/env bash
# WhatsApp bridge disconnect monitor -> ntfy push.
#
# Fired by wa-monitor.timer every ~5 min. Polls the loopback bridge /api/health;
# when disconnected, classifies the cause from journald and pushes ONE alert to a
# secret ntfy topic (re-reminds while still down; sends a recovery note on reconnect).
#
# Alert-only: it cannot self-heal — both failure modes need a human (re-pair = scan a
# QR; version bump = rebuild whatsmeow). It tells you which fix. Runs as arnav with no
# sudo (reads journald via the adm group, reads the loopback bridge token off disk).
# Does NOT send via WhatsApp — the bridge stays strictly read-only.
set -uo pipefail

ENV_FILE="${WA_MONITOR_ENV:-$HOME/.config/wa-monitor.env}"
# shellcheck disable=SC1090
[ -f "$ENV_FILE" ] && . "$ENV_FILE"

NTFY_SERVER="${NTFY_SERVER:-https://ntfy.sh}"
NTFY_TOPIC="${NTFY_TOPIC:?set NTFY_TOPIC in $ENV_FILE}"
REMIND_SECS="${WA_REMIND_SECS:-21600}"   # re-remind every 6h while still down
STORE_DIR="$HOME/whatsapp-mcp/whatsapp-bridge/store"
STATE_FILE="${WA_STATE_FILE:-$HOME/whatsapp-mcp/monitor/.wa-monitor-state}"
HEALTH_URL="http://localhost:8080/api/health"

now=$(date +%s)

# --- current status: up / down (+ cause) --------------------------------------
token=$(tr -d '\n\r' < "$STORE_DIR/.bridge-token" 2>/dev/null)
health=$(curl -s --max-time 10 -H "Authorization: Bearer $token" "$HEALTH_URL" 2>/dev/null)

status="down"; cause="unknown"
if printf '%s' "$health" | grep -q '"connected":true'; then
    status="up"
elif [ -z "$health" ]; then
    cause="no-response"   # bridge process/REST server not answering
fi

# classify a real disconnect from recent logs
if [ "$status" = "down" ]; then
    recent=$(journalctl -u whatsapp-bridge --since '2 hours ago' --no-pager 2>/dev/null)
    if printf '%s' "$recent" | grep -qiE '405|client outdated'; then
        cause="version-bump"
    elif printf '%s' "$recent" | grep -qiE 'device_removed|logged out from another device|401'; then
        cause="device-removed"
    fi
fi

# --- previous state -----------------------------------------------------------
prev_status="up"; prev_notified=0
if [ -f "$STATE_FILE" ]; then
    read -r prev_status prev_notified _ < "$STATE_FILE" 2>/dev/null || true
    [ -n "$prev_notified" ] || prev_notified=0
fi

notify() {  # title priority tags body
    curl -s --max-time 15 \
        -H "Title: $1" -H "Priority: $2" -H "Tags: $3" \
        -d "$4" "$NTFY_SERVER/$NTFY_TOPIC" >/dev/null 2>&1
}

msg_for_cause() {
    case "$1" in
        version-bump)  echo "WhatsApp forced a client version bump (405). Fix: rebuild whatsmeow, THEN re-pair — spec §13 ('Update whatsmeow' block, then Reconnect steps).";;
        device-removed) echo "Device was unlinked (device_removed/401). Fix: re-pair — spec §13 Reconnect Steps 2-6 (stop service, ./whatsapp-bridge, scan QR, start both services).";;
        no-response)   echo "Bridge REST API not answering on :8080. Check: systemctl status whatsapp-bridge; journalctl -u whatsapp-bridge -n 50.";;
        *)             echo "Bridge reports connected:false (cause unclear). Check journalctl -u whatsapp-bridge.";;
    esac
}

# --- decide whether to alert --------------------------------------------------
notified_at="$prev_notified"
if [ "$status" = "up" ]; then
    if [ "$prev_status" = "down" ]; then
        notify "WhatsApp bridge back online" "default" "white_check_mark" "✅ Reconnected and healthy."
    fi
    notified_at=0
else
    need_alert=0
    if [ "$prev_status" = "up" ]; then
        need_alert=1                                   # fresh down transition
    elif [ $((now - prev_notified)) -ge "$REMIND_SECS" ]; then
        need_alert=1                                   # periodic re-reminder while down
    fi
    if [ "$need_alert" = "1" ]; then
        notify "⚠️ WhatsApp bridge DOWN" "high" "warning" "$(msg_for_cause "$cause")"
        notified_at="$now"
    fi
fi

printf '%s %s %s\n' "$status" "$notified_at" "$cause" > "$STATE_FILE"
