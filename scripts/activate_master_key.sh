#!/usr/bin/env bash
# Make the running PIN gate pick up the master key: unlock auto-pass, restart the gate, check the result.
# Run as yourself (not with sudo): it asks for sudo only to restart the system unit.
#   bash scripts/activate_master_key.sh [--dry-run]
set -euo pipefail

UNIT=wiring-harness-pin-gate.service
ENTRY="${WH_PIN_MASTER_ENTRY:-portfolio/pin/_master}"
VAULT="${WH_PIN_VAULT:-infra}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AUTO_PASS="$(command -v auto-pass || echo "$HOME/.local/bin/auto-pass")"

dry_run=false
case "${1:-}" in
    --dry-run) dry_run=true ;;
    "") ;;
    *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac

fail() { echo "error: $*" >&2; exit 1; }

[[ $EUID -ne 0 ]] || fail "run as your own user, not root"
[[ -x $AUTO_PASS ]] || fail "auto-pass not found"
/usr/bin/systemctl cat "$UNIT" >/dev/null 2>&1 || fail "$UNIT is not installed"
grep -q MASTER_ENTRY "$REPO/scripts/pin_gate.py" || fail "this checkout's pin_gate.py has no master key support"
status="$("$AUTO_PASS" daemon-status)" || fail "the auto-pass daemon is not running"

if $dry_run; then
    echo "$status"
    echo "would: unlock auto-pass if locked, check $ENTRY in vault $VAULT, restart $UNIT, verify its log"
    exit 0
fi

if grep -q 'locked: True' <<<"$status"; then
    "$AUTO_PASS" unlock
fi
# Run from the repository so the daemon applies wiring-harness's own read grant. The value is discarded.
(cd "$REPO" && "$AUTO_PASS" provision-get --db "$VAULT" "$ENTRY" >/dev/null) ||
    fail "cannot read $ENTRY from vault $VAULT; create it first (see docs/pin-gate.md)"

since="$(date '+%Y-%m-%d %H:%M:%S')"
/usr/bin/sudo /usr/bin/systemctl restart "$UNIT"

for _ in $(seq 1 60); do
    log="$(/usr/bin/journalctl -u "$UNIT" --since "$since" --no-pager 2>/dev/null || true)"
    if grep -q 'master key active' <<<"$log"; then
        if grep -q 'PIN gate on 127.0.0.1' <<<"$log"; then
            echo "done: the master key is active and 0000 is refused"
            exit 0
        fi
    fi
    if grep -qE 'no master key available|master key not checked' <<<"$log"; then
        echo "$log" >&2
        fail "the gate restarted without the master key; sites keep their previous PINs"
    fi
    sleep 1
done
fail "no confirmation within 60 s; see: journalctl -u $UNIT"
