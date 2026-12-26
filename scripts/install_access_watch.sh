#!/usr/bin/bash
# Turn on access logging and unfamiliar-connection alerts. Run as your own user; it calls sudo per step.
#   /usr/bin/bash <repo>/scripts/install_access_watch.sh [--dry-run]
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="$HOME/.config/wiring-harness/access-watch.env"
UNITS="$HOME/.config/systemd/user"
SMB=/etc/samba/smb.conf
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(/usr/bin/id -u)}"
DRY=0
case "${1:-}" in
    --dry-run) DRY=1 ;;
    "") ;;
    *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac

run() { if ((DRY)); then echo "would run: $*"; else "$@"; fi; }
fail() { echo "error: $*" >&2; exit 1; }

# Preconditions, all before the first change.
((EUID != 0)) || fail "run as your own user, not with sudo"
for tool in /usr/bin/caddy /usr/bin/wg /usr/bin/testparm /usr/bin/journalctl /usr/bin/python3; do
    [[ -x $tool ]] || fail "missing $tool"
done
[[ -r $SMB ]] || fail "cannot read $SMB"
/usr/bin/grep -q '^\[global\]' "$SMB" || fail "no [global] section in $SMB"
/usr/bin/id -nG | /usr/bin/grep -qwE 'wheel|adm|systemd-journal' || fail "your user cannot read the system journal"
[[ -e /sys/class/net/wg0 ]] || fail "no wg0 interface"
if [[ ! -f $CONFIG ]]; then
    source_env="$HOME/.config/tire-rotation/notify.env"
    [[ -f $source_env ]] || fail "create $CONFIG first (see docs/access-watch.md)"
    [[ -n ${WH_ACCESS_ARCHIVE_DIR:-} ]] || fail "set WH_ACCESS_ARCHIVE_DIR=<directory on a hard disk> on the first run"
fi

# 1. Private settings.
if [[ ! -f $CONFIG ]]; then
    if ((DRY)); then
        echo "would create $CONFIG from the tire-rotation recipients"
    else
        /usr/bin/install -d -m 700 "$(dirname "$CONFIG")"
        (
            umask 077
            echo "WH_ACCESS_ARCHIVE_DIR=$WH_ACCESS_ARCHIVE_DIR"
            /usr/bin/sed -n 's/^TIRE_ROTATION_NOTIFY_/WH_ACCESS_NOTIFY_/p' "$source_env"
        ) >"$CONFIG"
    fi
fi

# 2. Web: regenerate the Caddyfile with access logging (validates, then restarts Caddy).
stamp="$(/usr/bin/date +%Y%m%d%H%M%S)"
run /usr/bin/sudo /usr/bin/cp -p /etc/caddy/Caddyfile "/etc/caddy/Caddyfile.bak-$stamp"
if ! run /usr/bin/sudo /usr/bin/python3 "$REPO/scripts/setup_caddy.py" --provision; then
    run /usr/bin/sudo /usr/bin/cp -p "/etc/caddy/Caddyfile.bak-$stamp" /etc/caddy/Caddyfile
    run /usr/bin/sudo /usr/bin/systemctl restart caddy
    fail "Caddy provisioning failed; the previous Caddyfile is back"
fi

# 2b. Repo-owned drop-ins: their site blocks opt in with one line.
for dropin in /etc/caddy/Caddyfile.d/*.caddy; do
    [[ -f $dropin ]] || continue
    /usr/bin/grep -q 'portfolio_access_log' "$dropin" && continue
    /usr/bin/grep -qE '^\s*encode zstd gzip$' "$dropin" || { echo "warning: $dropin is not logged"; continue; }
    run /usr/bin/sudo /usr/bin/cp -p "$dropin" "$dropin.bak-$stamp"
    run /usr/bin/sudo /usr/bin/sed -i -E 's/^(\s*)encode zstd gzip$/&\n\1import portfolio_access_log/' "$dropin"
    if ! run /usr/bin/sudo /usr/bin/caddy validate --config /etc/caddy/Caddyfile ||
        ! run /usr/bin/sudo /usr/bin/systemctl restart caddy; then
        run /usr/bin/sudo /usr/bin/cp -p "$dropin.bak-$stamp" "$dropin"
        run /usr/bin/sudo /usr/bin/systemctl restart caddy
        fail "could not add logging to $dropin; restored it"
    fi
done

# 3. Samba: send authentication events to the journal.
if /usr/bin/grep -q 'auth_json_audit' "$SMB"; then
    echo "samba: already logging authentication"
else
    if /usr/bin/grep -qE '^\s*(logging|log level)\s*=' "$SMB"; then
        fail "$SMB already sets logging; add auth_json_audit:3 and the systemd backend by hand"
    fi
    candidate="$(/usr/bin/mktemp)"
    /usr/bin/sed '/^\[global\]/a\	logging = file systemd\n	log level = 1 auth_json_audit:3' "$SMB" >"$candidate"
    /usr/bin/testparm -s "$candidate" >/dev/null 2>&1 || fail "testparm rejects the new Samba config"
    run /usr/bin/sudo /usr/bin/cp -p "$SMB" "$SMB.bak-$stamp"
    run /usr/bin/sudo /usr/bin/cp "$candidate" "$SMB"
    run /usr/bin/sudo /usr/bin/systemctl restart smb
    /usr/bin/rm -f "$candidate"
fi

# 4. WireGuard sampler (system units).
for unit in service timer; do
    run /usr/bin/sudo /usr/bin/install -m 644 "$REPO/config/systemd/wiring-harness-access-watch-wg.$unit.example" \
        "/etc/systemd/system/wiring-harness-access-watch-wg.$unit"
done
run /usr/bin/sudo /usr/bin/systemctl daemon-reload
run /usr/bin/sudo /usr/bin/systemctl enable --now wiring-harness-access-watch-wg.timer
run /usr/bin/sudo /usr/bin/systemctl start wiring-harness-access-watch-wg.service

# 5. Collector and maintenance (user units), after a baseline so that history does not alert.
run /usr/bin/install -d "$UNITS"
for name in access-watch access-watch-maintain; do
    for unit in service timer; do
        template="$REPO/config/systemd/wiring-harness-$name.$unit.example"
        if ((DRY)); then
            echo "would install $UNITS/wiring-harness-$name.$unit"
        else
            /usr/bin/sed "s|<repo>|$REPO|g" "$template" >"$UNITS/wiring-harness-$name.$unit"
        fi
    done
done
run /usr/bin/systemctl --user daemon-reload
if ((DRY)); then
    echo "would record the baseline, enable both timers and verify"
    exit 0
fi
(
    set -a
    # shellcheck disable=SC1090
    source "$CONFIG"
    set +a
    echo "Familiar from now on (check that you recognise every line):"
    /usr/bin/python3 "$REPO/scripts/access_watch.py" baseline
)
/usr/bin/systemctl --user enable --now wiring-harness-access-watch.timer wiring-harness-access-watch-maintain.timer

# Verify the end state.
/usr/bin/systemctl is-active --quiet caddy smb wiring-harness-access-watch-wg.timer || fail "a system unit is not active"
/usr/bin/grep -q 'portfolio_access_log' /etc/caddy/Caddyfile || fail "the live Caddyfile has no access logging"
/usr/bin/systemctl --user start wiring-harness-access-watch.service || fail "the collector run failed"
/usr/bin/journalctl -t access-watch-wg -n 1 --quiet | /usr/bin/grep -q . || fail "the WireGuard sampler logged nothing"
echo "access-watch is on."
