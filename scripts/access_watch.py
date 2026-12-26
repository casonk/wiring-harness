#!/usr/bin/env python3
"""Record who connects to this host, and alert on anything unfamiliar.

`collect` reads new journal entries from Caddy, sshd, Samba, the WireGuard sampler and the PIN gate, appends
them to daily files in WH_ACCESS_ARCHIVE_DIR, and alerts through shock-relay on a new identity or address, a
certificate from an unknown signer, or a burst of failures. `maintain` compresses, archives and expires the
files. See docs/access-watch.md.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import ipaddress
import json
import logging
import lzma
import os
import re
import subprocess
import sys
import time
from pathlib import Path

LOG = logging.getLogger("access_watch")

SOURCES = {
    "web": ["-u", "caddy.service"],
    "ssh": ["-t", "sshd", "-t", "sshd-session", "-t", "sshd-auth"],
    "smb": ["-u", "smb.service"],
    "wireguard": ["-t", "access-watch-wg"],
    "pin": ["-u", "wiring-harness-pin-gate.service"],
}
CHANNELS = {
    "signal": "services/signal-cli/send_message.py",
    "telegram": "services/telegram/send_message.py",
    "gmail": "services/gmail-imap/send_email.py",
}
FIRST_RUN_SINCE = "-30 days"
FAILURE_WINDOW = 600
FAILURE_COOLDOWN = 86400
MAX_ALERT_LINES = 30
HISTORY_LIMIT = 200  # recent alerts and failures kept in the state file, for review pages

# Only these refuse a client. "no certificate available" is our side lacking one for the name asked for.
CLIENT_REFUSED = ("didn't provide a certificate", "failed to verify certificate")
TLS_ERROR = re.compile(r"TLS handshake error from (\S+?):\d+: (.*)")
SSH_OK = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2(?:: \S+ (\S+))?)?")
SSH_FAIL = re.compile(
    r"(?:Failed \S+ for (?:invalid user )?|Invalid user |(?:authenticating|invalid) user )(\S*) (?:from )?"
    r"([0-9a-fA-F.:]+) port \d+"
)


# ---------------------------------------------------------------------------
# Parsing: one journal message -> one event
# ---------------------------------------------------------------------------


def network(address: str) -> str:
    """The granularity an address is remembered at: exact when private, a prefix when public."""
    try:
        ip = ipaddress.ip_address(address.strip("[]").split("%")[0])
    except ValueError:
        return address
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return str(ip)
    return str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False))


def _event(source: str, message: str, when: float) -> dict:
    return {"t": when, "source": source, "outcome": "info", "who": "", "address": "", "raw": message}


def parse(source: str, message: str, when: float) -> dict:
    event = _event(source, message, when)
    if source == "web":
        _parse_web(event, message)
    elif source == "ssh":
        if found := SSH_OK.match(message):
            method, user, address, key = found.groups()
            event.update(outcome="ok", who=f"{user} {method} {key or ''}".strip(), address=address)
        elif found := SSH_FAIL.search(message):
            event.update(outcome="fail", who=found[1], address=found[2])
    elif source == "smb":
        _parse_smb(event, message)
    return event


def _json_in(message: str) -> dict:
    start = message.find("{")
    if start < 0:
        return {}
    try:
        data = json.loads(message[start:])
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _parse_web(event: dict, message: str) -> None:
    data = _json_in(message)
    logger = str(data.get("logger", ""))
    if logger.startswith("http.log.access"):
        request = data.get("request") or {}
        tls = request.get("tls") or {}
        name = tls.get("client_common_name", "")
        fingerprint = str(data.get("client_fingerprint", ""))
        who = f"{name} {fingerprint[:16]}".strip()
        event.update(
            # A request without a client certificate (the plain-HTTP redirect) is nobody logging in.
            outcome="ok" if who else "info",
            who=who,
            address=request.get("client_ip") or request.get("remote_ip", ""),
        )
    elif found := TLS_ERROR.search(str(data.get("msg", ""))):
        address, reason = found.groups()
        if any(text in reason for text in CLIENT_REFUSED):
            event.update(outcome="fail", address=address.strip("[]"), who="rejected certificate")
            event["forged"] = "unknown authority" in reason


def _parse_smb(event: dict, message: str) -> None:
    data = _json_in(message)
    auth = data.get("Authentication")
    if data.get("type") != "Authentication" or not isinstance(auth, dict):
        return
    # remoteAddress looks like "ipv4:192.0.2.1:50000" or "ipv6:fe80::1:50000".
    address = str(auth.get("remoteAddress") or "").partition(":")[2].rpartition(":")[0]
    event.update(
        outcome="ok" if auth.get("status") == "NT_STATUS_OK" else "fail",
        who=str(auth.get("mappedAccount") or auth.get("clientAccount") or ""),
        address=address,
    )


def wireguard_change(event: dict, seen: dict) -> bool:
    """Parse one `wg show` line; return False when it repeats what is already known."""
    parts = event["raw"].split("\t")
    if len(parts) != 2:
        return True
    peer, value = parts
    kind = "handshake" if value.isdigit() else "endpoint"
    if seen.get(peer, {}).get(kind) == value:
        return False
    seen.setdefault(peer, {})[kind] = value
    if value not in ("0", "(none)"):
        event.update(outcome="ok", who=peer)
        if kind == "endpoint":
            event["address"] = value.rpartition(":")[0].strip("[]")
    return True


def identity_key(event: dict) -> str | None:
    """What makes a successful connection familiar. WireGuard peers roam, so only the peer counts."""
    if event["outcome"] != "ok" or event["source"] == "pin":
        return None
    where = "" if event["source"] == "wireguard" else network(event["address"])
    return "|".join((event["source"], event["who"], where))


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


def detect(events: list[dict], state: dict, *, threshold: int, alerting: bool) -> list[str]:
    """Update what is known from `events` and return the new alert lines."""
    alerts: list[str] = []
    known = state.setdefault("known", {})
    failures = state.setdefault("failures", {})
    muted = state.setdefault("muted", {})
    for event in events:
        when = event["t"]
        stamp = dt.datetime.fromtimestamp(when).strftime("%m-%d %H:%M")
        if key := identity_key(event):
            if key not in known:
                known[key] = {"first": when, "last": when, "count": 0}
                if alerting:
                    source, who, where = key.split("|", 2)
                    alerts.append(f"{stamp} new {source} connection: {who} {where}".rstrip())
            known[key]["last"] = max(known[key]["last"], when)
            known[key]["count"] += 1
        elif event["outcome"] == "fail":
            source, address = event["source"], event["address"]
            history = state.setdefault("recent_failures", [])
            history.append({"t": when, "source": source, "address": address, "who": event["who"]})
            del history[:-HISTORY_LIMIT]
            bucket = f"{source}|{network(address)}"
            recent = [t for t in failures.get(bucket, []) if when - t < FAILURE_WINDOW] + [when]
            failures[bucket] = recent[-threshold:]
            forged = event.get("forged", False)
            if (forged or len(recent) >= threshold) and when - muted.get(bucket, float("-inf")) >= FAILURE_COOLDOWN:
                muted[bucket] = when
                if alerting:
                    what = "certificate from an unknown signer" if forged else f"{len(recent)} failures"
                    alerts.append(f"{stamp} {source}: {what} from {address}")
    return alerts


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------


def on_flash(path: Path) -> bool:
    """True unless every disk under `path` is known to be rotational."""
    probe = path
    while not probe.exists():
        probe = probe.parent
    try:
        device = subprocess.run(
            ["findmnt", "-no", "SOURCE", "-T", str(probe)], capture_output=True, text=True, check=True
        ).stdout.strip().split("[")[0]
        listing = subprocess.run(
            ["lsblk", "-s", "-n", "-l", "-o", "TYPE,ROTA", device], capture_output=True, text=True, check=True
        ).stdout.split("\n")
    except (OSError, subprocess.CalledProcessError):
        return True
    rotational = [line.split()[1] for line in listing if line.split()[:1] == ["disk"]]
    return not rotational or any(value != "1" for value in rotational)


def archive_dir() -> Path:
    raw = os.environ.get("WH_ACCESS_ARCHIVE_DIR", "").strip()
    if not raw:
        raise SystemExit("WH_ACCESS_ARCHIVE_DIR is not set")
    path = Path(raw).expanduser()
    if os.environ.get("WH_ACCESS_ALLOW_FLASH") != "yes" and on_flash(path):
        raise SystemExit(f"refusing to write logs to flash or an unidentified disk: {path}")
    for directory in (path, path / "events", path / "archive"):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def state_dir() -> Path:
    base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    path = Path(os.environ.get("WH_ACCESS_STATE_DIR") or base / "wiring-harness" / "access-watch")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


@contextlib.contextmanager
def locked_state():
    directory = state_dir()
    with (directory / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = directory / "state.json"
        # A corrupt file raises: silently starting over would relearn an intruder as familiar.
        state = json.loads(path.read_text()) if path.exists() else {}
        yield state
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(state))
        temporary.chmod(0o600)
        os.replace(temporary, path)


def append_events(root: Path, events: list[dict]) -> None:
    days: dict[str, list[str]] = {}
    for event in events:
        day = dt.datetime.fromtimestamp(event["t"], dt.UTC).strftime("%Y-%m-%d")
        days.setdefault(day, []).append(json.dumps(event, separators=(",", ":")) + "\n")
    for day, lines in days.items():
        descriptor = os.open(root / "events" / f"{day}.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
            handle.writelines(lines)


def maintain(root: Path, today: dt.date, *, retention_days: int, max_bytes: int) -> None:
    """Compress closed days, fold old days into monthly archives, and expire the oldest."""
    for path in sorted((root / "events").glob("*.jsonl")):
        if (today - dt.date.fromisoformat(path.stem)).days >= 2:
            _replace(path.with_name(path.name + ".xz"), lzma.compress(path.read_bytes(), preset=9))
            path.unlink()
    months: dict[str, list[Path]] = {}
    for path in sorted((root / "events").glob("*.jsonl.xz")):
        if (today - dt.date.fromisoformat(path.name[:10])).days > 30:
            months.setdefault(path.name[:7], []).append(path)
    for month, parts in months.items():
        target = root / "archive" / f"{month}.jsonl.xz"
        previous = target.read_bytes() if target.exists() else b""
        # Concatenated xz streams are one valid xz file.
        _replace(target, previous + b"".join(part.read_bytes() for part in parts))
        for part in parts:
            part.unlink()
    oldest_kept = (today - dt.timedelta(days=retention_days)).strftime("%Y-%m")
    archives = sorted((root / "archive").glob("*.jsonl.xz"))
    total = sum(p.stat().st_size for p in [*archives, *(root / "events").iterdir()])
    for path in archives:
        if path.name[:7] >= oldest_kept and total <= max_bytes:
            break
        LOG.info("expiring %s", path.name)
        total -= path.stat().st_size
        path.unlink()


def _replace(path: Path, data: bytes) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(data)
    temporary.chmod(0o600)
    os.replace(temporary, path)


# ---------------------------------------------------------------------------
# Collection and alerts
# ---------------------------------------------------------------------------


def read_journal(source: str, cursor: str | None) -> tuple[list[tuple[str, float]], str | None]:
    position = [f"--after-cursor={cursor}"] if cursor else [f"--since={FIRST_RUN_SINCE}"]
    command = ["journalctl", "--quiet", "--all", "--no-pager", "--output=json", *position, *SOURCES[source]]
    result = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=600)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"journalctl exited {result.returncode}")
    entries = []
    for line in result.stdout.splitlines():
        record = json.loads(line)
        cursor = record["__CURSOR"]
        message = record.get("MESSAGE") or ""
        if isinstance(message, list):  # journald returns non-UTF-8 messages as byte lists
            message = bytes(message).decode("utf-8", "replace")
        entries.append((message, int(record["__REALTIME_TIMESTAMP"]) / 1e6))
    return entries, cursor


def send(subject: str, body: str) -> bool:
    """Send on every configured channel; True when at least one delivered."""
    root = Path(os.environ.get("WH_ACCESS_SHOCK_RELAY_ROOT") or Path(__file__).resolve().parents[2] / "shock-relay")
    delivered = False
    for channel, relative in CHANNELS.items():
        prefix = f"WH_ACCESS_NOTIFY_{channel.upper()}"
        target = os.environ.get(f"{prefix}_TARGET", "").strip()
        if not target:
            LOG.warning("no %s_TARGET set; %s gets no alerts", prefix, channel)
            continue
        script = root / relative
        text = [subject, body] if channel == "gmail" else [f"{subject}\n{body}"]
        command = [sys.executable, str(script), target, *text]
        if config := os.environ.get(f"{prefix}_CONFIG"):
            command += ["--config", config]
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=60,
                env={**os.environ, "PYTHONPATH": str(script.parent)},
            )
        except (OSError, subprocess.SubprocessError) as exc:
            LOG.warning("%s alert failed: %s", channel, type(exc).__name__)
            continue
        if result.returncode == 0:
            delivered = True
        else:
            LOG.warning("%s alert failed with exit %s", channel, result.returncode)
    return delivered


def collect(root: Path, state: dict, *, alerting: bool, threshold: int) -> list[str]:
    cursors = state.setdefault("cursors", {})
    events: list[dict] = []
    alerts: list[str] = []
    advanced: dict[str, str] = {}
    broken = state.setdefault("broken", [])
    for source in SOURCES:
        try:
            entries, cursor = read_journal(source, cursors.get(source))
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            LOG.warning("cannot read %s: %s", source, exc)
            if alerting and source not in broken:
                broken.append(source)
                alerts.append(f"collector cannot read the {source} log")
            continue
        if source in broken:
            broken.remove(source)
        for message, when in entries:
            event = parse(source, message, when)
            if source != "wireguard" or wireguard_change(event, state.setdefault("wireguard", {})):
                events.append(event)
        if cursor:
            advanced[source] = cursor
    events.sort(key=lambda event: event["t"])
    append_events(root, events)  # before the cursors move: a failed write is read again next run
    cursors.update(advanced)
    alerts += detect(events, state, threshold=threshold, alerting=alerting)
    LOG.info("stored %d events, %d new alerts", len(events), len(alerts))
    history = state.setdefault("alerts", [])
    for line in alerts:
        LOG.warning("alert: %s", line)
        history.append({"t": time.time(), "text": line})
    del history[:-HISTORY_LIMIT]
    return alerts


def report(state: dict) -> str:
    rows = sorted(state.get("known", {}).items(), key=lambda item: item[1]["last"], reverse=True)
    lines = [f"{'last seen':<17}{'count':>7}  identity"]
    for key, seen in rows:
        last = dt.datetime.fromtimestamp(seen["last"]).strftime("%Y-%m-%d %H:%M")
        lines.append(f"{last:<17}{seen['count']:>7}  {key.replace('|', '  ')}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--log-level", default=os.environ.get("WIRING_HARNESS_LOG_LEVEL", "INFO"))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("collect", help="store new events and alert")
    commands.add_parser("baseline", help="store history and mark everything in it familiar, without alerting")
    commands.add_parser("maintain", help="compress, archive and expire")
    commands.add_parser("report", help="list familiar identities and when each was last seen")
    forget = commands.add_parser("forget", help="stop treating matching identities as familiar")
    forget.add_argument("text")
    args = parser.parse_args(argv)
    logging.basicConfig(level=args.log_level.upper(), format="%(levelname)s %(name)s: %(message)s")

    env = os.environ
    if args.command == "maintain":
        with locked_state():
            maintain(
                archive_dir(),
                dt.datetime.now(dt.UTC).date(),
                retention_days=int(env.get("WH_ACCESS_RETENTION_DAYS", 365)),
                max_bytes=int(float(env.get("WH_ACCESS_MAX_GB", 20)) * 1e9),
            )
        return 0
    with locked_state() as state:
        if args.command == "report":
            print(report(state))
        elif args.command == "forget":
            matches = [key for key in state.get("known", {}) if args.text in key]
            for key in matches:
                del state["known"][key]
                print(f"forgot {key}")
        else:
            baseline = args.command == "baseline"
            alerts = collect(
                archive_dir(),
                state,
                alerting=not baseline,
                threshold=int(env.get("WH_ACCESS_FAILURE_THRESHOLD", 5)),
            )
            if baseline:
                print(report(state))
                return 0
            # Alerts stay queued until a channel accepts them.
            pending = state.setdefault("pending", [])
            pending += alerts
            if pending:
                body = "\n".join(pending[:MAX_ALERT_LINES])
                if len(pending) > MAX_ALERT_LINES:
                    body += f"\n... and {len(pending) - MAX_ALERT_LINES} more"
                if send(f"access-watch: {len(pending)} alert(s)", body):
                    state["pending"] = []
    return 0


if __name__ == "__main__":
    sys.exit(main())
