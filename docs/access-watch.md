# Access watch

Records every connection to this host and alerts on unfamiliar ones.

| Source | What is recorded | How it gets to the journal |
|---|---|---|
| Web | Each request: client certificate name and fingerprint, address, host, path, status. No headers or query strings, in access and error lines alike. | The `portfolio_access_log` snippet in the generated Caddyfile |
| Refused certificates | Address and reason | Caddy `http.stdlib` at debug level |
| SSH | Every sshd message | Already there |
| Samba | Every authentication | `auth_json_audit` |
| WireGuard | Handshake and endpoint changes per peer | A system timer running `wg show` |
| PIN gate | Its own log | Already there |

## Alerts

A web connection counts only when it carries a client certificate, and a refusal only when the client's certificate
is missing or rejected. Plain-HTTP redirects and requests for names the server has no certificate for are only logged.

Sent through shock-relay on Signal, Telegram and Gmail:

- a successful connection from an identity and address not seen before (WireGuard: a new peer only, since peers roam);
- a client certificate from an unknown signer;
- repeated failures from one address within ten minutes (default 5), at most once a day per address;
- a log the collector can no longer read.

Private addresses are remembered exactly; public ones by /24 (IPv6 /64). A new identity alerts once and is then
familiar. If you do not recognise it, revoke it and run `access_watch.py forget <text>`.

Each alert's text is also logged, so a message can be checked afterwards:
`journalctl --user -u wiring-harness-access-watch.service -g alert:`.

The state file also keeps the last 200 alerts and failures, which Clockwork's `/access` page shows.

## Install

```bash
WH_ACCESS_ARCHIVE_DIR=<directory on a hard disk> /usr/bin/bash <repo>/scripts/install_access_watch.sh --dry-run
```

Then run it again without `--dry-run`. The first run copies the alert recipients from tire-rotation into the
owner-only `~/.config/wiring-harness/access-watch.env`, and records the last 30 days as familiar. Read that list:
anything already intruding would be in it.

Repo-owned Caddy drop-ins are logged only if their site block has `import portfolio_access_log`.

## Retention

Files are under `WH_ACCESS_ARCHIVE_DIR`, owner-only, and refused on flash storage.

| Age | Form |
|---|---|
| Under 2 days | `events/YYYY-MM-DD.jsonl` |
| 2 to 30 days | `events/YYYY-MM-DD.jsonl.xz` |
| Over 30 days | `archive/YYYY-MM.jsonl.xz` |
| Over `WH_ACCESS_RETENTION_DAYS` (365), or over `WH_ACCESS_MAX_GB` (20) | Oldest months deleted |

Read old events with `xzcat`. `access_watch.py report` lists familiar identities and when each was last seen.

## Limits

- Anyone with root on this host can erase or forge the records; only alerts already sent are out of reach.
- A refused certificate over HTTP/3 may not be logged; over HTTP/2 and 1.1 it is.
- Not covered: services reached without Caddy (mining proxy, torrent port, remote desktop) and local console logins.
