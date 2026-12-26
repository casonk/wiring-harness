# Changelog

All notable changes to `wiring-harness` are documented here.

## Unreleased

### Added
- Access watch keeps its last 200 alerts and failures in the state file, for Clockwork's `/access` page.
- Access watch no longer treats plain-HTTP redirects as connections, or a missing server certificate as a refused login.
- Access watch logs the text of each alert it raises, not only the count.
- Access watch: every web, SSH, Samba and WireGuard connection is recorded, unfamiliar ones raise alerts, and logs
  are compressed, archived and expired. See `docs/access-watch.md`.

### Changed
- The PIN gate now refuses renewing a PIN with its current value by default; `WH_PIN_ALLOW_REUSE=yes` restores the old behaviour.
- CI: jobs are skipped when a change cannot affect them (rules in `ci.yml`).

- Make the PIN keypad, change and rotation pages follow the shared Clockwork theme. Gated sites expose only the
  published theme CSS and JavaScript before unlock; navigation data and global-theme writes remain protected.
- Keep active PIN-gated sessions open by renewing their signed cookie on authenticated requests; `pin_ttl_hours`
  is now an inactivity timeout, so long-running media playback is not interrupted at the original unlock time.

- Add a 5-digit master key to the PIN gate (`portfolio/pin/_master`). The keypad takes four digits and asks for a
  fifth only when they match the key's first four. Once the key exists, sites still on the placeholder `0000` open
  with it alone. Guesses are now judged one at a time. See `docs/pin-gate.md`.

- Make `pin_gate.py` importable and runnable on Windows: the state-file lock uses `msvcrt` where `fcntl` does not exist, and the
  state file defaults to `%LOCALAPPDATA%\wiring-harness\pin-gate.json` there.
- Fix the PIN gate failing every check as a system unit: its default `PATH` lacks `~/.local/bin`, so it could not run
  `auto-pass`. The unit template now sets `PATH`, `serve` logs an error at start-up when `auto-pass` is not found, and a
  test covers the template. The 503 body no longer says "locked: secrets unavailable" for every failure; it names the
  vault being locked, the command missing, a refused request, or a generic error. Add `--log-file` /
  `WIRING_HARNESS_LOG_FILE` (rotating, owner-only, default on for macOS and Windows) so diagnosis does not need `journalctl`.
- Add a TPM-sealed key so the PIN gate keeps checking PINs after a reboot with the auto-pass vault still locked.
  `scripts/seal_pin_key.sh` seals 32 random bytes to the TPM (systemd-creds, PCR 7); the gate, run as a system unit with
  `LoadCredentialEncrypted=`, keeps `HMAC(key, site|pin)` fingerprints and derives the cookie key from it, refreshing the
  fingerprints whenever the vault is reachable. Changing a PIN still needs the vault; without a key the gate behaves as
  before. See `docs/pin-gate.md`.
- Add PIN rotation: PINs expire 180 days after their last change (`WH_PIN_ROTATE_DAYS`). The last 30 days show a notice
  after unlocking and send one shock-relay alert; past the limit the old PIN only leads to the change page, existing
  sessions end, and a second alert is sent. Reusing the current PIN is allowed for now (`WH_PIN_ALLOW_REUSE`) and
  restarts the clock; weak PINs are still refused. `pin_gate.py status` shows ages.
- Fix the keypad refusing real submissions with "cross-origin request refused": the sites send
  `Referrer-Policy: no-referrer`, so browsers send `Origin: null` on same-origin form posts. The same-origin check now
  trusts `Sec-Fetch-Site` where present and treats a `null` Origin as same-origin; foreign sites are still refused.
- Move the PIN gate's default port from 8768 to 8781: 8768 is the tradility trader service's loopback port, so the gate
  could not start beside it. Regenerate the Caddyfile to pick up the new `forward_auth` target.
- Read and write the PIN gate's secrets in the `infra` vault instead of `master` (`WH_PIN_VAULT` still overrides), so the
  gate is never granted access to the vault that holds the other vaults' passwords.
- Add a Change PIN page (`/_pin/change`, linked from the keypad) to the PIN gate. It verifies the current PIN under
  the same lockouts, rejects weak or unchanged PINs, writes through auto-pass's scoped `set` operation, reads the value
  back, signs other devices out, and announces the change through shock-relay. Needs `writable_paths` in auto-pass's
  allowlist; see `docs/pin-gate.md`.
- Add an optional per-site PIN gate: `pin = true` in the registry sends a shared-Caddy site through
  `forward_auth` to `scripts/pin_gate.py`, which checks a 4-digit PIN kept in auto-pass (one entry per
  site, plus a signing key), enforces per-site and per-IP lockouts with doubling backoff, and reports new
  locks through shock-relay. See `docs/pin-gate.md`. Regenerate the Caddyfile to apply.
- Route `POST /_portfolio/global` on every proxied site (and in the `portfolio_chrome` snippet) to traction-control's local theme writer on `127.0.0.1:8767` (`WH_THEME_WRITER` overrides), ahead of the static `/_portfolio/*` files, so the top bar's "Everywhere" theme choice reaches the global theme. Regenerate the Caddyfile and reload Caddy for it to take effect.
- Define a `(portfolio_chrome)` Caddy snippet so a `repo-caddy` repository serves `/_portfolio/*` with one
  `import` line, and have provisioning fill the shared chrome directory without Clockwork: theme files via
  traction-control's `portfolio_sites.py publish` and a registry-only `nav.json`.

- Serve `/_portfolio/*` from a shared directory on every proxied site (default
  `/srv/portfolio-chrome`, `WH_CHROME_ROOT` to override) so services can load the portfolio
  top bar with one script tag; provisioning creates and labels the directory.

- Add the `Private :: Do Not Upload` classifier so PyPI rejects an upload of this
  distribution; the repository is not published as a package.

### Security

- Added an owner-only Air Apple-profile exporter for Mini and Pro with distinct
  client-only identities, password-free mobileconfigs, full source validation,
  explicit backed-up rotation, stable replacement UUIDs, and a validated
  clipboard-only passphrase helper that never writes the password to stdout.
  PKCS#12 private keys are matched to their leaves, the live multi-root Caddy
  trust bundle must contain the Air root exactly once, and explicit rotation
  can safely renew only selected expired or near-expiry leaves.
- Tolerate Finder's exact `.DS_Store` sidecar only at the owner-only Air profile
  root and delivery directory, while continuing to reject it from identity/PKI
  state and rejecting unsafe or unknown sidecars everywhere.
- The Air Snowbridge mTLS role now overwrites the File Browser proxy-auth
  identity header, with unit and two-role Podman regression coverage for
  attacker-supplied header replacement.
- Added an Air-native PKI bootstrap that creates owner-only CA, server, and
  local-client material through shell-free OpenSSL calls; validates key pairs,
  chains, EKUs, expiry, and the exact WireGuard IP SAN; refuses implicit
  overwrite; and retains a complete owner-only backup on explicit rotation.
- The Air client trust bundle can append an explicitly supplied legacy public
  Clockwork CA without requiring, copying, or printing its private key.
- Air live-smoke access logs are owner-only, size/count bounded, restricted to
  exact bounded probe markers on fixed health paths, and stripped of full URIs,
  request headers, TLS-client metadata, and response headers; renderer and
  readiness checks reject unsafe directories, current logs, and roll sets.
- Air trust-topology reporting now compares canonical CA subjects plus public
  keys, conservatively treating same-key reissued roots as shared authority.
- Removed explicit filesystem paths (`env_file`, `client_ca_path`) and personal
  device names from committed config files. Both are now kept in gitignored
  `services.local.toml` / `devices.local.toml`; committed example templates
  (`services.example.toml`, `devices.example.toml`) document the format.
- `setup_caddy.py` and `export_mtls_profile.py` now auto-merge the
  `*.local.toml` sibling file at load time, matching entries by `name`.

### Features

- Shared Caddy sites can serve a directory of files with `static_root` (and
  an optional `static_index`) instead of proxying to a backend, behind the
  same client-certificate check as other shared sites.
- Added a render-only macOS private edge that consumes the canonical local
  registry, binds IP-literal mTLS sites to one WireGuard `/32`, proxies only
  reviewed Clockwork/Snowbridge loopback ports, and emits an inert user
  LaunchAgent plus a machine-readable manifest.
- Covered Caddy's IP-literal client-auth behavior with an exact-IP
  `default_sni` plus a narrowly scoped SNI/Host equality exception, guarded by
  real Podman authenticated-round-trip and unauthenticated-client rejection
  regressions.
- The macOS edge now verifies that its exact `/32` belongs to the declared
  `utunN` interface and writes outputs with owner/ancestor validation plus
  same-directory atomic replacement.
- Added a read-only macOS Air checker for exact listener, certificate,
  LaunchAgent, backend, and trust-topology readiness plus nonce-correlated
  end-to-end checks driven by an independent RFC1918 WireGuard peer `/32`.
- Added `scripts/deploy_snowbridge_filebrowser_fork_image.sh` to manage
  Snowbridge File Browser fork deployments from `wiring-harness`, keeping host
  Caddy ownership in this repo.
- Added `--refresh-server` flag to `setup-mtls.sh` for refreshing the server
  cert SANs without regenerating the CA.
- `setup_caddy.py --provision` now manages the `# wiring-harness` block in
  `/etc/hosts` to keep `.internal` entries in sync with `services.toml`.
- Registered `tachometer` dashboard at `tachometer.internal:5100`.
- Registered `intake` reports at `receipts.intake.internal:5200`.
- Idempotent provisioning: `setup_caddy.py` skips cert copy if unchanged;
  desktop cert installs automatically restart affected browsers.

### Fixes

- Replaced fragile grep-based SAN extraction in `setup-mtls.sh` with Python
  `tomllib` parsing; initialised Chrome NSS db if absent before first browser
  launch.
- Fixed `pkill` browser matching to use `-f` (full command line) instead of
  `-x` so names longer than 15 characters (e.g. `chromium-browser`) match.
- Fixed `setup-mtls.sh` to use `tomllib.load()` (binary mode) instead of
  `loads(bytes)`.
- `export_mtls_profile.py` now purges legacy `Clockwork CA` and
  `clockwork-client` NSS nicknames on every desktop cert install.

### Initial release

- Initialized `wiring-harness` as the shared Caddy, mTLS, and DNS
  infrastructure repo for the portfolio.
- Migrated mTLS cert generation, Caddy provisioning, and DNS setup out of
  `clockwork` and `snowbridge` into this repo.
- Added `services.toml` as the service registry driving Caddyfile generation,
  server cert SANs, and per-service client CA configuration.
- Added `devices.toml` as the device registry for per-device cert issuance and
  delivery.
- Implemented `scripts/setup-mtls.sh`, `scripts/export_mtls_profile.py`, and
  `scripts/setup_caddy.py`.
- Added traction-control standard baseline: LICENSE, CONTRIBUTING,
  CODE_OF_CONDUCT, SECURITY, CI workflow, pre-commit config, GitHub
  issue/PR templates.
