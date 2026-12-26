# BACKLOG.md

Portfolio backlog for this repository. Pending items are candidates for execution —
manually or via crew-chief. Entries sourced from archility audit are tagged
`[archility:YYYY-MM-DD]`; manual entries use `[manual:YYYY-MM-DD]`.

The archility twice-weekly job populates this file automatically via `archility audit --write-backlog`.
To execute a backlog item with crew-chief: `crew-chief agent "Work on item: <item text>"`.
Mark items `[x]` when complete and move them to Done.

## Pending

- [ ] [manual:2026-11-20] **Move the PIN gate to the sealed-key system unit** — owner steps (need `sudo`):
  use Auto Pass's coordinated `scripts/install_tpm_browser_unlock.sh` so the gate and browser-unlock backend move
  together, with rollback on a failed cutover. Run `--dry-run` first, then reboot once to prove sites still take their
  PIN and the Auto Pass `/daemon` page opens with auto-pass locked. Done when that reboot test passes. See
  `docs/pin-gate.md` ("Surviving a reboot"). **Requires human:** run the TPM install script with `sudo`, then reboot and check that sites take their PIN and `/daemon` opens.
- [ ] [manual:2026-11-20] **Enforce no-reuse for PINs** — refusing the current PIN is now the default
  (`WH_PIN_ALLOW_REUSE=yes` overrides it). Remaining: decide whether to also refuse older PINs (needs a salted-hash
  history in the gate's state file). **Requires human:** decide on PIN history, and restart the live gate to apply the new default.

- [ ] [manual:2026-10-15] **Ask GitHub Support to purge pre-rewrite commits** — this
  repository's published history was rewritten (most recently on 2026-10-15,
  to remove per-commit AI attribution trailers). GitHub keeps serving the old
  commits to anyone with a hash, and through the read-only `refs/pull/*` refs
  of earlier pull requests, until Support garbage-collects them. The request
  is filed once for the whole portfolio from traction-control's backlog; mark
  this done when an old hash returns 404 here. Never push an old clone's
  history back. **Requires human:** file the GitHub Support request and confirm an old hash returns 404.

- [ ] [manual:2026-12-26] **Access watch: private review page** — show last seen per identity (today:
  `access_watch.py report`), and cover the paths it does not yet (mining proxy, torrent port, remote desktop).

## In Progress

## Done

- [x] [manual:2026-12-23] **Run CI jobs only when relevant files change.** Jobs are skipped when a change cannot affect them (rules in `ci.yml`).
- [x] [manual:2026-11-30] **Add per-page PINs beside the master key** — every PIN site was given its own random
  4-digit PIN in the vault (distinct, not weak, none equal to the master key's first four). See `docs/pin-gate.md`.
