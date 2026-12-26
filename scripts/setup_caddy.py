#!/usr/bin/env python3
"""Install the combined Caddyfile for wiring-harness-managed registry entries.

`services.toml` is the private site registry for the host. Only entries whose
`ingress` is `wiring-harness-caddy` become shared-Caddy mTLS sites here. Other
entries still participate in the generated private-site inventory and can be
consumed by sibling repos such as `pit-box`.

Typical usage:
    sudo python3 scripts/setup_caddy.py --provision

This will:
  1. Copy TLS certs to /etc/caddy/certs/wiring-harness/
  2. Write /etc/caddy/Caddyfile
  3. caddy validate
  4. systemctl restart caddy
  5. loginctl enable-linger <invoking user>

Options:
    --provision          Full install: copy certs, write Caddyfile, restart Caddy,
                         enable lingering (needs root)
    --services PATH      Path to services.toml (default: ../services.toml)
    --certs-dir DIR      User cert directory (default: ~/.config/wiring-harness/certs)
    --output PATH        Also write a reference Caddyfile copy
                         (default: config/caddy/Caddyfile.combined.local)
    --inventory-output   Also write the merged private-site inventory report
                         (default: config/private-sites.inventory.local.md)
    --validate           Run caddy validate without installing
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

from site_registry import (
    caddy_managed_sites,
    dns_sites,
    load_sites,
    render_inventory_markdown,
    validate_pin,
)

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent

DEFAULT_SERVICES_TOML = REPO_ROOT / "services.toml"
DEFAULT_USER_CERTS_DIR = Path.home() / ".config" / "wiring-harness" / "certs"
DEFAULT_SYSTEM_CERTS_DIR = Path("/etc/caddy/certs/wiring-harness")
# Shared directory every proxied site serves at /_portfolio/: the portfolio top bar script
# and its navigation file, written by Clockwork. Override with WH_CHROME_ROOT.
DEFAULT_CHROME_ROOT = Path(os.environ.get("WH_CHROME_ROOT", "/srv/portfolio-chrome"))
CHROME_PREFIX = "/_portfolio"
# The global theme write (POST /_portfolio/global) goes to traction-control's local theme writer
# (scripts/portfolio_theme_writer.py), which binds 127.0.0.1 only. Override with WH_THEME_WRITER.
THEME_WRITER = os.environ.get("WH_THEME_WRITER", "127.0.0.1:8767")
# A repository that keeps its own Caddy drop-in (ingress = "repo-caddy") serves the same shared
# directory with one line in its site block: `import portfolio_chrome /srv/portfolio-chrome`.
CHROME_SNIPPET = (
    "(portfolio_chrome) {\n"
    f"\thandle {CHROME_PREFIX}/global {{\n"
    f"\t\treverse_proxy {THEME_WRITER}\n"
    "\t}\n"
    f"\thandle_path {CHROME_PREFIX}/* {{\n"
    "\t\troot * {args[0]}\n"
    "\t\theader Cache-Control no-cache\n"
    "\t\tfile_server\n"
    "\t}\n"
    "}"
)
# Every site logs each request to the journal for scripts/access_watch.py. Headers and query strings are
# dropped: they carry tokens. A repo-owned drop-in joins in with `import portfolio_access_log`.
LOG_FILTER = (
    "\t\tformat filter {\n"
    "\t\t\twrap json\n"
    "\t\t\tfields {\n"
    '\t\t\t\trequest>uri regexp "\\?.*" ""\n'
    "\t\t\t\trequest>headers delete\n"
    "\t\t\t\tresp_headers delete\n"
    "\t\t\t}\n"
    "\t\t}\n"
)
ACCESS_LOG_SNIPPET = (
    "(portfolio_access_log) {\n"
    "\tlog {\n"
    "\t\toutput stderr\n"
    + LOG_FILTER
    + "\t}\n"
    "\tlog_append client_fingerprint {http.request.tls.client.fingerprint}\n"
    "}"
)
# Proxy errors log the whole request through the default logger, so it needs the same filter.
DEFAULT_LOG = "\tlog default {\n" + LOG_FILTER + "\t}\n"
# A refused client certificate never becomes a request; Go reports it only at debug level.
HANDSHAKE_LOG = "\tlog handshake {\n\t\tlevel DEBUG\n\t\tinclude http.stdlib\n\t}\n"
# Sites with `pin = true` ask the PIN gate (scripts/pin_gate.py, loopback only) before serving.
PIN_GATE = os.environ.get("WH_PIN_GATE", "127.0.0.1:8781")
TRACTION_CONTROL_SITES = REPO_ROOT.parent / "traction-control" / "scripts" / "portfolio_sites.py"
DEFAULT_OUTPUT = REPO_ROOT / "config" / "caddy" / "Caddyfile.combined.local"
DEFAULT_INVENTORY_OUTPUT = REPO_ROOT / "config" / "private-sites.inventory.local.md"
SYSTEM_CADDYFILE = Path("/etc/caddy/Caddyfile")
HOSTS_FILE = Path("/etc/hosts")
DROPIN_IMPORT = "import /etc/caddy/Caddyfile.d/*.caddy"
HOSTS_MARKER_BEGIN = "# wiring-harness BEGIN"
HOSTS_MARKER_END = "# wiring-harness END"
SAFE_UNIX_SOCKET = re.compile(r"/[A-Za-z0-9._@+/-]+\Z")
SAFE_INDEX_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")


def _run(cmd: list[str], timeout: int = 30) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()
    except FileNotFoundError:
        return 127, f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "timed out"


def _invoking_user() -> str | None:
    return os.environ.get("SUDO_USER")


def _invoking_user_home() -> Path:
    sudo_user = _invoking_user()
    if sudo_user:
        with contextlib.suppress(KeyError):
            return Path(pwd.getpwnam(sudo_user).pw_dir)
    return Path.home()


def _invoking_uid() -> int | None:
    sudo_user = _invoking_user()
    if sudo_user:
        with contextlib.suppress(KeyError):
            return pwd.getpwnam(sudo_user).pw_uid
    return None


def _caddy_gid() -> int | None:
    try:
        import grp
        return grp.getgrnam("caddy").gr_gid
    except (KeyError, ImportError):
        return None


def _update_hosts(hostnames: list[str]) -> None:
    """Maintain a wiring-harness managed block in /etc/hosts."""
    text = HOSTS_FILE.read_text()
    lines = text.splitlines(keepends=True)

    # Strip any existing managed block
    out: list[str] = []
    inside = False
    for line in lines:
        stripped = line.rstrip("\n")
        if stripped == HOSTS_MARKER_BEGIN:
            inside = True
            continue
        if stripped == HOSTS_MARKER_END:
            inside = False
            continue
        if not inside:
            out.append(line)

    # Ensure file ends with a newline before appending
    if out and not out[-1].endswith("\n"):
        out[-1] += "\n"

    # Append new managed block
    block: list[str] = [HOSTS_MARKER_BEGIN + "\n"]
    for h in hostnames:
        block.append(f"127.0.0.1 {h}\n")
    block.append(HOSTS_MARKER_END + "\n")

    HOSTS_FILE.write_text("".join(out + block))


def _parse_env_file(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    try:
        text = path.read_text()
    except PermissionError:
        rc, out = _run(["sudo", "cat", str(path)])
        text = out if rc == 0 else ""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip().split("#")[0].strip().strip('"').strip("'")
        if key.strip():
            env[key.strip()] = value
    return env


def _resolve_port(svc: dict, home: Path) -> int:
    if "port" in svc:
        return int(svc["port"])
    env_file_raw = svc.get("env_file")
    port_env_key = svc.get("port_env_key")
    port_default = int(svc.get("port_default", 8080))
    if env_file_raw and port_env_key:
        env_path = Path(env_file_raw.replace("~", str(home))).expanduser()
        if not env_path.is_absolute():
            env_path = (home / env_file_raw).resolve()
        if env_path.exists():
            env = _parse_env_file(env_path)
            with contextlib.suppress(ValueError, KeyError):
                return int(env[port_env_key])
    return port_default


def _resolve_client_ca(svc: dict, system_certs_dir: Path) -> Path:
    if "client_ca_path" in svc:
        return Path(svc["client_ca_path"])
    return system_certs_dir / "ca.crt"


def _resolve_static_root(svc: dict) -> str | None:
    """Return a validated directory for a file-served site, or None for a proxy."""
    root_raw = svc.get("static_root")
    if root_raw is None:
        return None
    upstream_fields = {"port", "port_env_key", "port_default", "env_file", "unix_socket", "proxy_headers"}
    if any(field in svc for field in upstream_fields):
        raise ValueError(f"{svc['name']}: static_root cannot be combined with upstream fields")
    if not isinstance(root_raw, str):
        raise ValueError(f"{svc['name']}: static_root must be a string")
    if SAFE_UNIX_SOCKET.fullmatch(root_raw) is None:
        raise ValueError(f"{svc['name']}: static_root contains unsupported Caddy characters")
    root_path = PurePosixPath(root_raw)
    if ".." in root_path.parts or root_raw == "/" or str(root_path) != root_raw:
        raise ValueError(f"{svc['name']}: static_root must be an absolute canonical path")
    return root_raw


def _resolve_static_index(svc: dict) -> str:
    index = svc.get("static_index", "index.html")
    if not isinstance(index, str) or SAFE_INDEX_FILE.fullmatch(index) is None:
        raise ValueError(f"{svc['name']}: static_index must be a plain file name")
    return index


def _resolve_proxy_target(svc: dict, home: Path) -> str:
    """Return one validated TCP or Unix-socket Caddy upstream target."""
    socket_raw = svc.get("unix_socket")
    port_fields = {"port", "port_env_key", "port_default", "env_file"}
    if socket_raw is None:
        return f"127.0.0.1:{_resolve_port(svc, home)}"
    if any(field in svc for field in port_fields):
        raise ValueError(f"{svc['name']}: unix_socket cannot be combined with port fields")
    if not isinstance(socket_raw, str):
        raise ValueError(f"{svc['name']}: unix_socket must be a string")
    if any(character.isspace() or ord(character) < 0x20 for character in socket_raw):
        raise ValueError(f"{svc['name']}: unix_socket cannot contain whitespace or controls")
    if SAFE_UNIX_SOCKET.fullmatch(socket_raw) is None:
        raise ValueError(f"{svc['name']}: unix_socket contains unsupported Caddy characters")
    socket_path = PurePosixPath(socket_raw)
    if not socket_path.is_absolute() or ".." in socket_path.parts or socket_raw == "/":
        raise ValueError(f"{svc['name']}: unix_socket must be an absolute canonical path")
    if str(socket_path) != socket_raw:
        raise ValueError(f"{svc['name']}: unix_socket must be an absolute canonical path")
    return f"unix/{socket_raw}"


# ---------------------------------------------------------------------------
# Caddyfile generation
# ---------------------------------------------------------------------------


def _site_block(
    hostname: str,
    cert: str,
    key: str,
    client_ca: str,
    proxy_target: str | None,
    proxy_headers: dict[str, str],
    static_root: str | None = None,
    static_index: str = "index.html",
    chrome_root: str | None = None,
    pin_site: str | None = None,
) -> str:
    header_lines = "\n".join(
        f"\t\theader_up {k} {v}" for k, v in proxy_headers.items()
    )
    proxy_extra = f" {{\n{header_lines}\n\t}}" if header_lines else ""
    if static_root is not None:
        handler = (
            f"\troot * {static_root}\n"
            f"\tfile_server browse {{\n"
            f"\t\tindex {static_index}\n"
            f"\t}}\n"
        )
    elif chrome_root is not None:
        handler = (
            f"\thandle {CHROME_PREFIX}/global {{\n"
            f"\t\treverse_proxy {THEME_WRITER}\n"
            f"\t}}\n"
            f"\thandle_path {CHROME_PREFIX}/* {{\n"
            f"\t\troot * {chrome_root}\n"
            f"\t\theader Cache-Control no-cache\n"
            f"\t\tfile_server\n"
            f"\t}}\n"
            f"\thandle {{\n"
            f"\t\treverse_proxy {proxy_target}{proxy_extra}\n"
            f"\t}}\n"
        )
    else:
        handler = f"\treverse_proxy {proxy_target}{proxy_extra}\n"
    if pin_site is not None:
        # The unlock pages and the check share one upstream; the site name is set here, never taken
        # from the client, so a request cannot ask about a site other than the one it reached.
        theme_assets = ""
        if chrome_root is not None:
            theme_assets = (
                f"\t@pin_theme_assets path {CHROME_PREFIX}/theme.css {CHROME_PREFIX}/theme.js\n"
                "\thandle @pin_theme_assets {\n"
                f"\t\turi strip_prefix {CHROME_PREFIX}\n"
                f"\t\troot * {chrome_root}\n"
                "\t\theader Cache-Control no-cache\n"
                "\t\tfile_server\n"
                "\t}\n"
            )
        routed = "".join(f"\t\t{line}\n" for line in handler.splitlines())
        handler = (
            theme_assets
            + "\thandle /_pin/* {\n"
            f"\t\treverse_proxy {PIN_GATE} {{\n"
            f"\t\t\theader_up X-Pin-Site {pin_site}\n"
            "\t\t}\n"
            "\t}\n"
            "\thandle {\n"
            "\t\troute {\n"
            f"\t\t\tforward_auth {PIN_GATE} {{\n"
            "\t\t\t\turi /_pin/verify\n"
            f"\t\t\t\theader_up X-Pin-Site {pin_site}\n"
            "\t\t\t\tcopy_headers Set-Cookie>X-Pin-Set-Cookie\n"
            "\t\t\t}\n"
            "\t\t\theader +Set-Cookie {http.request.header.X-Pin-Set-Cookie}\n"
            + routed
            + "\t\t}\n"
            + "\t}\n"
        )
    return (
        f"https://{hostname} {{\n"
        f"\ttls {cert} {key} {{\n"
        f"\t\tclient_auth {{\n"
        f"\t\t\tmode require_and_verify\n"
        f"\t\t\ttrust_pool file {client_ca}\n"
        f"\t\t}}\n"
        f"\t}}\n"
        f"\n"
        f"\tencode zstd gzip\n"
        f"\timport portfolio_access_log\n"
        + handler
        + "\n"
        f"\theader {{\n"
        f'\t\tX-Content-Type-Options "nosniff"\n'
        f'\t\tX-Frame-Options "SAMEORIGIN"\n'
        f'\t\tReferrer-Policy "no-referrer"\n'
        f"\t}}\n"
        f"}}"
    )


def _resolve_chrome_root(chrome_root: Path | str | None) -> str | None:
    """A canonical absolute directory safe to write into a Caddyfile, or None to disable."""
    if chrome_root is None:
        return None
    raw = str(chrome_root)
    path = PurePosixPath(raw)
    if (
        not path.is_absolute()
        or ".." in path.parts
        or str(path) != raw
        or raw == "/"
        or SAFE_UNIX_SOCKET.fullmatch(raw) is None
    ):
        raise ValueError(f"chrome root must be an absolute canonical path: {raw!r}")
    return raw


def generate_caddyfile(
    services: list[dict],
    system_certs_dir: Path,
    home: Path,
    chrome_root: Path | str | None = DEFAULT_CHROME_ROOT,
) -> str:
    chrome = _resolve_chrome_root(chrome_root)
    cert = str(system_certs_dir / "server.crt")
    key = str(system_certs_dir / "server.key")

    blocks: list[str] = []
    for svc in services:
        validate_pin(svc)
        hostname = svc["hostname"]
        static_root = _resolve_static_root(svc)
        proxy_target = None if static_root else _resolve_proxy_target(svc, home)
        client_ca = str(_resolve_client_ca(svc, system_certs_dir))
        proxy_headers = dict(svc.get("proxy_headers") or {})
        blocks.append(
            f"# {svc['name']} — {hostname}\n"
            + _site_block(
                hostname,
                cert,
                key,
                client_ca,
                proxy_target,
                proxy_headers,
                static_root=static_root,
                static_index=_resolve_static_index(svc) if static_root else "index.html",
                chrome_root=chrome,
                pin_site=svc["name"] if svc.get("pin") else None,
            )
        )

    return (
        "{\n"
        "\temail admin@example.com\n"
        + DEFAULT_LOG
        + HANDSHAKE_LOG
        + "}\n"
        "\n"
        "# Snippet for repo-owned drop-ins: import portfolio_chrome <directory>\n"
        f"{CHROME_SNIPPET}\n"
        "\n"
        f"{ACCESS_LOG_SNIPPET}\n"
        "\n"
        "# Preserve repo-owned Caddy drop-ins for services that manage their own host blocks.\n"
        f"{DROPIN_IMPORT}\n"
        "\n"
        "# Combined Caddyfile — generated by wiring-harness/scripts/setup_caddy.py\n\n"
        + "\n\n".join(blocks)
        + "\n"
    )


# ---------------------------------------------------------------------------
# Provision
# ---------------------------------------------------------------------------


def _write_inventory_report(sites: list[dict], services_path: Path, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_inventory_markdown(sites, services_path))
    print(f"  wrote inventory report: {output_path}")


def _ensure_chrome_dir(path: Path, uid: int | None, gid: int | None) -> None:
    """Create the shared chrome directory: writable by the invoking user, readable by Caddy."""
    path.mkdir(parents=True, exist_ok=True)
    os.chown(path, uid if uid is not None else 0, gid if gid is not None else 0)
    os.chmod(path, 0o2775)
    rc, _ = _run(["semanage", "fcontext", "-a", "-t", "httpd_sys_content_t", f"{path}(/.*)?"])
    rc_r, out_r = _run(["restorecon", "-R", str(path)])
    if rc_r not in (0, 127):
        _run(["chcon", "-R", "-t", "httpd_sys_content_t", str(path)])
    print(f"  chrome directory: {path} (semanage {'ok' if rc == 0 else 'skipped'})")


def fallback_nav(sites: list[dict]) -> dict:
    """A registry-only navigation for machines without Clockwork: just the Services menu."""
    menu = [
        {
            "label": str(site.get("description") or site["name"]),
            "icon": str(site.get("icon") or "🔗"),
            "url": f"https://{site['hostname']}/",
            "service": True,
        }
        for site in sites
        if site.get("hostname") and site.get("access_mode") == "shared-mtls"
    ]
    return {
        "version": 1,
        "items": [{"label": "Services", "icon": "🧰", "align": "right", "menu": menu}] if menu else [],
    }


def _publish_chrome_files(path: Path, sites: list[dict], uid: int | None, gid: int | None) -> None:
    """Fill the chrome directory without Clockwork: theme files from traction-control (run as the
    invoking user, so the files stay theirs to replace) and a registry-only navigation if none
    exists yet. Clockwork overwrites both when it runs."""
    if TRACTION_CONTROL_SITES.is_file() and uid is not None:
        result = subprocess.run(
            [sys.executable, str(TRACTION_CONTROL_SITES), "publish", "--apply", "--no-store", "--dir", str(path)],
            capture_output=True,
            text=True,
            user=uid,
            group=gid,
        )
        state = "ok" if result.returncode == 0 else f"skipped ({result.stderr.strip()[:80]})"
        print(f"  theme files from traction-control: {state}")
    else:
        print("  theme files: traction-control not found next to this repository; Clockwork publishes them")
    nav = path / "nav.json"
    if not nav.exists():
        nav.write_text(json.dumps(fallback_nav(sites), indent=2) + "\n", encoding="utf-8")
        os.chmod(nav, 0o644)
        if uid is not None:
            os.chown(nav, uid, gid if gid is not None else -1)
        print("  wrote a registry-only nav.json (Clockwork replaces it)")


def provision(*, sites: list[dict], services_path: Path, user_certs_dir: Path, inventory_output: Path) -> int:
    if os.geteuid() != 0:
        print("error: --provision must be run with sudo", file=sys.stderr)
        return 1

    services = caddy_managed_sites(sites)
    home = _invoking_user_home()
    caddy_gid = _caddy_gid()

    # ── 1. Create system certs directory ──────────────────────────────────────
    DEFAULT_SYSTEM_CERTS_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(DEFAULT_SYSTEM_CERTS_DIR, 0o750)
    if caddy_gid:
        os.chown(DEFAULT_SYSTEM_CERTS_DIR, 0, caddy_gid)

    # ── 2. Copy shared server cert and CA ──────────────────────────────────────
    for name, mode in [("server.crt", 0o644), ("server.key", 0o640), ("ca.crt", 0o644)]:
        src = user_certs_dir / name
        if not src.exists():
            print(f"error: cert not found: {src}", file=sys.stderr)
            print("  Run: bash scripts/setup-mtls.sh", file=sys.stderr)
            return 1
        dst = DEFAULT_SYSTEM_CERTS_DIR / name
        shutil.copy2(src, dst)
        os.chmod(dst, mode)
        if caddy_gid:
            os.chown(dst, 0, caddy_gid)
        print(f"  copied {name} → {dst}")

    # ── 3. Copy per-service client CAs ────────────────────────────────────────
    for svc in services:
        ca_path_raw = svc.get("client_ca_path")
        if not ca_path_raw:
            continue  # uses shared CA, already copied above
        ca_src = Path(ca_path_raw)
        if not ca_src.exists():
            print(f"warning: client CA not found for {svc['name']}: {ca_src}", file=sys.stderr)
            print(f"  {svc['name']} mTLS client auth will not work until the CA is present.", file=sys.stderr)
            continue
        dst_name = f"{svc['name']}-client-ca.crt"
        dst = DEFAULT_SYSTEM_CERTS_DIR / dst_name
        shutil.copy2(ca_src, dst)
        os.chmod(dst, 0o644)
        if caddy_gid:
            os.chown(dst, 0, caddy_gid)
        # Update the svc dict so generate_caddyfile sees the system path
        svc["client_ca_path"] = str(dst)
        print(f"  copied {svc['name']} client CA → {dst}")

    # ── 4. SELinux contexts ───────────────────────────────────────────────────
    rc_se, out_se = _run(["restorecon", "-Rv", str(DEFAULT_SYSTEM_CERTS_DIR)])
    if rc_se == 0:
        for cert_file in DEFAULT_SYSTEM_CERTS_DIR.iterdir():
            _run(["chcon", "-t", "httpd_config_t", str(cert_file)])
        print("  restorecon: ok")
    elif rc_se != 127:
        print(f"warning: restorecon failed: {out_se}", file=sys.stderr)

    # ── 4b. Shared directory served at /_portfolio/ on every proxied site ─────────
    _ensure_chrome_dir(DEFAULT_CHROME_ROOT, _invoking_uid(), caddy_gid)
    _publish_chrome_files(DEFAULT_CHROME_ROOT, sites, _invoking_uid(), caddy_gid)

    # ── 5. Update /etc/hosts managed block ───────────────────────────────────
    hostnames = [site["hostname"] for site in dns_sites(sites)]
    _update_hosts(hostnames)
    print(f"  updated {HOSTS_FILE} ({len(hostnames)} entries)")

    # ── 6. Generate and write /etc/caddy/Caddyfile ────────────────────────────
    content = generate_caddyfile(services, DEFAULT_SYSTEM_CERTS_DIR, home)
    SYSTEM_CADDYFILE.write_text(content)
    print(f"  wrote {SYSTEM_CADDYFILE}")

    DEFAULT_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    DEFAULT_OUTPUT.write_text(content)
    print(f"  wrote reference copy: {DEFAULT_OUTPUT}")
    _write_inventory_report(sites, services_path, inventory_output)

    # ── 7. Validate ───────────────────────────────────────────────────────────
    rc, out = _run(["caddy", "validate", "--config", str(SYSTEM_CADDYFILE)])
    if rc != 0:
        print(f"error: caddy validate failed:\n{out}", file=sys.stderr)
        return 1
    print("  caddy validate: ok")

    # ── 8. Restart Caddy ──────────────────────────────────────────────────────
    rc, out = _run(["systemctl", "restart", "caddy"], timeout=120)
    if rc != 0:
        print(f"error: systemctl restart caddy failed:\n{out}", file=sys.stderr)
        return 1
    print("  systemctl restart caddy: ok")

    # ── 9. Enable user lingering ──────────────────────────────────────────────
    sudo_user = _invoking_user()
    if sudo_user:
        rc_l, out_l = _run(["loginctl", "enable-linger", sudo_user])
        if rc_l == 0:
            print(f"  loginctl enable-linger {sudo_user}: ok")
        else:
            print(f"warning: loginctl enable-linger failed: {out_l}", file=sys.stderr)
    else:
        print("info: SUDO_USER not set — skipping linger (run: loginctl enable-linger $USER)")

    print()
    for svc in services:
        target = _resolve_static_root(svc) or _resolve_proxy_target(svc, home)
        print(f"  https://{svc['hostname']}  → {target}")
    return 0


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Install the combined Caddyfile from the wiring-harness site registry.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("--provision", action="store_true",
                   help="Copy certs, write Caddyfile, restart Caddy, enable linger (needs root)")
    p.add_argument("--services", metavar="PATH", default=str(DEFAULT_SERVICES_TOML),
                   help=f"Path to services.toml (default: {DEFAULT_SERVICES_TOML})")
    home = _invoking_user_home()
    default_certs = home / ".config" / "wiring-harness" / "certs"
    p.add_argument("--certs-dir", metavar="DIR", default=str(default_certs),
                   help="User cert directory (default: ~/.config/wiring-harness/certs)")
    p.add_argument("--output", metavar="PATH", default=str(DEFAULT_OUTPUT),
                   help=f"Reference Caddyfile output (default: {DEFAULT_OUTPUT})")
    p.add_argument("--inventory-output", metavar="PATH", default=str(DEFAULT_INVENTORY_OUTPUT),
                   help=f"Inventory report output (default: {DEFAULT_INVENTORY_OUTPUT})")
    p.add_argument("--validate", action="store_true",
                   help="Run caddy validate without installing")
    args = p.parse_args(argv)

    services_path = Path(args.services)
    if not services_path.exists():
        print(f"error: services.toml not found: {services_path}", file=sys.stderr)
        return 1

    all_sites = load_sites(services_path)
    caddy_sites = caddy_managed_sites(all_sites)
    certs_dir = Path(args.certs_dir).expanduser()
    inventory_output = Path(args.inventory_output).expanduser()

    if args.provision:
        return provision(
            sites=all_sites,
            services_path=services_path,
            user_certs_dir=certs_dir,
            inventory_output=inventory_output,
        )

    # Reference Caddyfile only (no install)
    certs_ref = DEFAULT_SYSTEM_CERTS_DIR if DEFAULT_SYSTEM_CERTS_DIR.exists() else certs_dir
    content = generate_caddyfile(caddy_sites, certs_ref, home)

    output_path = Path(args.output).expanduser()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content)
    print(f"wrote: {output_path}")
    _write_inventory_report(all_sites, services_path, inventory_output)

    if args.validate:
        rc, out = _run(["caddy", "validate", "--config", str(output_path)])
        if rc != 0:
            print(f"caddy validate failed:\n{out}", file=sys.stderr)
            return 1
        print("caddy validate: ok")

    print()
    print("To install system-wide (needs root):")
    print("  sudo python3 scripts/setup_caddy.py --provision")
    return 0


if __name__ == "__main__":
    sys.exit(main())
