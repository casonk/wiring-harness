from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
SPEC = importlib.util.spec_from_file_location("setup_caddy", SCRIPTS_DIR / "setup_caddy.py")
assert SPEC is not None and SPEC.loader is not None
setup_caddy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(setup_caddy)


class CaddyUpstreamTests(unittest.TestCase):
    def test_unix_socket_renders_caddy_native_target(self) -> None:
        content = setup_caddy.generate_caddyfile(
            [
                {
                    "name": "nordility",
                    "hostname": "nordility.clockwork.internal",
                    "unix_socket": "/run/nordility/web.sock",
                }
            ],
            Path("/etc/caddy/certs/wiring-harness"),
            Path("/home/operator"),
        )

        self.assertIn("reverse_proxy unix//run/nordility/web.sock", content)
        self.assertNotIn("reverse_proxy 127.0.0.1:8080", content)  # the writer route is the only 127.0.0.1

    def test_unix_socket_and_port_fields_are_mutually_exclusive(self) -> None:
        with self.assertRaisesRegex(ValueError, "cannot be combined with port fields"):
            setup_caddy.generate_caddyfile(
                [
                    {
                        "name": "mixed",
                        "hostname": "mixed.internal",
                        "unix_socket": "/run/mixed.sock",
                        "port": 5300,
                    }
                ],
                Path("/certs"),
                Path("/home/operator"),
            )

    def test_unix_socket_must_be_canonical_and_injection_safe(self) -> None:
        invalid_paths = (
            "run/nordility/web.sock",
            "/run/nordility/../other.sock",
            "/run/nordility//web.sock",
            "/run/nordility/web.sock\nheader_up X-Bad true",
            "/run/{env.BAD}.sock",
            '/run/nordility/"quoted".sock',
            "/run/nordility/#comment.sock",
            "/",
        )
        for socket_path in invalid_paths:
            with self.subTest(socket_path=socket_path):
                with self.assertRaises(ValueError):
                    setup_caddy._resolve_proxy_target(
                        {"name": "unsafe", "unix_socket": socket_path},
                        Path("/home/operator"),
                    )

    def test_tcp_upstream_remains_compatible(self) -> None:
        target = setup_caddy._resolve_proxy_target(
            {"name": "clockwork", "port": 8788},
            Path("/home/operator"),
        )

        self.assertEqual(target, "127.0.0.1:8788")


class CaddyStaticRootTests(unittest.TestCase):
    def test_proxied_sites_serve_the_shared_chrome_directory(self) -> None:
        site = {"name": "app", "hostname": "app.home.internal", "port": 8080}
        content = setup_caddy.generate_caddyfile(
            [site], Path("/etc/caddy/certs/wiring-harness"), Path("/home/operator"), "/srv/chrome"
        )

        self.assertIn("handle_path /_portfolio/* {\n\t\troot * /srv/chrome", content)
        self.assertIn("\thandle {\n\t\treverse_proxy 127.0.0.1:8080\n\t}", content)

    def test_the_global_theme_write_is_routed_to_the_local_writer_before_the_static_files(self) -> None:
        site = {"name": "app", "hostname": "app.home.internal", "port": 8080}
        content = setup_caddy.generate_caddyfile(
            [site], Path("/etc/caddy/certs/wiring-harness"), Path("/home/operator"), "/srv/chrome"
        )
        route = "handle /_portfolio/global {\n\t\treverse_proxy 127.0.0.1:8767"
        self.assertIn(route, content)
        self.assertLess(content.index(route), content.index("handle_path /_portfolio/*"))

    def test_chrome_route_can_be_disabled_and_is_not_added_to_static_sites(self) -> None:
        site = {"name": "app", "hostname": "app.home.internal", "port": 8080}
        plain = setup_caddy.generate_caddyfile(
            [site], Path("/etc/caddy/certs/wiring-harness"), Path("/home/operator"), None
        )
        self.assertEqual(plain.count("/_portfolio"), 2)  # only the snippet definition (writer route + files)
        static = {"name": "b", "hostname": "b.home.internal", "static_root": "/srv/b"}
        content = setup_caddy.generate_caddyfile(
            [static], Path("/etc/caddy/certs/wiring-harness"), Path("/home/operator"), "/srv/chrome"
        )
        self.assertEqual(content.count("/_portfolio"), 2)  # only the snippet definition (writer route + files)

    def test_chrome_root_must_be_canonical_and_injection_safe(self) -> None:
        for bad in ("relative/dir", "/srv/../etc", "/srv/a b", "/srv/x}\nimport", "/", "/srv//x"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                setup_caddy.generate_caddyfile(
                    [{"name": "a", "hostname": "a.home.internal", "port": 1}],
                    Path("/c"),
                    Path("/h"),
                    bad,
                )

    def test_the_generated_caddyfile_defines_the_snippet_before_the_drop_in_import(self) -> None:
        content = setup_caddy.generate_caddyfile(
            [{"name": "a", "hostname": "a.home.internal", "port": 1}],
            Path("/c"),
            Path("/h"),
        )
        self.assertIn("(portfolio_chrome) {\n\thandle /_portfolio/global {\n\t\treverse_proxy 127.0.0.1:8767\n\t}\n\thandle_path /_portfolio/* {\n\t\troot * {args[0]}", content)
        self.assertLess(content.index("(portfolio_chrome)"), content.index("import /etc/caddy/Caddyfile.d/"))

    def test_fallback_nav_lists_mtls_services_from_the_registry_only(self) -> None:
        nav = setup_caddy.fallback_nav(
            [
                {"name": "a", "description": "App A", "hostname": "a.example.internal", "access_mode": "shared-mtls", "icon": "🅰"},
                {"name": "b", "hostname": "b.example.internal", "access_mode": "vpn-only-direct"},
                {"name": "c", "access_mode": "shared-mtls"},
            ]
        )
        (services,) = nav["items"]
        self.assertEqual([m["url"] for m in services["menu"]], ["https://a.example.internal/"])
        self.assertTrue(services["menu"][0]["service"])
        self.assertEqual(setup_caddy.fallback_nav([]), {"version": 1, "items": []})

    def test_static_root_renders_file_server_with_index(self) -> None:
        content = setup_caddy.generate_caddyfile(
            [
                {
                    "name": "bench",
                    "hostname": "bench.home.internal",
                    "static_root": "/srv/bench/results",
                    "static_index": "latest.html",
                }
            ],
            Path("/etc/caddy/certs/wiring-harness"),
            Path("/home/operator"),
        )

        self.assertIn("root * /srv/bench/results", content)
        self.assertIn("file_server browse {\n\t\tindex latest.html\n\t}", content)
        self.assertIn("mode require_and_verify", content)
        self.assertNotIn("reverse_proxy /", content)
        self.assertNotIn("handle {\n\t\treverse_proxy", content)  # a static site has no upstream

    def test_static_root_rejects_upstream_fields(self) -> None:
        for field, value in (("port", 8080), ("unix_socket", "/run/x.sock"), ("proxy_headers", {"X": "y"})):
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "cannot be combined with upstream fields"):
                    setup_caddy._resolve_static_root(
                        {"name": "mixed", "static_root": "/srv/site", field: value}
                    )

    def test_static_root_must_be_canonical_and_injection_safe(self) -> None:
        for root in ("srv/site", "/srv/../etc", "/srv//site", "/srv/site/", "/srv/{env.X}", "/srv/site\nimport x", "/"):
            with self.subTest(root=root):
                with self.assertRaises(ValueError):
                    setup_caddy._resolve_static_root({"name": "unsafe", "static_root": root})

    def test_static_index_must_be_a_plain_file_name(self) -> None:
        for index in ("../secret", "a/b.html", "x.html\nbrowse", ".hidden"):
            with self.subTest(index=index):
                with self.assertRaises(ValueError):
                    setup_caddy._resolve_static_index({"name": "bad", "static_index": index})


class CaddyPinTests(unittest.TestCase):
    CERTS = Path("/etc/caddy/certs/wiring-harness")
    HOME = Path("/home/operator")

    def _render(self, **extra) -> str:
        site = {"name": "app", "hostname": "app.home.internal", "port": 8080, **extra}
        return setup_caddy.generate_caddyfile([site], self.CERTS, self.HOME)

    def test_unflagged_sites_are_unchanged(self) -> None:
        content = self._render()
        self.assertNotIn("forward_auth", content)
        self.assertNotIn("/_pin/", content)
        self.assertEqual(content, self._render(pin=False))

    def test_pin_site_asks_the_gate_before_proxying(self) -> None:
        content = self._render(pin=True, ingress="wiring-harness-caddy")
        self.assertIn("@pin_theme_assets path /_portfolio/theme.css /_portfolio/theme.js", content)
        self.assertIn("uri strip_prefix /_portfolio", content)
        self.assertIn("root * /srv/portfolio-chrome", content)
        self.assertIn("handle /_pin/* {", content)
        self.assertIn("forward_auth 127.0.0.1:8781 {", content)
        self.assertIn("uri /_pin/verify", content)
        self.assertIn("copy_headers Set-Cookie>X-Pin-Set-Cookie", content)
        self.assertIn("header +Set-Cookie {http.request.header.X-Pin-Set-Cookie}", content)
        self.assertEqual(content.count("header_up X-Pin-Site app"), 2)
        auth = content.index("forward_auth")
        refresh = content.index("header +Set-Cookie")
        backend = content.index("reverse_proxy 127.0.0.1:8080")
        self.assertLess(content.index("@pin_theme_assets"), auth)
        self.assertLess(auth, refresh)
        self.assertLess(refresh, backend)

    def test_pin_theme_assets_are_omitted_when_shared_chrome_is_disabled(self) -> None:
        site = {"name": "app", "hostname": "app.home.internal", "port": 8080, "pin": True,
                "ingress": "wiring-harness-caddy"}
        content = setup_caddy.generate_caddyfile([site], self.CERTS, self.HOME, chrome_root=None)
        self.assertNotIn("@pin_theme_assets", content)

    def test_pin_requires_shared_caddy_ingress(self) -> None:
        for ingress in ("direct", "repo-caddy"):
            with self.subTest(ingress=ingress), self.assertRaisesRegex(ValueError, "wiring-harness-caddy"):
                self._render(pin=True, ingress=ingress)

    def test_pin_site_name_cannot_inject_caddyfile_text(self) -> None:
        with self.assertRaises(ValueError):
            self._render(name="app\nrespond 200", pin=True, ingress="wiring-harness-caddy")

    def test_pin_ttl_is_bounded(self) -> None:
        for hours in (0, -1, 169, "12", True):
            with self.subTest(hours=hours), self.assertRaises(ValueError):
                self._render(pin=True, ingress="wiring-harness-caddy", pin_ttl_hours=hours)
        self._render(pin=True, ingress="wiring-harness-caddy", pin_ttl_hours=0.5)

    def test_static_sites_can_be_pin_protected(self) -> None:
        site = {
            "name": "docs",
            "hostname": "docs.home.internal",
            "static_root": "/srv/site",
            "pin": True,
            "ingress": "wiring-harness-caddy",
        }
        content = setup_caddy.generate_caddyfile([site], self.CERTS, self.HOME)
        self.assertIn("forward_auth", content)
        self.assertIn("file_server browse", content)


class AccessLogTests(unittest.TestCase):
    def test_every_site_and_the_default_logger_drop_headers_and_queries(self) -> None:
        content = setup_caddy.generate_caddyfile(
            [{"name": "a", "hostname": "a.example.internal", "port": 1}], Path("/c"), Path("/h")
        )
        self.assertIn("\tencode zstd gzip\n\timport portfolio_access_log\n", content)
        self.assertIn("\tlog default {\n\t\tformat filter {", content)
        self.assertEqual(content.count("request>headers delete"), 2)
        self.assertIn("include http.stdlib", content)


if __name__ == "__main__":
    unittest.main()
