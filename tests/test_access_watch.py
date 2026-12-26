import datetime as dt
import importlib.util
import json
import lzma
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("access_watch", Path(__file__).parents[1] / "scripts" / "access_watch.py")
aw = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(aw)


def web(name="phone", address="10.0.0.2"):
    return json.dumps(
        {
            "logger": "http.log.access.log0",
            "request": {"client_ip": address, "tls": {"client_common_name": name}},
            "client_fingerprint": "ab" * 32,
        }
    )


def handshake(reason):
    return json.dumps({"logger": "http.stdlib", "msg": f"http: TLS handshake error from 10.0.0.9:5: {reason}"})


def test_new_identity_alerts_once():
    state = {}
    first = aw.detect([aw.parse("web", web(), 1.0)], state, threshold=5, alerting=True)
    again = aw.detect([aw.parse("web", web(), 2.0)], state, threshold=5, alerting=True)
    moved = aw.detect([aw.parse("web", web(address="10.0.0.3"), 3.0)], state, threshold=5, alerting=True)
    assert len(first) == 1 and not again and len(moved) == 1


def test_baseline_learns_without_alerting():
    state = {}
    assert aw.detect([aw.parse("web", web(), 1.0)], state, threshold=5, alerting=False) == []
    assert aw.detect([aw.parse("web", web(), 2.0)], state, threshold=5, alerting=True) == []


def test_failure_burst_and_unknown_signer():
    missing = "tls: client didn't provide a certificate"
    events = [aw.parse("web", handshake(missing), float(i)) for i in range(8)]
    assert len(aw.detect(events, {}, threshold=5, alerting=True)) == 1
    assert aw.detect(events[:4], {}, threshold=5, alerting=True) == []
    forged = aw.parse("web", handshake("tls: failed to verify certificate: x509: certificate signed by unknown authority"), 1.0)
    assert "unknown signer" in aw.detect([forged], {}, threshold=5, alerting=True)[0]
    assert aw.parse("web", handshake("EOF"), 1.0)["outcome"] == "info"


def test_only_client_certificates_count_as_login_or_refusal():
    redirect = {"logger": "http.log.access.log0", "request": {"client_ip": "127.0.0.1"}, "status": 308}
    assert aw.parse("web", json.dumps(redirect), 1.0)["outcome"] == "info"
    assert aw.parse("web", handshake("no certificate available for 'localhost'"), 1.0)["outcome"] == "info"


def test_recent_failures_are_kept_and_bounded():
    state = {}
    events = [aw.parse("web", handshake("tls: client didn't provide a certificate"), float(i)) for i in range(250)]
    aw.detect(events, state, threshold=5, alerting=False)
    assert len(state["recent_failures"]) == aw.HISTORY_LIMIT and state["recent_failures"][-1]["t"] == 249.0


def test_ssh_and_samba_parsing():
    ok = aw.parse("ssh", "Accepted publickey for alice from 10.0.0.4 port 50 ssh2: ED25519 SHA256:abc", 1.0)
    assert (ok["outcome"], ok["who"], ok["address"]) == ("ok", "alice publickey SHA256:abc", "10.0.0.4")
    password = aw.parse("ssh", "Accepted password for alice from 10.0.0.4 port 50 ssh2", 1.0)
    assert password["who"] == "alice password"
    for line in (
        "Failed password for invalid user bob from 203.0.113.7 port 9 ssh2",
        "Invalid user bob from 203.0.113.7 port 9",
        "Connection closed by authenticating user bob 203.0.113.7 port 9 [preauth]",
    ):
        failed = aw.parse("ssh", line, 1.0)
        assert (failed["outcome"], failed["who"], failed["address"]) == ("fail", "bob", "203.0.113.7")
    record = {
        "type": "Authentication",
        "Authentication": {"status": "NT_STATUS_WRONG_PASSWORD", "remoteAddress": "ipv4:10.0.0.5:4", "mappedAccount": "a"},
    }
    smb = aw.parse("smb", "  " + json.dumps(record), 1.0)
    assert (smb["outcome"], smb["address"]) == ("fail", "10.0.0.5")


def test_wireguard_repeats_are_dropped_and_roaming_is_familiar():
    seen, state = {}, {}
    first = aw.parse("wireguard", "KEY=\t203.0.113.1:5", 1.0)
    assert aw.wireguard_change(first, seen)
    assert not aw.wireguard_change(aw.parse("wireguard", "KEY=\t203.0.113.1:5", 2.0), seen)
    roamed = aw.parse("wireguard", "KEY=\t198.51.100.1:5", 3.0)
    assert aw.wireguard_change(roamed, seen)
    assert len(aw.detect([first, roamed], state, threshold=5, alerting=True)) == 1


def test_network_granularity():
    assert aw.network("10.1.2.3") == "10.1.2.3"
    assert aw.network("::ffff:8.8.8.8") == "8.8.8.0/24"
    assert aw.network("127.0.0.1") == "loopback"


def test_maintain_compresses_archives_and_expires(tmp_path):
    for sub in ("events", "archive"):
        (tmp_path / sub).mkdir()
    today = dt.date(2027, 3, 15)
    for day in ("2027-03-15", "2027-03-10", "2027-01-02", "2027-01-03"):
        (tmp_path / "events" / f"{day}.jsonl").write_text(day + "\n")
    (tmp_path / "archive" / "2025-01.jsonl.xz").write_bytes(lzma.compress(b"old\n"))
    aw.maintain(tmp_path, today, retention_days=365, max_bytes=10**9)
    assert sorted(p.name for p in (tmp_path / "events").iterdir()) == ["2027-03-10.jsonl.xz", "2027-03-15.jsonl"]
    assert [p.name for p in (tmp_path / "archive").iterdir()] == ["2027-01.jsonl.xz"]
    assert lzma.decompress((tmp_path / "archive" / "2027-01.jsonl.xz").read_bytes()) == b"2027-01-02\n2027-01-03\n"


def test_collect_keeps_cursor_when_store_fails_and_reports_unreadable(tmp_path, monkeypatch, caplog):
    def journal(source, cursor):
        if source == "ssh":
            raise RuntimeError("denied")
        return ([(web(), 1.0)] if source == "web" else []), f"{source}-1"

    monkeypatch.setattr(aw, "read_journal", journal)
    state = {}
    try:
        aw.collect(tmp_path / "missing", state, alerting=True, threshold=5)
    except OSError:
        pass
    assert state["cursors"] == {}
    (tmp_path / "events").mkdir()
    state = {}
    alerts = aw.collect(tmp_path, state, alerting=True, threshold=5)
    assert any("cannot read the ssh" in line for line in alerts) and state["cursors"]["web"] == "web-1"
    assert "alert: collector cannot read the ssh log" in caplog.text
    assert [a["text"] for a in state["alerts"]] == alerts
