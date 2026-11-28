"""Regression tests for the review fixes: cache, timestamps, RDP logon types, DNS, sweep, SOAR, NIST plan."""
import json
import random
import string
import time
from datetime import datetime, timedelta, timezone

import pytest

from pyhunter.cli import main
from pyhunter.enrich import Enricher
from pyhunter.parsers import parse_authlog_lines
from pyhunter.report import to_soar, write_report
from pyhunter.rules import load_rules, run_rules
from pyhunter.schema import Event, PyHunterError, parse_tz

T0 = datetime(2026, 11, 24, 10, 0, 0, tzinfo=timezone.utc)


def ids(alerts):
    return {a.rule_id for a in alerts}


# ------------------------------------------------------------------ enrichment cache
def _enricher(tmp_path, calls, **kw):
    def fetch(kind, value):
        calls.append(value)
        return {"malicious": 3, "suspicious": 0, "harmless": 10}
    return Enricher(tmp_path / "c.json", fetcher=fetch, **kw)


def test_cache_is_used_before_the_network(tmp_path):
    calls = []
    e = _enricher(tmp_path, calls)
    first = e.lookup("domain", "evil.example")
    second = e.lookup("domain", "evil.example")
    assert len(calls) == 1 and first["status"] == "enriched" and second["status"] == "cached"
    assert second["malicious"] == 3


def test_stale_cache_is_refreshed_and_still_a_fallback(tmp_path):
    calls = []
    e = _enricher(tmp_path, calls, ttl=0.0)
    e.lookup("domain", "evil.example")
    time.sleep(0.01)
    e.lookup("domain", "evil.example")
    assert len(calls) == 2  # ttl expired: asked again
    off = Enricher(tmp_path / "c.json", offline=True)
    assert off.lookup("domain", "evil.example")["status"] == "cached"


# ------------------------------------------------------------------ auth.log formats and timezone
def test_iso_timestamp_lines_are_parsed():
    lines = ["2026-11-24T10:00:01.123456+01:00 kali sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2",
             "2026-11-24T10:00:02Z kali sshd[1]: Accepted password for root from 10.0.0.5 port 22 ssh2"]
    ev, stats = parse_authlog_lines(lines, 2026)
    assert stats["malformed"] == 0 and [e.event_type for e in ev] == ["auth_failure", "auth_success"]
    assert ev[0].ts == datetime(2026, 11, 24, 9, 0, 1, 123456, tzinfo=timezone.utc)  # +01:00 converted to UTC


def test_classic_lines_use_the_given_offset():
    line = ["Nov 24 10:00:01 host sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2"]
    utc, _ = parse_authlog_lines(line, 2026)
    tn, _ = parse_authlog_lines(line, 2026, parse_tz("+01:00"))
    assert utc[0].ts - tn[0].ts == timedelta(hours=1)


def test_bad_timezone_is_a_usage_error(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("Nov 24 10:00:01 h sshd[1]: Failed password for r from 10.0.0.5 port 22 ssh2\n")
    assert main(["analyze", "--log", str(log), "--tz", "Tunis", "--no-enrich"]) == 2
    with pytest.raises(PyHunterError):
        parse_tz("nonsense")


# ------------------------------------------------------------------ rules
def _fails(n, logon_type, src="10.0.0.5"):
    return [Event(T0 + timedelta(seconds=i), "evtx", "auth_failure", src, user="admin",
                  logon_type=logon_type, index=i + 1) for i in range(n)]


def test_rdp_bruteforce_matches_nla_logon_type_3_and_type_10():
    rules = load_rules()
    assert "BF-002" in ids(run_rules(_fails(12, 3), rules))
    assert "BF-002" in ids(run_rules(_fails(12, 10), rules))
    assert "BF-002" not in ids(run_rules(_fails(12, 2), rules))  # interactive logons are not RDP


def _dns(names, src="10.0.0.20"):
    return [Event(T0 + timedelta(seconds=i), "pcap", "dns_query", src, "10.0.0.2", 53, value=n, index=i + 1)
            for i, n in enumerate(names)]


def test_dns_rules_need_distinct_names():
    rules = load_rules()
    rnd = random.Random(1)
    same = ["x7f3k9q2m8z1w5v4b6.example.org"] * 12
    many = ["".join(rnd.choice(string.ascii_lowercase + string.digits) for _ in range(18)) + ".example.org"
            for _ in range(12)]
    assert "DNS-001" not in ids(run_rules(_dns(same), rules))
    assert "DNS-001" in ids(run_rules(_dns(many), rules))


def _syns(n_hosts, port):
    return [Event(T0 + timedelta(seconds=i), "pcap", "tcp_syn", "10.0.0.5", f"10.0.1.{i + 1}", port, index=i + 1)
            for i in range(n_hosts)]


def test_horizontal_service_sweep_is_detected_but_web_browsing_is_not():
    rules = load_rules()
    assert "SCAN-002" in ids(run_rules(_syns(15, 445), rules))
    assert "SCAN-002" not in ids(run_rules(_syns(15, 443), rules))
    assert "SCAN-002" not in ids(run_rules(_syns(5, 445), rules))


# ------------------------------------------------------------------ report, SOAR, NIST plan
def _analysis():
    from pyhunter.analyze import analyze
    events_rules = load_rules()
    alerts = run_rules(_fails(12, 3) + _dns([]), events_rules)
    from pyhunter.reconstruct import reconstruct
    return {"generated_at": "2026-11-24T00:00:00Z", "version": "t", "summary": {
                "events": 12, "alerts": len(alerts), "incidents": 1, "by_severity": {}},
            "inputs": [], "alerts": [a.to_dict() for a in alerts], "incidents": reconstruct(alerts),
            "enrichment": [{"ioc": "10.0.0.5", "type": "ip", "status": "cached", "malicious": 4,
                            "suspicious": 0, "note": ""}], "rules": []}


def test_incident_has_a_plan_for_every_nist_phase_after_detection():
    inc = _analysis()["incidents"][0]
    plan = inc["response_plan"]
    assert all(plan[p] for p in ("containment", "eradication", "recovery", "post_incident"))
    assert any("3389" in s for s in plan["containment"])


def test_report_writes_response_procedure(tmp_path):
    write_report(_analysis(), tmp_path)
    assert "Response procedure" in (tmp_path / "report.html").read_text()
    md = (tmp_path / "response_procedure.md").read_text()
    assert "Containment" in md and "Eradication" in md and "Recovery" in md


def test_soar_export_matches_playbook_required_fields_and_carries_enrichment():
    out = to_soar(_analysis())[0]
    for field in ("alert_id", "type", "sender", "urls", "received_at"):
        assert field in out
    assert out["sender"] == "10.0.0.5" and out["urls"] == []
    assert out["enrichment"][0]["malicious"] == 4
