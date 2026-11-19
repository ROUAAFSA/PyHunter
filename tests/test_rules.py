from datetime import datetime, timedelta, timezone

import pytest

from pyhunter.rules import load_rules, run_rules, shannon_entropy
from pyhunter.schema import Event, RuleError

T0 = datetime(2026, 11, 24, 10, 0, 0, tzinfo=timezone.utc)


def fails(n, step, src="10.0.0.5", source="auth.log"):
    return [Event(T0 + timedelta(seconds=i * step), source, "auth_failure", src, index=i + 1) for i in range(n)]


BF = {"id": "T-BF", "title": "bf", "kind": "ssh_bruteforce", "detector": "count", "event_type": "auth_failure",
      "source": "auth.log", "threshold": 10, "window": "60s", "severity": "high", "attack": "T1110"}


def test_count_fires_at_threshold():
    alerts = run_rules(fails(10, 1), [BF])
    assert len(alerts) == 1 and alerts[0].count == 10 and len(alerts[0].evidence) == 10


def test_count_below_threshold_or_outside_window_does_not_fire():
    assert run_rules(fails(9, 1), [BF]) == []
    assert run_rules(fails(10, 10), [BF]) == []  # 10 failures spread over 90s


def test_continuous_attack_is_one_alert():
    alerts = run_rules(fails(60, 1), [BF])
    assert len(alerts) == 1 and alerts[0].count == 60


def test_two_sources_are_separate():
    evs = fails(10, 1, "10.0.0.5") + fails(10, 1, "10.0.0.6")
    assert {a.src_ip for a in run_rules(evs, [BF])} == {"10.0.0.5", "10.0.0.6"}


def test_distinct_detector_counts_distinct_ports():
    scan = {"id": "T-SC", "title": "scan", "kind": "port_scan", "detector": "distinct", "event_type": "tcp_syn",
            "distinct": "dst_port", "threshold": 5, "window": "10s", "severity": "high", "attack": "T1046"}
    same_port = [Event(T0 + timedelta(seconds=i), "pcap", "tcp_syn", "10.0.0.5", "10.0.0.20", 80, index=i + 1)
                 for i in range(8)]
    many_ports = [Event(T0 + timedelta(seconds=i), "pcap", "tcp_syn", "10.0.0.5", "10.0.0.20", 20 + i, index=i + 1)
                  for i in range(8)]
    assert run_rules(same_port, [scan]) == []
    assert run_rules(many_ports, [scan])[0].count >= 5


def test_filter_restricts_events():
    rdp = dict(BF, id="T-RDP", source="evtx", filter={"logon_type": 10})
    # 20 failures, but only 9 are RDP (type 10): below the threshold of 10
    evs = [Event(T0 + timedelta(seconds=i), "evtx", "auth_failure", "10.0.0.5", logon_type=10 if i < 9 else 2,
                 index=i + 1) for i in range(20)]
    assert run_rules(evs, [rdp]) == []
    evs = [Event(T0 + timedelta(seconds=i), "evtx", "auth_failure", "10.0.0.5", logon_type=10, index=i + 1)
           for i in range(10)]
    assert len(run_rules(evs, [rdp])) == 1


def test_entropy_filter_separates_random_from_words():
    assert shannon_entropy("aaaa") == 0
    dns = {"id": "T-DNS", "title": "dns", "kind": "dns_tunnel", "detector": "count", "event_type": "dns_query",
           "entropy": {"min": 3.6, "min_len": 16}, "threshold": 3, "window": "60s", "severity": "high",
           "attack": "T1071.004"}
    rnd = [Event(T0 + timedelta(seconds=i), "pcap", "dns_query", "10.0.0.20",
                 value=f"{'q7x2k9w4m1z8c5v3b6n0a' + str(i)}.example.net", index=i + 1) for i in range(4)]
    words = [Event(T0 + timedelta(seconds=i), "pcap", "dns_query", "10.0.0.20",
                   value="intranet.company.tn", index=i + 1) for i in range(10)]
    assert len(run_rules(rnd, [dns])) == 1
    assert run_rules(words, [dns]) == []


def test_success_after_requires_prior_brute_force():
    comp = {"id": "T-COMP", "title": "comp", "kind": "compromise", "detector": "success_after",
            "after_rules": ["T-BF"], "lookback": "1h", "severity": "critical", "attack": "T1078"}
    ok = Event(T0 + timedelta(minutes=5), "auth.log", "auth_success", "10.0.0.5", user="admin", index=99)
    assert run_rules([ok], [BF, comp]) == []
    alerts = run_rules(fails(12, 1) + [ok], [BF, comp])
    assert [a.rule_id for a in alerts] == ["T-BF", "T-COMP"]
    late = Event(T0 + timedelta(hours=3), "auth.log", "auth_success", "10.0.0.5", user="admin", index=100)
    assert [a.rule_id for a in run_rules(fails(12, 1) + [late], [BF, comp])] == ["T-BF"]


def test_default_rules_load_and_validate(tmp_path):
    assert {r["id"] for r in load_rules()} >= {"SCAN-001", "BF-001", "BF-002", "DNS-001", "COMP-001"}
    bad = tmp_path / "bad.yaml"
    bad.write_text("- id: X\n  title: t\n")
    with pytest.raises(RuleError):
        load_rules(bad)
