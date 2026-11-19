import json
import random
from datetime import datetime, timedelta, timezone

import pytest

from pyhunter import ngram
from pyhunter.blindspots import find_blindspots
from pyhunter.capture import CaptureError, capture
from pyhunter.cli import main
from pyhunter.coverage import build_matrix, navigator_layer
from pyhunter.rules import load_rules, run_rules
from pyhunter.schema import Event
from pyhunter.scoring import tune_rule
from pyhunter.simulate import simulate, simulate_events
from pyhunter.analyze import load_events

T0 = datetime(2026, 11, 24, 10, 0, 0, tzinfo=timezone.utc)
RULES = load_rules()
DGA = next(r for r in RULES if r["id"] == "DGA-001")
BEACON = next(r for r in RULES if r["id"] == "BEACON-001")


def dns(names, src="10.0.0.20", step=5):
    return [Event(T0 + timedelta(seconds=i * step), "pcap", "dns_query", src, "10.0.0.2", 53,
                  value=n, index=i + 1) for i, n in enumerate(names)]


def syns(times, dst="203.0.113.50", port=443, src="10.0.0.20"):
    return [Event(T0 + timedelta(seconds=t), "pcap", "tcp_syn", src, dst, port, index=i + 1)
            for i, t in enumerate(times)]


# ---------------------------------------------------------------- n-gram and DGA
def test_ngram_separates_natural_from_random_names():
    rnd = random.Random(3)
    natural = ["intranetportal", "softwareupdate", "universitelibrary", "weatherforecast", "mailserver"]
    random_names = ["".join(rnd.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(12)) for _ in range(10)]
    assert min(ngram.score(n) for n in natural) > -5.3 > max(ngram.score(n) for n in random_names)
    assert ngram.second_level_label("a.b.example.com") == "example"


def test_dga_rule_flags_random_domains_only():
    rnd = random.Random(1)
    gen = [f"{''.join(rnd.choice('abcdefghijklmnopqrstuvwxyz') for _ in range(13))}.com" for _ in range(8)]
    assert [a.rule_id for a in run_rules(dns(gen), [DGA])] == ["DGA-001"]
    natural = ["intranetportal.com", "softwareupdate.net", "universitelibrary.tn"] * 4
    assert run_rules(dns(natural), [DGA]) == []


def test_dga_allowlist_excludes_a_random_looking_legitimate_domain():
    legit = [f"qzxjvkwpmb{i}t.example-legit.com" for i in range(10)]  # natural SLD: never flagged
    assert run_rules(dns(legit), [DGA]) == []
    odd = [f"qzxjvkwpmbtr{i}.com" for i in range(10)]  # random-looking SLD
    assert len(run_rules(dns(odd), [DGA])) == 1
    allow = dict(DGA, exclude_suffixes=[f"qzxjvkwpmbtr{i}.com" for i in range(10)])
    assert run_rules(dns(odd), [allow]) == []


def test_dns_tunnel_rule_allowlists_cdn_hostnames():
    dns_rule = next(r for r in RULES if r["id"] == "DNS-001")
    cdn = [f"d{i}a8f3k2x9q7w1z5c.cloudfront.net" for i in range(10)]
    assert run_rules(dns(cdn), [dns_rule]) == []  # allowlisted
    no_allow = dict(dns_rule, exclude_suffixes=[])
    assert len(run_rules(dns(cdn), [no_allow])) == 1  # without the allowlist it is a false positive


def test_tunnel_names_do_not_trigger_dga():
    tunnel = [f"q7x2k9w4m1z8c5v3b6n0a{i}.example.net" for i in range(10)]
    assert run_rules(dns(tunnel), [DGA]) == []  # the second-level label 'example' is natural


# ------------------------------------------------------------------------ beacon
def test_beacon_flags_regular_connections():
    alerts = run_rules(syns([i * 30 for i in range(12)]), [BEACON])
    assert len(alerts) == 1 and alerts[0].details["mean_interval"] == 30.0 and alerts[0].count == 12


def test_beacon_ignores_irregular_short_internal_and_allowlisted():
    rnd = random.Random(2)
    t, irregular = 0.0, []
    for _ in range(12):
        t += rnd.uniform(5, 120)
        irregular.append(t)
    assert run_rules(syns(irregular), [BEACON]) == []
    assert run_rules(syns([i * 30 for i in range(5)]), [BEACON]) == []  # below the minimum count
    assert run_rules(syns([i * 30 for i in range(12)], dst="10.0.0.200"), [BEACON]) == []  # internal
    assert run_rules(syns([i * 30 for i in range(12)], dst="203.0.113.99"), [BEACON]) == []  # allowlist
    assert run_rules(syns([i * 900 for i in range(12)]), [BEACON]) == []  # interval beyond 600s


def test_beacon_rule_needs_its_fields():
    from pyhunter.schema import RuleError
    from pyhunter.rules import validate_rule
    bad = {k: v for k, v in BEACON.items() if k != "max_cv"}
    with pytest.raises(RuleError):
        validate_rule(bad)


# ------------------------------------------------------------ in-memory simulation
def test_simulate_events_matches_files(tmp_path):
    sc = {"id": "M", "seed": 9, "stealth": "low",
          "steps": [{"type": "port_scan", "ports": "1-40"}, {"type": "ssh_bruteforce", "attempts": 12},
                    {"type": "rdp_bruteforce", "attempts": 12}, {"type": "dns_tunnel", "queries": 8},
                    {"type": "beacon", "count": 9}, {"type": "dga", "queries": 6}],
          "background": {"users_mistyping": 2, "normal_dns": 10, "cron_noise": 5}}
    mem, truth_mem = simulate_events(sc)
    truth = simulate(sc, tmp_path)
    disk, _ = load_events(tmp_path / "capture.pcap", [tmp_path / "auth.log", tmp_path / "security.xml"], year=2026)
    key = lambda e: (e.source, e.index)
    assert truth_mem == truth
    assert sorted((e.ref, e.event_type, e.src_ip, e.value) for e in mem) == \
           sorted((e.ref, e.event_type, e.src_ip, e.value) for e in disk)
    assert len(mem) == len(disk)


# ---------------------------------------------------------------------- blindspots
def test_blindspots_match_the_maths():
    res = {r["rule_id"]: r for r in find_blindspots(RULES)}
    bf = res["BF-001"]
    assert bf["theory"] == pytest.approx(9.0)
    assert bf["stealthiest_detected"] >= 8 and bf["first_missed"] <= 10  # near the 9 per minute limit
    assert res["BEACON-001"]["stealthiest_detected"] >= 0.3
    assert res["SCAN-001"]["stealthiest_detected"] >= 1.5
    assert "COMP-001" not in res  # depends on other rules: no sweep


def test_blindspots_unknown_rule():
    with pytest.raises(KeyError):
        find_blindspots(RULES, "NOPE-1")


def test_blindspot_of_tuned_rule_moves():
    tuned = [dict(r, window="300s") if r["id"] == "BF-001" else r for r in RULES]
    base = next(r for r in find_blindspots(RULES, "BF-001"))
    new = next(r for r in find_blindspots(tuned, "BF-001"))
    assert new["theory"] < base["theory"]  # a longer window catches slower attacks
    assert new["stealthiest_detected"] < base["stealthiest_detected"]


# ------------------------------------------------------------------- tune: beacon
def test_tune_beacon_axis(sims):
    scs, _ = sims
    res = tune_rule(list(scs.values()), RULES, "BEACON-001", [8], max_cvs=[0.05, 0.1, 0.25, 0.5])
    assert res["axis"] == "max_cv" and res["recommended"]["fp"] == 0
    strict = next(r for r in res["rows"] if r["max_cv"] == 0.05)
    assert strict["recall"] < res["recommended"]["recall"] or strict["recall"] == res["recommended"]["recall"]


# ------------------------------------------------------------------------ coverage
def test_coverage_matrix_and_navigator():
    m = {r["technique"]: r for r in build_matrix(RULES, {"BF-001": 0.5, "BF-002": 0.3})}
    assert m["T1046"]["status"] == "covered" and m["T1568.002"]["rules"] == ["DGA-001"]
    assert m["T1110.001"]["status"] == "partial"  # parent technique T1110 covers it
    assert m["T1557.002"]["status"] == "gap"
    layer = navigator_layer(list(m.values()))
    ids = {t["techniqueID"] for t in layer["techniques"]}
    assert "T1046" in ids and "T1557.002" not in ids and layer["domain"] == "enterprise-attack"


def test_coverage_cli_writes_layer(tmp_path):
    out = tmp_path / "layer.json"
    assert main(["coverage", "--navigator", str(out)]) == 0
    assert json.loads(out.read_text())["techniques"]


# -------------------------------------------------------------------------- capture
def fake_packets(n):
    from scapy.all import IP, TCP, Ether
    return [Ether() / IP(src="10.0.0.5", dst="10.0.0.20") / TCP(dport=22, flags="S") for _ in range(n)]


def test_capture_requires_lab_flag(tmp_path):
    with pytest.raises(CaptureError, match="--lab"):
        capture("eth0", 5, tmp_path / "x.pcap", sniffer=lambda **k: fake_packets(3))


def test_capture_writes_pcap_and_checks_limits(tmp_path):
    seen = {}

    def sniffer(**kw):
        seen.update(kw)
        return fake_packets(4)

    res = capture("eth0", 5, tmp_path / "x.pcap", max_packets=50, bpf="tcp", lab_confirmed=True, sniffer=sniffer)
    assert res["packets"] == 4 and len(res["sha256"]) == 64
    assert seen["timeout"] == 5 and seen["count"] == 50 and seen["filter"] == "tcp"
    events, _ = load_events(tmp_path / "x.pcap", [])
    assert len(events) == 4
    with pytest.raises(CaptureError):
        capture("eth0", 99999, tmp_path / "y.pcap", lab_confirmed=True, sniffer=lambda **k: [])
    with pytest.raises(CaptureError, match="no packets"):
        capture("eth0", 5, tmp_path / "y.pcap", lab_confirmed=True, sniffer=lambda **k: [])


def test_capture_permission_error_is_friendly(tmp_path):
    def denied(**kw):
        raise PermissionError("operation not permitted")

    with pytest.raises(CaptureError, match="root|Administrator"):
        capture("eth0", 5, tmp_path / "x.pcap", lab_confirmed=True, sniffer=denied)


def test_capture_cli_refuses_without_lab(tmp_path):
    assert main(["capture", "--iface", "lo", "--duration", "1", "--out", str(tmp_path / "x.pcap")]) == 2
    assert main(["capture"]) == 2  # no --iface


def test_interface_ranking_puts_real_adapters_first():
    from pyhunter.capture import classify_interface, rank_interfaces

    ifaces = [
        {"name": "{A}", "description": "WAN Miniport (Network Monitor)", "ip": ""},
        {"name": "{B}", "description": "Intel(R) Wi-Fi 6 AX201", "ip": "192.168.1.20"},
        {"name": "{C}", "description": "Bluetooth Device (Personal Area Network)", "ip": "169.254.3.4"},
        {"name": "{D}", "description": "Npcap Loopback Adapter", "ip": "127.0.0.1"},
        {"name": "{E}", "description": "Ethernet", "ip": "169.254.9.9"},
    ]
    ranked = rank_interfaces(ifaces)
    assert ranked[0]["description"].startswith("Intel") and ranked[0]["note"] == "recommended"
    assert classify_interface(ifaces[0])[0] == 2 and classify_interface(ifaces[3])[0] == 1
    assert classify_interface(ifaces[4])[0] == 2  # link-local address: not connected


def test_empty_capture_on_virtual_adapter_gives_a_hint(tmp_path):
    with pytest.raises(CaptureError, match="virtual adapter"):
        capture("WAN Miniport (Network Monitor)", 5, tmp_path / "x.pcap", lab_confirmed=True,
                sniffer=lambda **k: [])
