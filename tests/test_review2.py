"""Second round of review fixes: year rollover, IPv6, DNS qtype, auth probes, rule validation, docs, report."""
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from pyhunter.cli import main
from pyhunter.docs_gen import attack_url, rules_markdown
from pyhunter.parsers import parse_authlog, parse_authlog_lines, parse_pcap
from pyhunter.report import render_html
from pyhunter.rules import load_rules, run_rules
from pyhunter.schema import Event, RuleError

T0 = datetime(2026, 11, 24, 10, 0, 0, tzinfo=timezone.utc)
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)


def ids(alerts):
    return {a.rule_id for a in alerts}


# ------------------------------------------------------------------ year rollover
def test_log_crossing_new_year_stays_in_order():
    lines = ["Dec 31 23:59:58 h sshd[1]: Failed password for r from 10.0.0.5 port 22 ssh2",
             "Jan  1 00:00:02 h sshd[1]: Failed password for r from 10.0.0.5 port 22 ssh2"]
    ev, _ = parse_authlog_lines(lines, 2026)
    assert ev[0].ts.year == 2026 and ev[1].ts.year == 2027
    assert (ev[1].ts - ev[0].ts).total_seconds() == 4


def test_default_year_never_puts_the_log_in_the_future(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("Dec 31 23:59:58 h sshd[1]: Failed password for r from 10.0.0.5 port 22 ssh2\n")
    ev, _ = parse_authlog(log)  # no --year
    assert ev[0].ts <= datetime.now(timezone.utc) + timedelta(days=1)


# ------------------------------------------------------------------ pcap: IPv6, DNS over TCP, qtype
def test_pcap_ipv6_dns_over_tcp_and_query_types(tmp_path):
    from scapy.all import DNS, DNSQR, IP, IPv6, TCP, UDP, Ether, wrpcap
    pkts = [Ether() / IPv6(src="2001:db8::5", dst="2001:db8::20") / TCP(dport=445, flags="S"),
            Ether() / IP(src="10.0.0.5", dst="10.0.0.2") / TCP(dport=53, flags="PA") / DNS(rd=1, qd=DNSQR(qname="a.example.org", qtype="TXT")),
            Ether() / IPv6(src="2001:db8::5", dst="2001:db8::53") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="b.example.org", qtype="NULL")),
            Ether() / IP(src="10.0.0.5", dst="10.0.0.2") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="c.example.org"))]
    for i, p in enumerate(pkts):
        p.time = 1.7e9 + i
    f = tmp_path / "t.pcap"
    wrpcap(str(f), pkts)
    ev, stats = parse_pcap(f)
    assert stats["events"] == 4
    assert ev[0].event_type == "tcp_syn" and ev[0].src_ip == "2001:db8::5"
    assert [e.qtype for e in ev[1:]] == ["TXT", "NULL", "A"]


def _dns(names, qtype, src="10.0.0.20"):
    return [Event(T0 + timedelta(seconds=i), "pcap", "dns_query", src, "10.0.0.2", 53, value=n, index=i + 1,
                  qtype=qtype) for i, n in enumerate(names)]


def test_dns_txt_tunnel_rule():
    rules = load_rules()
    long_names = [f"{'abcdefghij' * 3}{i:02d}.t.example.org" for i in range(12)]
    short_names = [f"d{i}.example.org" for i in range(12)]
    assert "DNS-002" in ids(run_rules(_dns(long_names, "TXT"), rules))
    assert "DNS-002" in ids(run_rules(_dns(long_names, "NULL"), rules))
    assert "DNS-002" not in ids(run_rules(_dns(short_names, "TXT"), rules))  # SPF/DKIM style lookups
    assert "DNS-002" not in ids(run_rules(_dns(long_names, "A"), rules))


# ------------------------------------------------------------------ more auth.log messages
PROBES = ["Invalid user admin from 10.0.0.5 port 4444",
          "Connection closed by invalid user admin 10.0.0.5 port 4444 [preauth]",
          "Disconnected from authenticating user root 10.0.0.5 port 4444 [preauth]"]


def test_probe_messages_become_auth_probe_events():
    lines = [f"Nov 24 10:00:0{i} h sshd[1]: {m}" for i, m in enumerate(PROBES)]
    ev, _ = parse_authlog_lines(lines, 2026)
    assert [e.event_type for e in ev] == ["auth_probe"] * 3 and {e.src_ip for e in ev} == {"10.0.0.5"}


def test_failed_password_for_invalid_user_is_not_counted_twice():
    lines = ["Nov 24 10:00:01 h sshd[1]: Invalid user bob from 10.0.0.5 port 4444",
             "Nov 24 10:00:02 h sshd[1]: Failed password for invalid user bob from 10.0.0.5 port 4444 ssh2"]
    ev, _ = parse_authlog_lines(lines, 2026)
    assert sorted(e.event_type for e in ev) == ["auth_failure", "auth_probe"]  # separate types: BF-001 counts one


def test_ssh_probing_rule_fires():
    ev = [Event(T0 + timedelta(seconds=i), "auth.log", "auth_probe", "10.0.0.5", user=f"u{i}", index=i + 1)
          for i in range(16)]
    assert "BF-003" in ids(run_rules(ev, load_rules()))


# ------------------------------------------------------------------ rule validation
def _write(tmp_path, text):
    f = tmp_path / "r.yaml"
    f.write_text(text)
    return f


GOOD = "- {id: X-1, title: t, kind: k, detector: count, event_type: auth_failure, threshold: 5, window: 60s, severity: low, attack: T1110}\n"


def test_default_rules_are_valid():
    assert len(load_rules()) >= 10


def test_unknown_field_is_rejected_with_a_hint(tmp_path):
    with pytest.raises(RuleError, match="exclude_suffixes"):
        load_rules(_write(tmp_path, GOOD.replace("}", ", exclude_suffix: [a.com]}")))


@pytest.mark.parametrize("old,new,msg", [
    ("threshold: 5", "threshold: lots", "threshold"),
    ("threshold: 5", "threshold: 0", "threshold"),
    ("attack: T1110", "attack: brute", "attack"),
    ("severity: low", "severity: urgent", "severity"),
    ("window: 60s", "window: soon", "window"),
])
def test_bad_values_are_rejected(tmp_path, old, new, msg):
    with pytest.raises(RuleError, match=msg):
        load_rules(_write(tmp_path, GOOD.replace(old, new)))


def test_after_rules_must_exist(tmp_path):
    bad = "- {id: C-1, title: t, kind: c, detector: success_after, after_rules: [NOPE], severity: low, attack: T1078}\n"
    with pytest.raises(RuleError, match="NOPE"):
        load_rules(_write(tmp_path, bad))


def test_rule_written_like_the_course_sheet_is_accepted_and_fires(tmp_path):
    sheet = ("- id: BF-001\n  titre: Brute force SSH\n  source: auth.log\n  condition: echecs_auth >= 10\n"
             "  fenetre: 60s\n  severite: haute\n  attack: T1110\n")
    rules = load_rules(_write(tmp_path, sheet))
    assert rules[0]["threshold"] == 10 and rules[0]["severity"] == "high" and rules[0]["window"] == "60s"
    ev = [Event(T0 + timedelta(seconds=i), "auth.log", "auth_failure", "10.0.0.5", index=i + 1) for i in range(10)]
    assert ids(run_rules(ev, rules)) == {"BF-001"}


def test_validate_rules_command(tmp_path, capsys):
    assert main(["validate-rules"]) == 0
    assert main(["validate-rules", "--rules", str(_write(tmp_path, GOOD.replace("threshold: 5", "threshold: x")))]) == 2


# ------------------------------------------------------------------ docs and report
def test_rules_doc_lists_every_rule_with_attack_link(tmp_path):
    rules = load_rules()
    md = rules_markdown(rules)
    assert all(f"## {r['id']}:" in md for r in rules)
    assert attack_url("T1071.004") == "https://attack.mitre.org/techniques/T1071/004/" and "T1071/004" in md
    out = tmp_path / "docs" / "rules.md"
    assert main(["rules-doc", "--out", str(out)]) == 0 and "Known blind spots" in out.read_text()


def _analysis(with_incident=True):
    from pyhunter.reconstruct import reconstruct
    ev = [Event(T0 + timedelta(seconds=i), "auth.log", "auth_failure", "10.0.0.5", index=i + 1) for i in range(12)]
    alerts = run_rules(ev, load_rules())
    return {"generated_at": "2026-11-24T00:00:00Z", "version": "t",
            "summary": {"events": 12, "alerts": len(alerts), "incidents": 1, "by_severity": {}}, "inputs": [],
            "alerts": [a.to_dict() for a in alerts], "incidents": reconstruct(alerts), "enrichment": [],
            "rules": [{"id": r["id"], "title": r["title"], "attack": r["attack"], "blind_spots": r.get("blind_spots", "")}
                      for r in load_rules()]}


def test_report_has_summary_attack_links_and_limitations():
    html = render_html(_analysis())
    assert "<h2>Summary</h2>" in html and "https://attack.mitre.org/techniques/T1110/" in html
    assert "<h2>Limitations</h2>" in html and "Detection quality (measured" not in html


def test_report_cli_adds_detection_quality(tmp_path):
    analysis = tmp_path / "a.json"
    analysis.write_text(json.dumps(_analysis()))
    assert main(["report", "--input", str(analysis), "--out", str(tmp_path / "r"),
                 "--scenarios", "scenarios/sc01_full_attack_low.yaml"]) == 0
    html = (tmp_path / "r" / "report.html").read_text()
    assert "Detection quality (measured" in html and "BF-001" in html


# ------------------------------------------------------------------ benign scenarios
def test_busy_benign_day_only_trips_the_admin_sweep_rule(tmp_path):
    from pyhunter.scoring import evaluate, load_scenarios
    rules = load_rules()
    res = evaluate(load_scenarios("scenarios/sc05_benign_heavy.yaml", tmp_path), rules)
    noisy = {rid for rid, c in res["overall"].items() if c["fp"]}
    assert noisy == {"SCAN-002"}  # an authorized admin tool is indistinguishable from a sweep: documented limit


def test_bare_null_in_a_filter_is_rejected_with_advice(tmp_path):
    with pytest.raises(RuleError, match="quotes"):
        load_rules(_write(tmp_path, GOOD.replace("}", ", filter: {qtype: [TXT, NULL]}}")))
