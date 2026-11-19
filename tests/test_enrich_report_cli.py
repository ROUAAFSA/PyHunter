import json

from pyhunter.cli import main
from pyhunter.enrich import Enricher
from pyhunter.report import render_html, to_soar


def test_enrich_uses_cache_and_offline_never_fails(tmp_path):
    calls = []

    def fake(kind, value):
        calls.append(value)
        return {"malicious": 3, "suspicious": 1, "harmless": 50}

    cache = tmp_path / "c.json"
    r = Enricher(cache, fetcher=fake).lookup("domain", "evil.example")
    assert r["status"] == "enriched" and r["malicious"] == 3
    r2 = Enricher(cache, offline=True, fetcher=fake).lookup("domain", "evil.example")
    assert r2["status"] == "cached" and r2["malicious"] == 3 and calls == ["evil.example"]
    r3 = Enricher(cache, offline=True, fetcher=fake).lookup("domain", "unknown.example")
    assert r3["status"] == "not_enriched"


def test_enrich_network_failure_falls_back_to_cache(tmp_path):
    cache = tmp_path / "c.json"
    Enricher(cache, fetcher=lambda k, v: {"malicious": 2, "suspicious": 0, "harmless": 1}).lookup("ip", "8.8.8.8")

    def boom(kind, value):
        raise OSError("network down")

    r = Enricher(cache, fetcher=boom, retries=1).lookup("ip", "8.8.8.8")
    assert r["status"] == "cached" and r["malicious"] == 2
    assert Enricher(tmp_path / "none.json", fetcher=boom).lookup("ip", "1.1.1.1")["status"] == "not_enriched"


def test_private_ips_are_not_sent():
    r = Enricher("/tmp/x.json", fetcher=lambda k, v: 1 / 0).lookup("ip", "10.0.0.5")
    assert r["status"] == "skipped_private"


def test_cli_end_to_end(tmp_path, capsys):
    out = tmp_path / "sim"
    assert main(["simulate", "scenarios/sc01_full_attack_low.yaml", "--out", str(out)]) == 0
    analysis = tmp_path / "analysis.json"
    code = main(["analyze", "--pcap", str(out / "capture.pcap"), "--log", str(out / "auth.log"),
                 "--log", str(out / "security.xml"), "--year", "2026", "--offline", "--cache",
                 str(tmp_path / "cache.json"), "--out", str(analysis)])
    assert code == 1  # high or critical findings
    data = json.loads(analysis.read_text())
    assert data["summary"]["incidents"] == 1
    inc = data["incidents"][0]
    assert inc["complete_chain"] and inc["attacker"] == "10.0.0.5"
    assert {i["kind"] for i in data["inputs"]} == {"pcap", "auth.log", "evtx"}
    assert all(len(i["sha256"]) == 64 for i in data["inputs"])
    assert main(["report", "--input", str(analysis), "--out", str(tmp_path / "rep")]) == 0
    html = (tmp_path / "rep" / "report.html").read_text()
    assert "INC-001" in html and "T1110" in html and data["inputs"][0]["sha256"] in html
    soar = to_soar(data)
    assert soar[0]["type"] == "network_intrusion" and soar[0]["alert_id"].startswith("PYH-")
    assert render_html(data)


def test_cli_exit_codes(tmp_path):
    assert main(["analyze"]) == 2  # no input
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"garbage" * 20)
    assert main(["analyze", "--pcap", str(bad)]) == 2
    benign = tmp_path / "benign"
    main(["simulate", "scenarios/sc04_benign.yaml", "--out", str(benign)])
    assert main(["analyze", "--pcap", str(benign / "capture.pcap"), "--log", str(benign / "auth.log"),
                 "--year", "2026", "--no-enrich"]) == 0


def test_malformed_log_lines_do_not_stop_analysis(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("garbage line\nNov 24 10:00:01 h sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2\n")
    assert main(["analyze", "--log", str(log), "--year", "2026", "--no-enrich"]) == 0


def _http_error(code):
    import urllib.error
    return urllib.error.HTTPError("https://x", code, "err", {}, None)


def test_enrich_unknown_ioc_is_not_an_error(tmp_path):
    from pyhunter.enrich import NotFoundError

    def nf(kind, value):
        raise NotFoundError(value)

    r = Enricher(tmp_path / "c.json", fetcher=nf).lookup("domain", "never-seen.example")
    assert r["status"] == "unknown_to_vt" and r["malicious"] == 0


def test_enrich_rate_limit_and_bad_key_do_not_retry_or_crash(tmp_path):
    calls = []

    def limited(kind, value):
        calls.append(value)
        raise _http_error(429)

    r = Enricher(tmp_path / "c.json", fetcher=limited, retries=3).lookup("domain", "a.example")
    assert r["status"] == "not_enriched" and "rate limit" in r["note"] and len(calls) == 1
    r = Enricher(tmp_path / "d.json", fetcher=lambda k, v: (_ for _ in ()).throw(_http_error(401))).lookup("domain", "b.example")
    assert "API key" in r["note"]


def test_enrich_throttles_real_requests(tmp_path, monkeypatch):
    import pyhunter.enrich as en

    slept = []
    monkeypatch.setattr(en.time, "sleep", lambda s: slept.append(s))
    e = Enricher(tmp_path / "c.json", fetcher=lambda k, v: {"malicious": 0, "suspicious": 0, "harmless": 1},
                 min_interval=15)
    e.lookup("domain", "one.example")
    e.lookup("domain", "two.example")
    assert slept and slept[-1] > 14  # second request waits about 15 s


def test_vt_check_without_key(monkeypatch, tmp_path):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    assert main(["vt-check", "--cache", str(tmp_path / "c.json")]) == 2


def test_analyze_warns_when_key_missing(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    log = tmp_path / "auth.log"
    log.write_text("Nov 24 10:00:01 h sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2\n")
    main(["analyze", "--log", str(log), "--year", "2026", "--cache", str(tmp_path / "c.json")])
    assert "VT_API_KEY is not set" in capsys.readouterr().err
