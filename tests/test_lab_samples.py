"""Checks real lab runs stored under samples/lab/<run>/expected.json (skipped when there are none)."""
import json
from pathlib import Path

import pytest

from pyhunter.analyze import analyze

LAB = Path(__file__).resolve().parent.parent / "samples" / "lab"
RUNS = sorted(p.parent for p in LAB.glob("*/expected.json"))


@pytest.mark.skipif(not RUNS, reason="no lab capture in samples/lab yet")
@pytest.mark.parametrize("run", RUNS, ids=lambda p: p.name)
def test_lab_run_detects_what_was_really_done(run):
    exp = json.loads((run / "expected.json").read_text(encoding="utf-8"))
    pcap = run / exp["pcap"] if exp.get("pcap") else None
    res = analyze(pcap, [run / name for name in exp.get("logs", [])], year=exp.get("year"), tz=exp.get("tz"))
    fired = {a.rule_id for a in res.alerts}
    assert set(exp.get("expect_rules", [])) <= fired, f"missing: {set(exp['expect_rules']) - fired}"
    assert not (set(exp.get("forbid_rules", [])) & fired), f"unexpected: {set(exp['forbid_rules']) & fired}"
    if exp.get("attacker"):
        assert res.incidents and res.incidents[0]["attacker"] == exp["attacker"]
