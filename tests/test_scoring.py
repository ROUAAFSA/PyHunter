from pyhunter.rules import load_rules, run_rules
from pyhunter.scoring import evaluate, tune_rule

RULES = load_rules()


def test_noisy_attack_is_fully_detected(sims):
    scs, _ = sims
    res = evaluate([scs["SC-01-full-attack-low"]], RULES)["overall"]
    for rid in ("SCAN-001", "BF-001", "BF-002", "RDP-NET-001", "DNS-001", "COMP-001", "DGA-001", "BEACON-001"):
        assert res[rid]["recall"] == 1.0 and res[rid]["fp"] == 0, rid


def test_slow_attack_evades_default_rules(sims):
    scs, _ = sims
    res = evaluate([scs["SC-03-slow-attack-high"]], RULES)["overall"]
    assert res["BF-001"]["recall"] == 0.0 and res["BF-001"]["fn"] == 1
    assert res["COMP-001"]["recall"] == 0.0  # compromise hidden because the brute force was missed
    assert res["BEACON-001"]["recall"] == 0.0  # jitter 0.6 is above the rule's tolerance
    assert res["DGA-001"]["recall"] == 0.0


def test_benign_scenario_raises_no_alert(sims):
    scs, _ = sims
    assert run_rules(scs["SC-04-benign"].events, RULES) == []


def test_tuning_finds_a_window_that_catches_slow_brute_force(sims):
    scs, _ = sims
    res = tune_rule(list(scs.values()), RULES, "BF-001", [3, 5, 10], [60, 300, 3600])
    best = res["recommended"]
    assert best["fp"] == 0 and best["recall"] == 1.0 and best["window"] > 60
    low = next(r for r in res["rows"] if r["threshold"] == 3 and r["window"] == 60)
    assert low["fp"] > 0  # a too-low threshold flags users who mistype passwords


def test_tuning_rejects_success_after_rules(sims):
    import pytest
    scs, _ = sims
    with pytest.raises(ValueError):
        tune_rule(list(scs.values()), RULES, "COMP-001", [1], [60])
