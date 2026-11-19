"""Rule scoring (precision, recall, F1 against ground truth) and threshold tuning.

Definitions (per rule, per kind of attack the rule targets):
  alert TP : its evidence overlaps a ground-truth label of the rule's kind
  alert FP : any other alert of the rule (typically fired on benign traffic)
  label FN : a label of the rule's kind that none of the rule's alerts overlaps
  precision = TP / (TP + FP)     recall = detected labels / (detected labels + FN)
"""
from __future__ import annotations

import copy
import json
import tempfile
from pathlib import Path

from .analyze import load_events
from .rules import run_rules
from .schema import Alert, Event
from .simulate import FILES, load_scenario, simulate


def _f1(p, r):
    return None if p is None or r is None or (p + r) == 0 else 2 * p * r / (p + r)


def score_rules(alerts: list[Alert], labels: list[dict], rules: list[dict]) -> dict[str, dict]:
    out = {}
    for r in rules:
        mine = [a for a in alerts if a.rule_id == r["id"]]
        relevant = [lab for lab in labels if lab["kind"] == r["kind"]]
        tp = 0
        detected = set()
        for a in mine:
            ev = set(a.evidence)
            hit = [lab["id"] for lab in relevant if ev & set(lab["refs"])]
            if hit:
                tp += 1
                detected.update(hit)
        out[r["id"]] = {"alerts": len(mine), "tp": tp, "fp": len(mine) - tp,
                        "labels": len(relevant), "detected": len(detected),
                        "fn": len(relevant) - len(detected)}
    return out


def finish(c: dict) -> dict:
    """Add precision, recall and F1 to raw counters."""
    p = c["tp"] / (c["tp"] + c["fp"]) if (c["tp"] + c["fp"]) else None
    r = c["detected"] / c["labels"] if c["labels"] else None
    return {**c, "precision": p, "recall": r, "f1": _f1(p, r)}


def merge(counters: list[dict]) -> dict:
    keys = ("alerts", "tp", "fp", "labels", "detected", "fn")
    return finish({k: sum(c[k] for c in counters) for k in keys})


class LoadedScenario:
    """A scenario simulated once: parsed events and ground truth are reused for tuning."""

    def __init__(self, path: Path, workdir: Path):
        self.scenario = load_scenario(path)
        out = workdir / self.scenario["id"]
        self.truth = simulate(self.scenario, out)
        pcap = out / FILES["pcap"]
        logs = [out / FILES["auth"], out / FILES["evtx"]]
        self.events, _ = load_events(pcap if pcap.exists() else None, logs, year=int(self.truth["start"][:4]))
        self.id = self.scenario["id"]
        self.stealth = self.truth["stealth"]
        self.is_benign = not self.truth["labels"]


def load_scenarios(scenario_dir: str | Path, workdir: Path) -> list[LoadedScenario]:
    p = Path(scenario_dir)
    files = sorted(p.glob("*.yaml")) if p.is_dir() else [p]
    if not files:
        raise FileNotFoundError(f"no scenario found in {p}")
    return [LoadedScenario(f, workdir) for f in files]


def evaluate(scenarios: list[LoadedScenario], rules: list[dict]) -> dict:
    """Score every rule on every scenario; returns per-scenario and overall tables."""
    per_scenario = {}
    raw: dict[str, list[dict]] = {r["id"]: [] for r in rules}
    for sc in scenarios:
        alerts = run_rules(sc.events, rules)
        counters = score_rules(alerts, sc.truth["labels"], rules)
        for rid, c in counters.items():
            raw[rid].append(c)
        per_scenario[sc.id] = {"stealth": sc.stealth, "benign": sc.is_benign,
                               "rules": {rid: finish(c) for rid, c in counters.items()}}
    return {"scenarios": per_scenario, "overall": {rid: merge(cs) for rid, cs in raw.items()}}


def evaluate_in_tmp(scenario_dir, rules, keep: Path | None = None):
    with tempfile.TemporaryDirectory() as tmp:
        scs = load_scenarios(scenario_dir, keep or Path(tmp))
        return evaluate(scs, rules), scs


# ------------------------------------------------------------------------ tuning
def tune_rule(scenarios: list[LoadedScenario], rules: list[dict], rule_id: str,
              thresholds: list[int], windows: list[float] | None = None,
              max_cvs: list[float] | None = None) -> dict:
    """Sweep a rule's parameters; recommend the best setting with zero false positives.

    count / distinct rules sweep threshold x window; beacon rules sweep threshold x max_cv.
    """
    base = next((r for r in rules if r["id"] == rule_id), None)
    if base is None:
        raise KeyError(rule_id)
    if base["detector"] == "success_after":
        raise ValueError("success_after rules have no threshold or window to tune")
    if base["detector"] == "beacon":
        axis, values = "max_cv", max_cvs or [0.05, 0.1, 0.15, 0.2, 0.25, 0.3, 0.4, 0.5]
    else:
        axis, values = "window", windows or [60.0, 300.0, 900.0, 1800.0, 3600.0]
    rows = []
    for v in values:
        for t in thresholds:
            variant = copy.deepcopy(base)
            variant["threshold"], variant[axis] = t, v
            others = [r for r in rules if r["id"] != rule_id] + [variant]
            counters = []
            for sc in scenarios:
                alerts = [a for a in run_rules(sc.events, others) if a.rule_id == rule_id]
                counters.append(score_rules(alerts, sc.truth["labels"], [variant])[rule_id])
            m = merge(counters)
            rows.append({"threshold": t, axis: v, "recall": m["recall"], "precision": m["precision"],
                         "tp": m["tp"], "fp": m["fp"], "detected": m["detected"], "labels": m["labels"]})
    ok = [r for r in rows if r["fp"] == 0 and r["recall"] is not None]
    best = None
    if ok:
        top = max(r["recall"] for r in ok)
        best = sorted((r for r in ok if r["recall"] == top), key=lambda r: (r[axis], -r["threshold"]))[0]
    cur_val = _secs(base[axis]) if axis == "window" else float(base[axis])
    current = next((r for r in rows if r["threshold"] == base["threshold"] and r[axis] == cur_val), None)
    return {"rule_id": rule_id, "axis": axis, "current": {"threshold": base["threshold"], axis: base[axis]},
            "current_row": current, "rows": rows, "recommended": best}


def _secs(v):
    from .schema import parse_duration
    return parse_duration(v)
