"""Blind-spot finder: how stealthy can an attacker be before a rule stops firing?

For every rule, PyHunter simulates one attack of the rule's kind at decreasing speed (or
increasing timing jitter for beacons), runs the rule on the generated events, and reports the
stealthiest setting still detected and the first one missed. For threshold rules it also
prints the theoretical limit so the measurement can be checked against the maths.
"""
from __future__ import annotations

import math

from .rules import run_rules
from .scoring import score_rules
from .simulate import simulate_events

# Each sweep lists values from easiest to hardest to detect.
SWEEPS: dict[str, dict] = {
    "ssh_bruteforce": {"param": "attempts per minute", "unit": "per_min",
                       "values": [120, 60, 30, 20, 15, 12, 10, 8, 6, 4, 2, 1],
                       "step": lambda v: {"type": "ssh_bruteforce", "attempts": 60, "rate_per_min": v}},
    "rdp_bruteforce": {"param": "attempts per minute", "unit": "per_min",
                       "values": [120, 60, 30, 20, 15, 12, 10, 8, 6, 4, 2, 1],
                       "step": lambda v: {"type": "rdp_bruteforce", "attempts": 60, "rate_per_min": v}},
    "port_scan": {"param": "ports per second", "unit": "per_sec",
                  "values": [100, 50, 20, 10, 5, 3, 2, 1.5, 1, 0.5, 0.2],
                  "step": lambda v: {"type": "port_scan", "ports": "1-200", "ports_per_sec": v}},
    "dns_tunnel": {"param": "queries per second", "unit": "per_sec",
                   "values": [2, 1, 0.5, 0.2, 0.1, 0.08, 0.05, 0.02],
                   "step": lambda v: {"type": "dns_tunnel", "queries": 40, "qps": v}},
    "dga": {"param": "queries per second", "unit": "per_sec",
            "values": [2, 1, 0.5, 0.2, 0.1, 0.05, 0.03, 0.02],
            "step": lambda v: {"type": "dga", "queries": 40, "qps": v}},
    "beaconing": {"param": "interval jitter (fraction)", "unit": "jitter",
                  "values": [0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.8, 1.0],
                  "step": lambda v: {"type": "beacon", "count": 20, "interval": 30, "jitter": v}},
}


def _fmt(v: float) -> str:
    return f"{v:g}"


def theory(rule: dict, unit: str) -> float | None:
    """Largest attack speed that stays below the rule's threshold (None if not applicable)."""
    if rule["detector"] == "beacon":
        return float(rule["max_cv"]) * math.sqrt(3)  # uniform jitter j gives variation j/sqrt(3)
    if rule["detector"] not in ("count", "distinct"):
        return None
    from .schema import parse_duration
    rate = (int(rule["threshold"]) - 1) / parse_duration(rule["window"])  # events per second
    return rate * 60 if unit == "per_min" else rate if unit == "per_sec" else None


def find_blindspots(rules: list[dict], rule_id: str | None = None, seed: int = 7) -> list[dict]:
    wanted = [r for r in rules if r["kind"] in SWEEPS and (rule_id is None or r["id"] == rule_id)]
    if rule_id and not wanted:
        raise KeyError(rule_id)
    by_kind: dict[str, list[dict]] = {}
    for r in wanted:
        by_kind.setdefault(r["kind"], []).append(r)
    out = []
    for kind, krules in by_kind.items():
        sw = SWEEPS[kind]
        curves: dict[str, list[tuple[float, bool]]] = {r["id"]: [] for r in krules}
        for v in sw["values"]:
            events, truth = simulate_events({"id": f"BS-{kind}-{v}", "seed": seed, "stealth": "low",
                                             "steps": [sw["step"](v)]})
            alerts = run_rules(events, rules)
            res = score_rules(alerts, truth["labels"], krules)
            for r in krules:
                curves[r["id"]].append((v, res[r["id"]]["detected"] > 0))
        for r in krules:
            curve = curves[r["id"]]
            detected = [v for v, ok in curve if ok]
            first_missed = next((v for v, ok in curve if not ok), None)
            out.append({"rule_id": r["id"], "title": r["title"], "kind": kind, "param": sw["param"],
                        "unit": sw["unit"], "curve": curve,
                        "stealthiest_detected": detected[-1] if detected else None,
                        "first_missed": first_missed, "theory": theory(r, sw["unit"]),
                        "never_detected": not detected})
    return out
