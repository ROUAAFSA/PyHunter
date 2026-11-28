"""Incident reconstruction: offline grouping of alerts into one timeline per incident.

Alerts are linked when they share a source IP, or when the target of an earlier alert
becomes the source of a later one (the victim starts to beacon). Each incident is a
list of steps ordered by time, mapped to Kill Chain, ATT&CK and NIST SP 800-61r2.
"""
from __future__ import annotations

from .response import build_plan
from .schema import Alert, to_iso

KILL_CHAIN = ["reconnaissance", "weaponization", "delivery", "exploitation",
              "installation", "command-and-control", "actions-on-objectives"]
SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _components(alerts: list[Alert]) -> list[list[Alert]]:
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i, a in enumerate(alerts):
        for j, b in enumerate(alerts):
            if i >= j:
                continue
            same_src = a.src_ip == b.src_ip
            pivot = (a.target and a.target == b.src_ip and b.start >= a.start) or \
                    (b.target and b.target == a.src_ip and a.start >= b.start)
            if same_src or pivot:
                parent[find(i)] = find(j)
    groups: dict[int, list[Alert]] = {}
    for i, a in enumerate(alerts):
        groups.setdefault(find(i), []).append(a)
    return list(groups.values())


def reconstruct(alerts: list[Alert]) -> list[dict]:
    incidents = []
    for n, group in enumerate(sorted(_components(alerts), key=lambda g: min(a.start for a in g)), start=1):
        group.sort(key=lambda a: (a.start, a.rule_id))
        attacker = group[0].src_ip
        victims = sorted(
            {a.target for a in group if a.target and a.target != attacker and not a.kind.startswith("dns")}
            | {a.src_ip for a in group if a.kind.startswith("dns") and a.src_ip != attacker})
        steps = []
        for a in group:
            steps.append({
                "time": to_iso(a.start), "rule_id": a.rule_id, "title": a.title,
                "kill_chain": a.kill_chain, "attack": a.attack, "nist_phase": a.nist_phase,
                "severity": a.severity, "src_ip": a.src_ip, "target": a.target,
                "description": a.description, "evidence": a.evidence[:5],
                "evidence_total": len(a.evidence), "response": a.response})
        stages = [s for s in KILL_CHAIN if any(st["kill_chain"] == s for st in steps)]
        sev = max((a.severity for a in group), key=lambda s: SEV_RANK[s])
        narrative = [f"{st['time']}  {st['description']} [{st['attack']}, {st['kill_chain']}]"
                     for st in steps]
        incidents.append({
            "incident_id": f"INC-{n:03d}", "attacker": attacker, "victims": victims,
            "start": steps[0]["time"], "end": to_iso(max(a.end for a in group)),
            "severity": sev, "kill_chain_stages": stages,
            "complete_chain": len(stages) >= 3, "steps": steps, "narrative": narrative,
            "recommended_actions": list(dict.fromkeys(a.response for a in group if a.response)),
            "response_plan": build_plan({a.kind for a in group})})
    return incidents
