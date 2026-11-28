"""Analysis pipeline: ingest, normalize, detect, enrich, reconstruct."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .enrich import Enricher, enrich_alerts
from .parsers import is_evtx, parse_authlog, parse_evtx, parse_pcap
from .reconstruct import reconstruct
from .rules import load_rules, run_rules
from .schema import Alert, Event, ParseError, sha256_file, to_iso


@dataclass
class Analysis:
    events: list[Event]
    alerts: list[Alert]
    incidents: list[dict]
    inputs: list[dict]
    enrichment: list[dict] = field(default_factory=list)
    rules: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        sev: dict[str, int] = {}
        for a in self.alerts:
            sev[a.severity] = sev.get(a.severity, 0) + 1
        return {
            "tool": "pyhunter", "version": __version__,
            "generated_at": to_iso(datetime.now(timezone.utc)),
            "inputs": self.inputs,
            "summary": {"events": len(self.events), "alerts": len(self.alerts),
                        "incidents": len(self.incidents), "by_severity": sev},
            "alerts": [a.to_dict() for a in self.alerts],
            "incidents": self.incidents,
            "enrichment": self.enrichment,
            "rules": [{"id": r["id"], "title": r["title"], "attack": r["attack"],
                       "blind_spots": r.get("blind_spots", "")} for r in self.rules],
        }


def load_events(pcap: str | Path | None, logs: list[str | Path], year: int | None = None, tz=None):
    """Parse every input; returns (events, inputs) where inputs carry SHA-256 and parse stats."""
    if not pcap and not logs:
        raise ParseError("give at least one input: --pcap and/or --log")
    events: list[Event] = []
    inputs: list[dict] = []
    jobs = []
    if pcap:
        jobs.append(("pcap", Path(pcap), lambda p: parse_pcap(p)))
    for lg in logs:
        if is_evtx(lg):
            jobs.append(("evtx", Path(lg), lambda p: parse_evtx(p)))
        else:
            jobs.append(("auth.log", Path(lg), lambda p: parse_authlog(p, year, tz)))
    for kind, path, fn in jobs:
        evs, stats = fn(path)
        events.extend(evs)
        inputs.append({"kind": kind, "path": str(path), "sha256": sha256_file(path), "stats": stats})
    events.sort(key=lambda e: e.ts)
    return events, inputs


def analyze(pcap=None, logs=(), rules: list[dict] | str | Path | None = None, year: int | None = None,
            enricher: Enricher | None = None, tz=None) -> Analysis:
    events, inputs = load_events(pcap, list(logs), year, tz)
    rule_list = rules if isinstance(rules, list) else load_rules(rules)
    alerts = run_rules(events, rule_list)
    enrichment = enrich_alerts(alerts, enricher) if enricher else []
    return Analysis(events, alerts, reconstruct(alerts), inputs, enrichment, rule_list)
