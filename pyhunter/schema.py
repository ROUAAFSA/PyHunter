"""Core data types and helpers shared by every PyHunter module."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


class PyHunterError(Exception):
    """Base error; the CLI maps it to exit code 2."""


class ParseError(PyHunterError):
    """An input file cannot be read."""


class RuleError(PyHunterError):
    """A rule or scenario file is invalid."""


_UNITS = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}


def parse_duration(value: Any) -> float:
    """Convert '60s', '5m', '1h' or a number into seconds."""
    if isinstance(value, (int, float)):
        return float(value)
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?\s*", str(value))
    if not m:
        raise ValueError(f"invalid duration: {value!r}")
    return float(m.group(1)) * _UNITS[m.group(2) or "s"]


def parse_iso(text: str) -> datetime:
    """Parse an ISO 8601 timestamp (also EVTX style) into an aware UTC datetime."""
    t = text.strip().replace("Z", "+00:00")
    t = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), t)
    dt = datetime.fromisoformat(t)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_tz(text: Any) -> timezone:
    """'UTC', '+01:00', '-0500' or '+1' into a fixed-offset timezone (None means UTC)."""
    if text is None or str(text).strip().upper() in ("", "UTC", "Z", "GMT"):
        return timezone.utc
    m = re.fullmatch(r"([+-])(\d{1,2})(?::?(\d\d))?", str(text).strip())
    if not m:
        raise PyHunterError(f"invalid timezone offset {text!r}: use UTC, +01:00 or -05:00")
    delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3) or 0))
    return timezone(-delta if m.group(1) == "-" else delta)


def to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class Event:
    """One normalized event (section 6.1 of the cahier des charges)."""

    ts: datetime
    source: str  # pcap | auth.log | evtx
    event_type: str  # tcp_syn | dns_query | auth_failure | auth_success | auth_probe
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    user: str | None = None
    value: str | None = None  # DNS name
    logon_type: int | None = None  # EVTX only (10 = RDP)
    index: int = 0  # packet number, log line number or EVTX record id
    qtype: str | None = None  # DNS query type (A, TXT, NULL...), pcap only

    @property
    def ref(self) -> str:
        return f"{self.source}:{self.index}"

    def to_dict(self) -> dict:
        d = {
            "ts": to_iso(self.ts),
            "source": self.source,
            "event_type": self.event_type,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "user": self.user,
            "value": self.value,
            "logon_type": self.logon_type,
            "qtype": self.qtype,
            "ref": self.ref,
        }
        return {k: v for k, v in d.items() if v is not None}


@dataclass
class Alert:
    rule_id: str
    title: str
    kind: str
    severity: str
    attack: str
    kill_chain: str
    src_ip: str
    start: datetime
    end: datetime
    count: int
    evidence: list[str]
    description: str
    target: str | None = None
    nist_phase: str = "Detection and Analysis"
    response: str = ""
    details: dict = field(default_factory=dict)

    def to_dict(self, evidence_limit: int = 50) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "kind": self.kind,
            "severity": self.severity,
            "attack": self.attack,
            "kill_chain": self.kill_chain,
            "nist_phase": self.nist_phase,
            "src_ip": self.src_ip,
            "target": self.target,
            "start": to_iso(self.start),
            "end": to_iso(self.end),
            "count": self.count,
            "description": self.description,
            "response": self.response,
            "details": self.details,
            "evidence_total": len(self.evidence),
            "evidence": self.evidence[:evidence_limit],
        }


SEVERITIES = ["low", "medium", "high", "critical"]
