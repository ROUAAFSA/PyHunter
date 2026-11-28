"""YAML rule loading and the detection engine.

Rule detectors:
  count          N matching events from one source within a window
  distinct       N distinct values of a field within a window (port scan)
  success_after  an auth_success that follows an alert of other rules (compromise)
  beacon         regular connections from one host to one destination (C2 beaconing)
Optional filters: source, filter {field: value}, entropy {min, min_len} (leftmost DNS label),
ngram {max_score, min_len} (second-level label, DGA), exclude_suffixes (DNS allowlist),
exclude_dst (destination allowlist), dst_scope: external (skip RFC1918 destinations).
"""
from __future__ import annotations

import difflib
import ipaddress
import math
import re
import statistics
from collections import Counter, deque
from datetime import timedelta
from pathlib import Path

import yaml

from . import ngram
from .schema import SEVERITIES, Alert, Event, RuleError, parse_duration

REQUIRED = ("id", "title", "kind", "detector", "severity", "attack")
DETECTORS = ("count", "distinct", "success_after", "beacon")
OPTIONAL = ("event_type", "source", "filter", "entropy", "ngram", "exclude_suffixes", "exclude_dst",
            "dst_scope", "group_by", "distinct", "threshold", "window", "max_cv", "interval", "kill_chain",
            "response", "blind_spots", "after_rules", "lookback", "min_value_len",
            "description", "references", "author", "tags")  # the last four are free documentation fields
ALLOWED = set(REQUIRED) | set(OPTIONAL)
ATTACK_ID = re.compile(r"T\d{4}(\.\d{3})?")
KILL_CHAIN = ("reconnaissance", "weaponization", "delivery", "exploitation", "installation",
              "command-and-control", "actions-on-objectives")

# Rules written like the course sheet (French keys, `condition: echecs_auth >= 10`) are accepted too.
FR_KEYS = {"titre": "title", "seuil": "threshold", "fenetre": "window", "severite": "severity",
           "sévérité": "severity", "fenêtre": "window"}
FR_SEVERITY = {"basse": "low", "faible": "low", "moyenne": "medium", "haute": "high", "critique": "critical"}
FR_METRICS = {"echecs_auth": "auth_failure", "succes_auth": "auth_success"}


def normalize_rule(r: dict) -> dict:
    """Map the French / condition style of the course sheet onto the engine's keys (other rules unchanged)."""
    if not isinstance(r, dict):
        return r
    out = {FR_KEYS.get(k, k): v for k, v in r.items()}
    if isinstance(out.get("severity"), str):
        out["severity"] = FR_SEVERITY.get(out["severity"].lower(), out["severity"])
    cond = out.pop("condition", None)
    if cond is not None:
        m = re.fullmatch(r"\s*(\w+)\s*>=\s*(\d+)\s*", str(cond))
        if not m:
            raise RuleError(f"rule {out.get('id', '?')}: condition must look like 'echecs_auth >= 10', got {cond!r}")
        out.setdefault("threshold", int(m.group(2)))
        out.setdefault("detector", "count")
        if m.group(1) in FR_METRICS:
            out.setdefault("event_type", FR_METRICS[m.group(1)])
    if "id" in out:
        out.setdefault("kind", str(out["id"]).lower())
    return out


def default_rules_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "rules"


def load_rules(path: str | Path | None = None) -> list[dict]:
    """Load rules from a YAML file or from every *.yaml file of a directory."""
    p = Path(path) if path else default_rules_dir()
    files = sorted(p.glob("*.yaml")) + sorted(p.glob("*.yml")) if p.is_dir() else [p]
    if not files or not all(f.exists() for f in files):
        hint = " (default rules live next to the package: use `pip install -e .` or pass --rules)" if not path else ""
        raise RuleError(f"no rule file found at {p}{hint}")
    rules: list[dict] = []
    for f in files:
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise RuleError(f"invalid YAML in {f}: {exc}") from exc
        if not isinstance(data, list):
            raise RuleError(f"{f}: a rule file must be a YAML list of rules")
        rules.extend(normalize_rule(r) for r in data)
    seen = set()
    for r in rules:
        validate_rule(r)
        if r["id"] in seen:
            raise RuleError(f"duplicate rule id {r['id']}")
        seen.add(r["id"])
    for r in rules:
        for ref in r.get("after_rules", []):
            if ref not in seen:
                raise RuleError(f"rule {r['id']}: after_rules refers to unknown rule {ref!r}")
    return rules


def validate_rule(r: dict) -> None:
    if not isinstance(r, dict):
        raise RuleError(f"rule must be a mapping, got {r!r}")
    for key in REQUIRED:
        if key not in r:
            raise RuleError(f"rule {r.get('id', '?')}: missing field '{key}'")
    unknown = sorted(set(r) - ALLOWED)
    if unknown:
        hints = [f"{k!r} (did you mean {difflib.get_close_matches(k, ALLOWED, 1)[0]!r}?)"
                 if difflib.get_close_matches(k, ALLOWED, 1) else repr(k) for k in unknown]
        raise RuleError(f"rule {r['id']}: unknown field(s) {', '.join(hints)}")
    if not isinstance(r["id"], str) or not r["id"].strip():
        raise RuleError("rule id must be a non-empty string")
    if not ATTACK_ID.fullmatch(str(r["attack"])):
        raise RuleError(f"rule {r['id']}: attack must look like T1110 or T1071.004, got {r['attack']!r}")
    if r.get("kill_chain") and r["kill_chain"] not in KILL_CHAIN:
        raise RuleError(f"rule {r['id']}: kill_chain must be one of {', '.join(KILL_CHAIN)}")
    if "threshold" in r and (isinstance(r["threshold"], bool) or not isinstance(r["threshold"], int)
                             or r["threshold"] < 1):
        raise RuleError(f"rule {r['id']}: threshold must be a positive integer, got {r['threshold']!r}")
    if "max_cv" in r and (isinstance(r["max_cv"], bool) or not isinstance(r["max_cv"], (int, float))
                          or not 0 < r["max_cv"] <= 2):
        raise RuleError(f"rule {r['id']}: max_cv must be a number between 0 and 2")
    if "filter" in r and not isinstance(r["filter"], dict):
        raise RuleError(f"rule {r['id']}: filter must be a mapping {{field: value}}")
    for k, v in r.get("filter", {}).items() if isinstance(r.get("filter"), dict) else []:
        if v is None or (isinstance(v, list) and None in v):
            raise RuleError(f"rule {r['id']}: filter {k!r} contains a null; YAML reads a bare NULL/null/~ as null, "
                            f"write it in quotes, e.g. \"NULL\"")
    for key in ("exclude_suffixes", "exclude_dst", "after_rules"):
        if key in r and not (isinstance(r[key], list) and all(isinstance(x, str) for x in r[key])):
            raise RuleError(f"rule {r['id']}: {key} must be a list of strings")
    if r.get("dst_scope") not in (None, "external"):
        raise RuleError(f"rule {r['id']}: dst_scope can only be 'external'")
    if "entropy" in r and not (isinstance(r["entropy"], dict) and "min" in r["entropy"]):
        raise RuleError(f"rule {r['id']}: entropy needs {{min: N}}")
    if "ngram" in r and not (isinstance(r["ngram"], dict) and "max_score" in r["ngram"]):
        raise RuleError(f"rule {r['id']}: ngram needs {{max_score: N}}")
    if "lookback" in r:
        try:
            parse_duration(r["lookback"])
        except ValueError as exc:
            raise RuleError(f"rule {r['id']}: {exc}") from exc
    if r["detector"] not in DETECTORS:
        raise RuleError(f"rule {r['id']}: unknown detector '{r['detector']}'")
    if r["severity"] not in SEVERITIES:
        raise RuleError(f"rule {r['id']}: severity must be one of {SEVERITIES}")
    if r["detector"] in ("count", "distinct"):
        for key in ("event_type", "threshold", "window"):
            if key not in r:
                raise RuleError(f"rule {r['id']}: missing field '{key}'")
        if r["detector"] == "distinct" and "distinct" not in r:
            raise RuleError(f"rule {r['id']}: 'distinct' detector needs a 'distinct' field")
        try:
            parse_duration(r["window"])
        except ValueError as exc:
            raise RuleError(f"rule {r['id']}: window: {exc}") from exc
    if r["detector"] == "beacon":
        for key in ("event_type", "threshold", "max_cv", "interval"):
            if key not in r:
                raise RuleError(f"rule {r['id']}: beacon detector needs '{key}'")
        try:
            parse_duration(r["interval"]["min"]), parse_duration(r["interval"]["max"])
        except (KeyError, TypeError, ValueError) as exc:
            raise RuleError(f"rule {r['id']}: interval needs numeric 'min' and 'max'") from exc
    if r["detector"] == "success_after" and not r.get("after_rules"):
        raise RuleError(f"rule {r['id']}: success_after needs 'after_rules'")


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def _registered_domain(name: str) -> str:
    parts = name.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


def _sources(rule: dict) -> set[str] | None:
    s = rule.get("source")
    if not s:
        return None
    return {s} if isinstance(s, str) else set(s)


_INTERNAL = [ipaddress.ip_network(n) for n in
             ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
              "::1/128", "fc00::/7", "fe80::/10")]


def _matches(e: Event, flt: dict) -> bool:
    """filter {field: value} or {field: [v1, v2]} (any of)."""
    for k, v in flt.items():
        got = getattr(e, k, None)
        if (got not in v) if isinstance(v, (list, tuple, set)) else (got != v):
            return False
    return True


def _is_internal(ip: str | None) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in _INTERNAL)


def _select(events: list[Event], rule: dict) -> list[Event]:
    sources = _sources(rule)
    out = []
    ent = rule.get("entropy")
    ng = rule.get("ngram")
    suffixes = [x.lower() for x in rule.get("exclude_suffixes", [])]
    excl_dst = set(rule.get("exclude_dst", []))
    external_only = rule.get("dst_scope") == "external"
    for e in events:
        if e.event_type != rule["event_type"]:
            continue
        if sources and e.source not in sources:
            continue
        if not _matches(e, rule.get("filter", {})):
            continue
        if e.dst_ip in excl_dst or (external_only and _is_internal(e.dst_ip)):
            continue
        name = (e.value or "").lower()
        if "min_value_len" in rule and len(name) < int(rule["min_value_len"]):
            continue
        if suffixes and any(name == x or name.endswith("." + x) for x in suffixes):
            continue
        if ent:
            label = name.split(".")[0]
            if len(label) < int(ent.get("min_len", 0)) or shannon_entropy(label) < float(ent["min"]):
                continue
        if ng:
            label = ngram.second_level_label(name)
            if len(label) < int(ng.get("min_len", 0)) or ngram.score(label) > float(ng["max_score"]):
                continue
        out.append(e)
    out.sort(key=lambda e: e.ts)
    return out


def _label(field: str) -> str:
    return {"value": "names", "dst_port": "destination ports", "dst_ip": "destination hosts"}.get(field, f"{field} values")


def _make_alert(rule: dict, src: str, evs: list[Event], values: set | None) -> Alert:
    window = parse_duration(rule["window"])
    dst = Counter(e.dst_ip for e in evs if e.dst_ip)
    target = dst.most_common(1)[0][0] if dst else None
    a = Alert(
        rule_id=rule["id"], title=rule["title"], kind=rule["kind"], severity=rule["severity"],
        attack=rule["attack"], kill_chain=rule.get("kill_chain", "unknown"), src_ip=src,
        start=evs[0].ts, end=evs[-1].ts, count=0, evidence=[e.ref for e in evs],
        description="", target=target, response=rule.get("response", ""),
    )
    if rule["detector"] == "distinct":
        a.count = len(values or ())
        a.description = (f"{src} contacted {a.count} distinct {_label(rule['distinct'])} "
                         f"({rule['event_type']}) within {int(window)}s"
                         + (f" against {target}" if target else ""))
    else:
        a.count = len(evs)
        a.description = f"{a.count} {rule['event_type']} events from {src} within {int(window)}s"
    if rule.get("entropy") or rule.get("ngram"):
        names = sorted({e.value for e in evs if e.value})
        a.details["samples"] = names[:5]
        a.details["domains"] = sorted({_registered_domain(n) for n in names})[:5]
    return a


def _windowed(events: list[Event], rule: dict) -> list[Alert]:
    window = parse_duration(rule["window"])
    threshold = int(rule["threshold"])
    field = rule.get("distinct")
    group_by = rule.get("group_by", "src_ip")
    groups: dict[str, list[Event]] = {}
    for e in _select(events, rule):
        key = getattr(e, group_by, None)
        if key is not None:
            groups.setdefault(key, []).append(e)
    alerts: list[Alert] = []
    for src, evs in groups.items():
        dq: deque[Event] = deque()
        counter: Counter = Counter()
        active: Alert | None = None
        active_events: list[Event] = []
        active_values: set = set()
        for e in evs:
            dq.append(e)
            if field:
                counter[getattr(e, field)] += 1
            while (e.ts - dq[0].ts).total_seconds() > window:
                old = dq.popleft()
                if field:
                    v = getattr(old, field)
                    counter[v] -= 1
                    if counter[v] <= 0:
                        del counter[v]
            metric = len(counter) if field else len(dq)
            if metric < threshold:
                continue
            if active is not None and (e.ts - active.end).total_seconds() <= window:
                if e.ref not in {x.ref for x in active_events[-1:]}:
                    active_events.append(e)
                    active.evidence.append(e.ref)
                    if field:
                        active_values.add(getattr(e, field))
                active.end = e.ts
                active.count = len(active_values) if field else len(active_events)
            else:
                active_events = list(dq)
                active_values = {getattr(x, field) for x in dq} if field else set()
                active = _make_alert(rule, src, active_events, active_values)
                alerts.append(active)
    for a in alerts:  # refresh descriptions with final counts
        a.description = _redescribe(a, rule, window)
    return alerts


def _redescribe(a: Alert, rule: dict, window: float) -> str:
    if rule["detector"] == "distinct":
        return (f"{a.src_ip} contacted {a.count} distinct {_label(rule['distinct'])} "
                f"({rule['event_type']}) within {int(window)}s windows"
                + (f" against {a.target}" if a.target else ""))
    return f"{a.count} {rule['event_type']} events from {a.src_ip} within {int(window)}s windows"


def _success_after(events: list[Event], rule: dict, prior_alerts: list[Alert]) -> list[Alert]:
    after = set(rule["after_rules"])
    lookback = parse_duration(rule.get("lookback", "1h"))
    prior = [a for a in prior_alerts if a.rule_id in after]
    out: list[Alert] = []
    sources = _sources(rule)
    for e in sorted(events, key=lambda x: x.ts):
        if e.event_type != "auth_success" or (sources and e.source not in sources):
            continue
        if not _matches(e, rule.get("filter", {})):
            continue
        cands = [a for a in prior
                 if a.src_ip == e.src_ip and a.end <= e.ts <= a.end + timedelta(seconds=lookback)]
        if cands:
            a = max(cands, key=lambda x: x.end)  # pair with the most recent brute force
            out.append(Alert(
                rule_id=rule["id"], title=rule["title"], kind=rule["kind"],
                severity=rule["severity"], attack=rule["attack"],
                kill_chain=rule.get("kill_chain", "unknown"), src_ip=e.src_ip,
                start=e.ts, end=e.ts, count=1, evidence=[e.ref],
                description=(f"Successful login for '{e.user}' from {e.src_ip} after "
                             f"{a.rule_id} brute force ({a.count} attempts)"),
                target=a.target, response=rule.get("response", ""),
                details={"user": e.user, "after_rule": a.rule_id}))
    return out


def _beacon(events: list[Event], rule: dict) -> list[Alert]:
    """Flag (src, dst, port) flows whose inter-arrival times are regular (low variation)."""
    keys = rule.get("group_by", ["src_ip", "dst_ip", "dst_port"])
    thr, max_cv = int(rule["threshold"]), float(rule["max_cv"])
    imin, imax = parse_duration(rule["interval"]["min"]), parse_duration(rule["interval"]["max"])
    flows: dict[tuple, list[Event]] = {}
    for e in _select(events, rule):
        key = tuple(getattr(e, k, None) for k in keys)
        if None not in key:
            flows.setdefault(key, []).append(e)
    alerts = []
    for key, evs in flows.items():
        if len(evs) < thr:
            continue
        ivs = [(b.ts - a.ts).total_seconds() for a, b in zip(evs, evs[1:])]
        mean = statistics.fmean(ivs)
        if mean <= 0 or not imin <= mean <= imax:
            continue
        cv = statistics.pstdev(ivs) / mean
        if cv > max_cv:
            continue
        flow = dict(zip(keys, key))
        dst = flow.get("dst_ip")
        port = flow.get("dst_port")
        alerts.append(Alert(
            rule_id=rule["id"], title=rule["title"], kind=rule["kind"], severity=rule["severity"],
            attack=rule["attack"], kill_chain=rule.get("kill_chain", "unknown"),
            src_ip=flow.get("src_ip") or evs[0].src_ip, start=evs[0].ts, end=evs[-1].ts,
            count=len(evs), evidence=[e.ref for e in evs], target=dst,
            description=(f"{len(evs)} connections from {flow.get('src_ip')} to {dst}"
                         f"{':' + str(port) if port else ''} every ~{mean:.0f}s (variation {cv:.2f})"),
            response=rule.get("response", ""), details={"mean_interval": round(mean, 1), "cv": round(cv, 3)}))
    return alerts


def run_rules(events: list[Event], rules: list[dict]) -> list[Alert]:
    """Apply all rules; windowed detectors first, then rules that depend on alerts."""
    alerts: list[Alert] = []
    for r in rules:
        if r["detector"] in ("count", "distinct"):
            alerts.extend(_windowed(events, r))
        elif r["detector"] == "beacon":
            alerts.extend(_beacon(events, r))
    for r in rules:
        if r["detector"] == "success_after":
            alerts.extend(_success_after(events, r, alerts))
    alerts.sort(key=lambda a: (a.start, a.rule_id))
    return alerts
