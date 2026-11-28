"""Command-line interface: simulate, analyze, test-rules, tune, report, export."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from datetime import datetime
from pathlib import Path

from . import __version__
from .analyze import analyze
from .enrich import Enricher, default_cache_path
from .docs_gen import rules_markdown
from .report import to_soar, write_report
from .rules import load_rules
from .schema import PyHunterError
from .blindspots import find_blindspots
from .capture import capture, list_interfaces, rank_interfaces
from .coverage import build_matrix, write_layer
from .scoring import evaluate, load_scenarios, tune_rule
from .simulate import FILES, simulate

try:
    from rich.console import Console
    from rich.table import Table

    _RICH = True
except ImportError:  # rich is optional: plain output fallback
    _RICH = False

SEV_STYLE = {"low": "green", "medium": "yellow", "high": "red", "critical": "bold magenta"}


def _pct(v):
    return "n/a" if v is None else f"{v * 100:.0f}%"


def _print_table(title, headers, rows):
    if _RICH:
        t = Table(title=title, show_lines=False)
        for h in headers:
            t.add_column(h)
        for r in rows:
            t.add_row(*[str(c) for c in r])
        Console().print(t)
        return
    print(f"\n{title}")
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)]
    print("  ".join(h.ljust(w) for h, w in zip(headers, widths)))
    for r in rows:
        print("  ".join(str(c).ljust(w) for c, w in zip(r, widths)))


def _say(text, style=""):
    if _RICH:
        Console().print(text if not style else f"[{style}]{text}[/{style}]", highlight=False)
    else:
        print(text)


def _print_analysis(d: dict) -> None:
    s = d["summary"]
    _say(f"PyHunter {d['version']}: {s['events']} events, {s['alerts']} alerts, {s['incidents']} incident(s)", "bold")
    for i in d["inputs"]:
        _say(f"  {i['kind']:9} {i['path']}  sha256={i['sha256'][:16]}…")
    if not d["alerts"]:
        _say("No findings.", "green")
        return
    for inc in d["incidents"]:
        _say(f"\n{inc['incident_id']}  attacker {inc['attacker']}  victims {', '.join(inc['victims']) or 'n/a'}"
             f"  severity {inc['severity']}", SEV_STYLE[inc["severity"]])
        _say("  Kill Chain: " + " > ".join(inc["kill_chain_stages"]))
        for st in inc["steps"]:
            tail = f" (+{st['evidence_total'] - len(st['evidence'])} more)" if st["evidence_total"] > len(st["evidence"]) else ""
            _say(f"  {st['time']}  [{st['severity']}] {st['rule_id']} {st['title']}", SEV_STYLE[st["severity"]])
            _say(f"      {st['description']}")
            _say(f"      ATT&CK {st['attack']} | {st['kill_chain']} | NIST: {st['nist_phase']}")
            _say(f"      evidence: {', '.join(st['evidence'])}{tail}")
    if d["enrichment"]:
        _print_table("IOC enrichment", ["IOC", "Type", "Status", "Malicious", "Note"],
                     [(r["ioc"], r["type"], r["status"], r["malicious"], r["note"]) for r in d["enrichment"]])


def cmd_simulate(a):
    truth = simulate(a.scenario, a.out)
    _say(f"Scenario {truth['scenario_id']} (stealth {truth['stealth']}) written to {a.out}")
    for key, name in FILES.items():
        p = Path(a.out) / name
        if p.exists():
            _say(f"  {name}  {p.stat().st_size} bytes")
    _say(f"  {len(truth['labels'])} ground-truth labels: " + ", ".join(l["kind"] for l in truth["labels"]))
    return 0


def cmd_analyze(a):
    enr = None if a.no_enrich else Enricher(a.cache, offline=a.offline)
    if enr and not enr.offline and not enr.api_key:
        print("warning: VT_API_KEY is not set, so IOCs will not be enriched online "
              "(see the README, section IOC enrichment). Use --offline or --no-enrich to silence this.",
              file=sys.stderr)
    res = analyze(a.pcap, a.log or [], a.rules, a.year, enr, a.tz)
    d = res.to_dict()
    if a.out:
        Path(a.out).write_text(json.dumps(d, indent=2), encoding="utf-8")
    if a.json:
        print(json.dumps(d, indent=2))
    else:
        _print_analysis(d)
        if a.out:
            _say(f"\nAnalysis saved to {a.out}")
    return 1 if any(x["severity"] in ("high", "critical") for x in d["alerts"]) else 0


def _blindspot_rows(rules):
    rows = []
    for r in find_blindspots(rules, None):
        rows.append({
            "rule": r["rule_id"], "param": r["param"],
            "caught": "never detected" if r["never_detected"] else _fmt_unit(r["stealthiest_detected"], r["unit"]),
            "missed": "-" if r["first_missed"] is None else _fmt_unit(r["first_missed"], r["unit"]),
            "limit": "n/a" if r["theory"] is None else _fmt_unit(r["theory"], r["unit"], approx=True)})
    return rows


def cmd_report(a):
    d = json.loads(Path(a.input).read_text(encoding="utf-8"))
    quality = None
    if a.scenarios:
        rules = load_rules(a.rules)
        with tempfile.TemporaryDirectory() as tmp:
            quality = {"overall": evaluate(load_scenarios(a.scenarios, Path(tmp)), rules)["overall"]}
        if a.blindspots:
            quality["blindspots"] = _blindspot_rows(rules)
    j, h = write_report(d, a.out, quality)
    _say(f"Report written: {h} and {j}")
    return 0


def cmd_export(a):
    d = json.loads(Path(a.input).read_text(encoding="utf-8"))
    payload = to_soar(d)
    text = json.dumps(payload, indent=2)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        _say(f"{len(payload)} SOAR alerts written to {a.out}")
    else:
        print(text)
    return 0


def cmd_validate_rules(a):
    rules = load_rules(a.rules)  # raises RuleError (exit 2) on the first problem
    _say(f"OK: {len(rules)} rules valid: " + ", ".join(r["id"] for r in rules), "green")
    return 0


def cmd_rules_doc(a):
    rules = load_rules(a.rules)
    overall = None
    if a.scenarios:
        with tempfile.TemporaryDirectory() as tmp:
            overall = evaluate(load_scenarios(a.scenarios, Path(tmp)), rules)["overall"]
    text = rules_markdown(rules, overall)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text, encoding="utf-8")
        _say(f"Rules documentation written to {a.out}")
    else:
        print(text)
    return 0


def cmd_test_rules(a):
    rules = load_rules(a.rules)
    with tempfile.TemporaryDirectory() as tmp:
        res = evaluate(load_scenarios(a.scenarios, Path(tmp)), rules)
    if a.json:
        print(json.dumps(res, indent=2))
        return 0
    for sid, sc in res["scenarios"].items():
        rows = [(rid, c["alerts"], c["tp"], c["fp"], c["fn"], _pct(c["precision"]), _pct(c["recall"]), _pct(c["f1"]))
                for rid, c in sc["rules"].items() if c["alerts"] or c["labels"]]
        _print_table(f"{sid}  (stealth: {sc['stealth']}{', benign' if sc['benign'] else ''})",
                     ["Rule", "Alerts", "TP", "FP", "FN", "Precision", "Recall", "F1"], rows)
    rows = [(rid, c["alerts"], c["tp"], c["fp"], c["fn"], _pct(c["precision"]), _pct(c["recall"]), _pct(c["f1"]))
            for rid, c in res["overall"].items()]
    _print_table("Overall (all scenarios)", ["Rule", "Alerts", "TP", "FP", "FN", "Precision", "Recall", "F1"], rows)
    return 0


def cmd_tune(a):
    rules = load_rules(a.rules)
    thresholds = [int(x) for x in a.thresholds.split(",")]
    windows = [float(x) for x in a.windows.split(",")]
    cvs = [float(x) for x in a.max_cvs.split(",")] if a.max_cvs else None
    with tempfile.TemporaryDirectory() as tmp:
        scs = load_scenarios(a.scenarios, Path(tmp))
        res = tune_rule(scs, rules, a.rule, thresholds, windows, cvs)
    if a.json:
        print(json.dumps(res, indent=2))
        return 0
    axis = res["axis"]
    label = "Window" if axis == "window" else "Max variation"
    fmt = (lambda v: f"{int(v)}s") if axis == "window" else (lambda v: f"{v:g}")
    rows = [(fmt(r[axis]), r["threshold"], _pct(r["recall"]), r["fp"], r["tp"]) for r in res["rows"]]
    cur = res["current"]
    _print_table(f"Tuning {a.rule} (current: threshold {cur['threshold']}, {axis} {cur[axis]})",
                 [label, "Threshold", "Recall", "False positives", "True positives"], rows)
    row, best = res["current_row"], res["recommended"]
    if row:
        _say(f"Current setting: recall {_pct(row['recall'])}, {row['fp']} false positive(s)")
    if best:
        _say(f"Recommended: threshold {best['threshold']} with {axis} {fmt(best[axis])} "
             f"-> recall {_pct(best['recall'])}, 0 false positives", "bold green")
    else:
        _say("No setting in the sweep reaches zero false positives.", "bold red")
    return 0


def cmd_blindspots(a):
    rules = load_rules(a.rules)
    res = find_blindspots(rules, a.rule)
    if a.json:
        print(json.dumps(res, indent=2, default=str))
        return 0
    rows = []
    for r in res:
        curve = "".join(("+" if ok else "-") for _, ok in r["curve"])
        stealth = "never detected" if r["never_detected"] else _fmt_unit(r["stealthiest_detected"], r["unit"])
        missed = "-" if r["first_missed"] is None else _fmt_unit(r["first_missed"], r["unit"])
        th = "n/a" if r["theory"] is None else _fmt_unit(r["theory"], r["unit"], approx=True)
        rows.append((r["rule_id"], r["param"], stealth, missed, th, curve))
    _print_table("Blind spots: stealthiest attack each rule still detects",
                 ["Rule", "Swept parameter", "Stealthiest caught", "First missed", "Math limit", "Fast>stealthy"], rows)
    _say("Reading: '+' detected, '-' missed. An attacker slower than the first-missed value never triggers the rule. "
         "The math limit is (threshold - 1) per window, or max variation x sqrt(3) for beacons.")
    return 0


def _fmt_unit(v, unit, approx=False):
    s = f"{v:.2f}" if approx and isinstance(v, float) else f"{v:g}"
    return {"per_min": f"{s}/min", "per_sec": f"{s}/s", "jitter": f"jitter {s}"}[unit]


def cmd_coverage(a):
    rules = load_rules(a.rules)
    recall = None
    if a.scenarios:
        with tempfile.TemporaryDirectory() as tmp:
            recall = {rid: c["recall"] for rid, c in evaluate(load_scenarios(a.scenarios, Path(tmp)), rules)["overall"].items()}
    matrix = build_matrix(rules, recall)
    if a.navigator:
        write_layer(matrix, a.navigator)
    if a.json:
        print(json.dumps(matrix, indent=2))
        return 0
    rows = [(m["technique"], m["name"], m["status"], ", ".join(m["rules"]) or "-", _pct(m["recall"]) if m["recall"] is not None else "-")
            for m in matrix]
    _print_table("ATT&CK coverage (techniques observable in PCAP and auth logs)",
                 ["Technique", "Name", "Status", "Rules", "Measured recall"], rows)
    cov = sum(1 for m in matrix if m["status"] == "covered")
    part = sum(1 for m in matrix if m["status"] == "partial")
    _say(f"{cov} covered, {part} partial, {len(matrix) - cov - part} gaps out of {len(matrix)} techniques.")
    if a.navigator:
        _say(f"Navigator layer written to {a.navigator} (open it in ATT&CK Navigator).")
    return 0


def cmd_capture(a):
    if a.list_interfaces:
        ifaces = rank_interfaces(list_interfaces())
        _print_table("Network interfaces (use the Name or the Description with --iface)",
                     ["Name", "Description", "IP", "Note"],
                     [(i["name"], i["description"], i["ip"], i["note"]) for i in ifaces])
        return 0
    if not a.iface:
        raise ValueError("--iface is required (use --list-interfaces to see the names)")
    if a.iface in ("eth0", "wlan0") and sys.platform == "win32":
        _say("Note: eth0 and wlan0 are Linux names. On Windows, run: python -m pyhunter capture --list-interfaces", "yellow")
    out = a.out or f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
    _say(f"Capturing on {a.iface} for up to {a.duration:g}s or {a.max_packets} packets. "
         "Only record traffic of your own isolated lab.", "yellow")
    res = capture(a.iface, a.duration, out, a.max_packets, a.filter, a.lab)
    _say(f"Captured {res['packets']} packets in {res['seconds']}s -> {res['out']}")
    _say(f"sha256={res['sha256']}")
    _say(f"Next: pyhunter analyze --pcap {res['out']} --offline")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pyhunter", description="Detect attacks, reconstruct incidents, "
                                "and measure the quality of your own detection rules.")
    p.add_argument("--version", action="version", version=f"pyhunter {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("vt-check", help="check that your VirusTotal API key (VT_API_KEY) works")
    s.add_argument("--cache", help="IOC cache file")
    s.set_defaults(func=cmd_vt_check)

    s = sub.add_parser("about", help="show the PyHunter hunter and project info")
    s.set_defaults(func=cmd_about)

    s = sub.add_parser("menu", help="guided interactive menu (also: run pyhunter with no arguments)")
    s.set_defaults(func=cmd_menu)

    s = sub.add_parser("simulate", help="generate a labeled PCAP, auth.log, EVTX export and ground truth")
    s.add_argument("scenario")
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_simulate)

    s = sub.add_parser("analyze", help="detect, enrich and reconstruct the incident")
    s.add_argument("--pcap")
    s.add_argument("--log", action="append", help="auth.log or EVTX file (repeatable)")
    s.add_argument("--rules", help="rule file or directory (default: rules/)")
    s.add_argument("--year", type=int, help="year of auth.log timestamps (default: current)")
    s.add_argument("--tz", help="UTC offset of the auth.log host, e.g. +01:00 (default: UTC; ISO timestamps carry their own)")
    s.add_argument("--offline", action="store_true", help="use the IOC cache only, no network")
    s.add_argument("--no-enrich", action="store_true", help="skip IOC enrichment")
    s.add_argument("--cache", help="IOC cache file (default: ~/.pyhunter/vt_cache.json)")
    s.add_argument("--out", help="save the analysis as JSON (input of report and export)")
    s.add_argument("--json", action="store_true", help="print JSON instead of the terminal timeline")
    s.set_defaults(func=cmd_analyze)

    s = sub.add_parser("report", help="write the HTML and JSON report from an analysis file")
    s.add_argument("--input", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--scenarios", help="also measure rule quality on these scenarios and add it to the report")
    s.add_argument("--blindspots", action="store_true", help="with --scenarios: add the blind-spot sweep (slower)")
    s.add_argument("--rules")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("validate-rules", help="check a rule file or directory (default: rules/)")
    s.add_argument("--rules")
    s.set_defaults(func=cmd_validate_rules)

    s = sub.add_parser("rules-doc", help="write the detection-rules documentation (Markdown) from the YAML")
    s.add_argument("--rules")
    s.add_argument("--scenarios", help="add measured precision and recall per rule")
    s.add_argument("--out", help="output file (default: print)")
    s.set_defaults(func=cmd_rules_doc)

    s = sub.add_parser("export", help="export alerts for the SOAR playbook (Project 3)")
    s.add_argument("--input", required=True)
    s.add_argument("--format", choices=["soar"], default="soar")
    s.add_argument("--out")
    s.set_defaults(func=cmd_export)

    s = sub.add_parser("test-rules", help="score every rule against simulated scenarios")
    s.add_argument("--scenarios", required=True, help="scenario file or directory")
    s.add_argument("--rules")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_test_rules)

    s = sub.add_parser("tune", help="sweep threshold and window of one rule")
    s.add_argument("--rule", required=True)
    s.add_argument("--scenarios", required=True)
    s.add_argument("--rules")
    s.add_argument("--thresholds", default="3,5,10,15,20")
    s.add_argument("--windows", default="60,300,900,1800,3600")
    s.add_argument("--max-cvs", help="beacon rules: max interval variation values (default 0.05..0.5)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_tune)

    s = sub.add_parser("blindspots", help="find how stealthy an attack each rule still detects")
    s.add_argument("--rule", help="one rule id (default: all)")
    s.add_argument("--rules")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_blindspots)

    s = sub.add_parser("coverage", help="ATT&CK coverage matrix, optional Navigator layer")
    s.add_argument("--rules")
    s.add_argument("--scenarios", help="also measure recall per technique on these scenarios")
    s.add_argument("--navigator", help="write an ATT&CK Navigator layer JSON file")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_coverage)

    s = sub.add_parser("capture", help="record packets to a PCAP (bounded, lab only), then analyze the file")
    s.add_argument("--iface", help="network interface name")
    s.add_argument("--list-interfaces", action="store_true")
    s.add_argument("--duration", type=float, default=60, help="seconds (max 3600)")
    s.add_argument("--max-packets", type=int, default=100000)
    s.add_argument("--filter", help="BPF filter, for example 'tcp port 22'")
    s.add_argument("--out", help="output PCAP (default capture_<timestamp>.pcap)")
    s.add_argument("--lab", action="store_true", help="confirm this is your own isolated lab network")
    s.set_defaults(func=cmd_capture)
    return p


def cmd_vt_check(a):
    enr = Enricher(a.cache, min_interval=0)
    if not enr.api_key:
        _say("VT_API_KEY is not set. PowerShell:  $env:VT_API_KEY = \"your-key\"   "
             "(this terminal only)   or   setx VT_API_KEY \"your-key\"   (permanent, open a new terminal)", "red")
        return 2
    r = enr.lookup("domain", "example.com")
    ok = r["status"] in ("enriched", "unknown_to_vt")
    _say(("VirusTotal key works: lookup of example.com succeeded." if ok else
          f"VirusTotal lookup failed: {r['note']}"), "green" if ok else "red")
    return 0 if ok else 2


def cmd_about(a):
    from .ui import show_about

    show_about()
    return 0


def cmd_menu(a):
    from .ui import interactive

    return interactive()


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if not argv:  # `pyhunter` alone: guided menu in a terminal, help otherwise (pipes, scripts)
        if sys.stdin.isatty() and sys.stdout.isatty():
            return cmd_menu(None)
        build_parser().print_help()
        return 0
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except PyHunterError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
