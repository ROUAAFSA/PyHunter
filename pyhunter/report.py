"""HTML and JSON reports, plus the SOAR-compatible export."""
from __future__ import annotations

import html
import json
from pathlib import Path

from .docs_gen import attack_url
from .response import PHASE_TITLE, PHASES, to_markdown

SEV_COLOR = {"low": "#2e7d32", "medium": "#ef6c00", "high": "#c62828", "critical": "#6a1b9a"}


def write_report(analysis: dict, out_dir: str | Path, quality: dict | None = None) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    jpath, hpath = out / "report.json", out / "report.html"
    jpath.write_text(json.dumps(analysis, indent=2), encoding="utf-8")
    hpath.write_text(render_html(analysis, quality), encoding="utf-8")
    (out / "response_procedure.md").write_text(to_markdown(analysis["incidents"]), encoding="utf-8")
    return jpath, hpath


def _badge(sev: str) -> str:
    return f'<span class="badge" style="background:{SEV_COLOR.get(sev, "#555")}">{html.escape(sev)}</span>'


def _atk(t: str) -> str:
    return f'<a href="{html.escape(attack_url(t))}" rel="noopener">{html.escape(t)}</a>'


def _summary(a: dict) -> str:
    e = html.escape
    if not a["incidents"]:
        return "<p>No incident was reconstructed: no rule fired on the evidence provided.</p>"
    items = []
    for inc in a["incidents"]:
        items.append(
            f"<li><b>{e(inc['incident_id'])}</b> ({_badge(inc['severity'])}): attacker <code>{e(inc['attacker'])}</code> "
            f"against {e(', '.join(inc['victims']) or 'n/a')}, {e(inc['start'])} to {e(inc['end'])}, "
            f"{len(inc['steps'])} alert(s) across Kill Chain stage(s) {e(', '.join(inc['kill_chain_stages']))}"
            f"{'; the attack chain is complete' if inc.get('complete_chain') else ''}.</li>")
    return "<h2>Summary</h2><ul>" + "".join(items) + "</ul>"


def _quality(q: dict) -> str:
    e = html.escape

    def pct(v):
        return "n/a" if v is None else f"{v * 100:.0f}%"
    parts = ["<h2>Detection quality (measured on the simulated scenarios)</h2>",
             "<p class='meta'>Precision and recall of each rule against labeled synthetic attacks and benign days. "
             "Synthetic data: validate on lab captures too.</p>",
             "<table><tr><th>Rule</th><th>Alerts</th><th>TP</th><th>FP</th><th>FN</th><th>Precision</th><th>Recall</th>"
             "<th>F1</th></tr>"]
    for rid, c in q["overall"].items():
        parts.append(f"<tr><td>{e(rid)}</td><td>{c['alerts']}</td><td>{c['tp']}</td><td>{c['fp']}</td><td>{c['fn']}</td>"
                     f"<td>{pct(c['precision'])}</td><td>{pct(c['recall'])}</td><td>{pct(c['f1'])}</td></tr>")
    parts.append("</table>")
    if q.get("blindspots"):
        parts.append("<h3>Blind spots: how stealthy can an attacker be?</h3><table><tr><th>Rule</th><th>Swept</th>"
                     "<th>Stealthiest caught</th><th>First missed</th><th>Math limit</th></tr>")
        for b in q["blindspots"]:
            parts.append(f"<tr><td>{e(b['rule'])}</td><td>{e(b['param'])}</td><td>{e(b['caught'])}</td>"
                         f"<td>{e(b['missed'])}</td><td>{e(b['limit'])}</td></tr>")
        parts.append("</table>")
    return "".join(parts)


LIMITATIONS = ("<h2>Limitations</h2><ul>"
               "<li>PyHunter reads files only; it sees what the PCAP and the logs contain, nothing more.</li>"
               "<li>Rules count events in time windows: slow attacks under a rule's rate are missed (see blind spots).</li>"
               "<li>Without <code>--tz</code>, classic auth.log timestamps are read as UTC; a wrong offset shifts that "
               "source against the PCAP on the timeline.</li>"
               "<li>IOC enrichment depends on VirusTotal answers and the local cache; private addresses are never sent.</li>"
               "<li>Detection quality figures come from simulated data unless stated otherwise.</li></ul>")


def render_html(a: dict, quality: dict | None = None) -> str:
    e = html.escape
    s = a["summary"]
    parts = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>PyHunter report</title><style>"
        "body{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:1000px;color:#1b2430;padding:0 1rem}"
        "h1,h2{color:#14304f}table{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}"
        "th,td{border:1px solid #d5dbe3;padding:.4rem .6rem;text-align:left;vertical-align:top;font-size:14px}"
        "th{background:#eef2f7}.badge{color:#fff;padding:1px 8px;border-radius:10px;font-size:12px}"
        ".step{border-left:4px solid #14304f;padding:.3rem .8rem;margin:.6rem 0;background:#f6f8fb}"
        "code{background:#eef2f7;padding:0 4px;border-radius:3px;font-size:12px}.meta{color:#5b6775}"
        "</style></head><body>",
        f"<h1>PyHunter incident report</h1><p class='meta'>Generated {e(a['generated_at'])} · "
        f"PyHunter {e(a['version'])}</p>",
        f"<p><b>{s['events']}</b> events analyzed, <b>{s['alerts']}</b> alerts, "
        f"<b>{s['incidents']}</b> incident(s). Severity: "
        + ", ".join(f"{e(k)} {v}" for k, v in s["by_severity"].items()) + "</p>",
        _summary(a),
        "<h2>Evidence sources</h2><table><tr><th>Type</th><th>File</th><th>SHA-256</th></tr>",
    ]
    for i in a["inputs"]:
        parts.append(f"<tr><td>{e(i['kind'])}</td><td>{e(i['path'])}</td><td><code>{e(i['sha256'])}</code></td></tr>")
    parts.append("</table>")
    for inc in a["incidents"]:
        parts.append(f"<h2>{e(inc['incident_id'])}: attacker {e(inc['attacker'])} {_badge(inc['severity'])}</h2>"
                     f"<p class='meta'>Victims: {e(', '.join(inc['victims']) or 'n/a')} · "
                     f"{e(inc['start'])} to {e(inc['end'])} · Kill Chain: {e(', '.join(inc['kill_chain_stages']))}</p>")
        for st in inc["steps"]:
            parts.append(
                f"<div class='step'><b>{e(st['time'])}</b> {_badge(st['severity'])} {e(st['title'])} "
                f"<code>{e(st['rule_id'])}</code><br>{e(st['description'])}<br>"
                f"<span class='meta'>ATT&amp;CK {_atk(st['attack'])} · {e(st['kill_chain'])} · NIST: {e(st['nist_phase'])}"
                f" · evidence: {e(', '.join(st['evidence']))}"
                f"{' … (' + str(st['evidence_total']) + ' total)' if st['evidence_total'] > len(st['evidence']) else ''}"
                "</span></div>")
        if inc["recommended_actions"]:
            parts.append("<p><b>Recommended response</b></p><ul>"
                         + "".join(f"<li>{e(r)}</li>" for r in inc["recommended_actions"]) + "</ul>")
    parts.append("<h2>Response procedure (NIST SP 800-61r2)</h2>")
    for inc in a["incidents"]:
        plan = inc.get("response_plan") or {}
        parts.append(f"<h3>{e(inc['incident_id'])}</h3>")
        for phase in PHASES:
            if plan.get(phase):
                parts.append(f"<p><b>{e(PHASE_TITLE[phase])}</b></p><ol>"
                             + "".join(f"<li>{e(s)}</li>" for s in plan[phase]) + "</ol>")
    parts.append("<h2>IOC enrichment</h2>")
    if a["enrichment"]:
        parts.append("<table><tr><th>IOC</th><th>Type</th><th>Status</th><th>Malicious</th><th>Note</th></tr>")
        for r in a["enrichment"]:
            parts.append(f"<tr><td>{e(r['ioc'])}</td><td>{e(r['type'])}</td><td>{e(r['status'])}</td>"
                         f"<td>{e(str(r['malicious']))}</td><td>{e(r['note'])}</td></tr>")
        parts.append("</table>")
    else:
        parts.append("<p class='meta'>Enrichment was not run.</p>")
    parts.append("<h2>Rules and known blind spots</h2><table><tr><th>Rule</th><th>ATT&amp;CK</th><th>Blind spots</th></tr>")
    for r in a["rules"]:
        parts.append(f"<tr><td>{e(r['id'])} {e(r['title'])}</td><td>{_atk(r['attack'])}</td><td>{e(r['blind_spots'])}</td></tr>")
    parts.append("</table>")
    if quality:
        parts.append(_quality(quality))
    parts.append(LIMITATIONS + "</body></html>")
    return "".join(parts)


def to_soar(analysis: dict, prefix: str = "PYH") -> list[dict]:
    """Alerts shaped for the Project 3 SOAR input.

    Keeps the fields the playbook requires (alert_id, type, sender, urls) and adds the context
    PyHunter already computed (ATT&CK, evidence, IOC enrichment) so the playbook need not
    ask again. `sender` is the source IP; `urls` is empty because a network alert has no URL:
    agree with the SOAR team whether an empty list is accepted.
    """
    enr = {r["ioc"]: r for r in analysis.get("enrichment", [])}
    out = []
    for n, al in enumerate(analysis["alerts"], start=1):
        domains = al.get("details", {}).get("domains", [])
        iocs = [al["src_ip"]] + list(domains)
        out.append({
            "alert_id": f"{prefix}-{n:04d}",
            "type": "network_intrusion",
            "reported_by": "pyhunter",
            "received_at": al["start"],
            "sender": al["src_ip"],
            "urls": [],
            "domains": domains,
            "severity": al["severity"],
            "rule_id": al["rule_id"],
            "title": al["title"],
            "attack": al["attack"],
            "kill_chain": al["kill_chain"],
            "src_ip": al["src_ip"],
            "host": al["target"],
            "description": al["description"],
            "evidence_total": al["evidence_total"],
            "evidence": al["evidence"][:10],
            "enrichment": [{k: enr[i][k] for k in ("ioc", "type", "status", "malicious", "suspicious")}
                           for i in iocs if i in enr],
        })
    return out
