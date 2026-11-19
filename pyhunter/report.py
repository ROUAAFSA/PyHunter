"""HTML and JSON reports, plus the SOAR-compatible export."""
from __future__ import annotations

import html
import json
from pathlib import Path

SEV_COLOR = {"low": "#2e7d32", "medium": "#ef6c00", "high": "#c62828", "critical": "#6a1b9a"}


def write_report(analysis: dict, out_dir: str | Path) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    jpath, hpath = out / "report.json", out / "report.html"
    jpath.write_text(json.dumps(analysis, indent=2), encoding="utf-8")
    hpath.write_text(render_html(analysis), encoding="utf-8")
    return jpath, hpath


def _badge(sev: str) -> str:
    return f'<span class="badge" style="background:{SEV_COLOR.get(sev, "#555")}">{html.escape(sev)}</span>'


def render_html(a: dict) -> str:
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
                f"<span class='meta'>ATT&amp;CK {e(st['attack'])} · {e(st['kill_chain'])} · NIST: {e(st['nist_phase'])}"
                f" · evidence: {e(', '.join(st['evidence']))}"
                f"{' … (' + str(st['evidence_total']) + ' total)' if st['evidence_total'] > len(st['evidence']) else ''}"
                "</span></div>")
        if inc["recommended_actions"]:
            parts.append("<p><b>Recommended response</b></p><ul>"
                         + "".join(f"<li>{e(r)}</li>" for r in inc["recommended_actions"]) + "</ul>")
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
        parts.append(f"<tr><td>{e(r['id'])} {e(r['title'])}</td><td>{e(r['attack'])}</td><td>{e(r['blind_spots'])}</td></tr>")
    parts.append("</table></body></html>")
    return "".join(parts)


def to_soar(analysis: dict, prefix: str = "PYH") -> list[dict]:
    """Alerts shaped like the Project 3 SOAR input (alert_id, type, received_at, host, ...)."""
    out = []
    for n, al in enumerate(analysis["alerts"], start=1):
        out.append({
            "alert_id": f"{prefix}-{n:04d}",
            "type": "network_intrusion",
            "reported_by": "pyhunter",
            "received_at": al["start"],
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
        })
    return out
