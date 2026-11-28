"""Response procedure per incident, structured by the NIST SP 800-61r2 lifecycle.

Detection and Analysis is what PyHunter does; for the other phases it proposes concrete
actions per attack kind, merged for the kinds present in an incident. These are human steps:
PyHunter never acts on a host.
"""
from __future__ import annotations

PHASES = ("detection_analysis", "containment", "eradication", "recovery", "post_incident")
PHASE_TITLE = {
    "detection_analysis": "Detection and Analysis",
    "containment": "Containment",
    "eradication": "Eradication",
    "recovery": "Recovery",
    "post_incident": "Post-Incident Activity",
}

COMMON = {
    "detection_analysis": [
        "Keep the original evidence read-only and record the SHA-256 of every PCAP and log (listed in the report).",
        "Confirm each alert against its evidence references before acting; note false-positive candidates.",
    ],
    "post_incident": [
        "Write the lessons learned: which rule fired first, which missed, how long detection took.",
        "Re-run `pyhunter test-rules` and `tune` for any rule that missed or raised a false positive.",
    ],
}

BY_KIND = {
    "port_scan": {
        "containment": ["Block the scanning source at the firewall."],
        "eradication": ["Close or filter the ports the scan found open and that are not needed."],
        "recovery": ["Check that exposed services still behave normally after the filter change."],
    },
    "horizontal_scan": {
        "containment": ["Identify the scanning host; if it is not an authorized scanner, isolate it from the network."],
        "eradication": ["Look for the tool or process that launched the sweep on that host."],
        "recovery": ["Return the host to the network only after it is verified clean."],
    },
    "ssh_bruteforce": {
        "containment": ["Block the source IP; temporarily lock the targeted accounts."],
        "eradication": ["Disable password authentication for SSH (keys only); remove accounts that should not exist."],
        "recovery": ["Re-enable accounts with new credentials; watch auth.log for the same source for 7 days."],
    },
    "rdp_bruteforce": {
        "containment": ["Block the source IP; restrict TCP 3389 to a VPN or jump host."],
        "eradication": ["Enable Network Level Authentication and account lockout; review local administrator accounts."],
        "recovery": ["Reset passwords of targeted accounts; monitor Security events 4625 and 4624 for the same source."],
    },
    "compromise": {
        "containment": ["Treat the account as compromised: isolate the host from the network, disable the account, kill its sessions."],
        "eradication": ["Look for persistence (new accounts, keys, scheduled tasks, services) and remove it; collect memory and disk images first."],
        "recovery": ["Rebuild or restore the host from a known-good image; issue new credentials and keys; return to service under heightened monitoring."],
    },
    "dns_tunnel": {
        "containment": ["Sinkhole or block the queried domains at the resolver; isolate the querying host."],
        "eradication": ["Find and remove the implant generating the queries (process, scheduled task, startup entry)."],
        "recovery": ["Confirm the host no longer queries the domains for 48 h before releasing the block on the host."],
    },
    "dns_txt": {
        "containment": ["Sinkhole or block the queried domains at the resolver; isolate the querying host."],
        "eradication": ["Find and remove the process producing the TXT/NULL queries; check for tunneling tools."],
        "recovery": ["Confirm no TXT/NULL queries to those domains for 48 h before releasing the host."],
    },
    "ssh_probe": {
        "containment": ["Block the source IP at the firewall."],
        "eradication": ["Check which probed usernames exist; disable unused accounts and password login."],
        "recovery": ["Watch auth.log for the same source and for successful logins by the probed usernames."],
    },
    "dga": {
        "containment": ["Block the generated domains at the resolver; isolate the querying host."],
        "eradication": ["Identify the malware family from the domain pattern and remove it; hunt other hosts querying the same names."],
        "recovery": ["Re-image if the malware cannot be removed with confidence; monitor DNS from the host."],
    },
    "beaconing": {
        "containment": ["Block the destination IP and port; isolate the beaconing host; capture memory before shutdown."],
        "eradication": ["Locate and remove the implant and its persistence; rotate any credentials that were on the host."],
        "recovery": ["Rebuild the host if integrity is in doubt; watch outbound connections for the same interval pattern."],
    },
}


def build_plan(kinds: set[str]) -> dict[str, list[str]]:
    """Merge the steps of every attack kind present, without duplicates, in lifecycle order."""
    plan: dict[str, list[str]] = {p: list(COMMON.get(p, [])) for p in PHASES}
    for kind in sorted(kinds):
        for phase, steps in BY_KIND.get(kind, {}).items():
            plan[phase].extend(s for s in steps if s not in plan[phase])
    return plan


def to_markdown(incidents: list[dict]) -> str:
    out = ["# Response procedure (NIST SP 800-61r2)", ""]
    for inc in incidents:
        out += [f"## {inc['incident_id']}: attacker {inc['attacker']} ({inc['severity']})", ""]
        for phase in PHASES:
            steps = inc.get("response_plan", {}).get(phase, [])
            if steps:
                out += [f"### {PHASE_TITLE[phase]}", ""] + [f"{i}. {s}" for i, s in enumerate(steps, 1)] + [""]
    return "\n".join(out)
