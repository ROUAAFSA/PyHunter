# PyHunter

Offline command-line tool that detects attacks in a PCAP and in authentication logs, rebuilds
the incident, and **measures the quality of its own detection rules**.

> PyHunter detects attacks in PCAPs and logs, reconstructs the incident, and measures its own blind spots.

TEK-UP University, CyberOps (ING-5-SSIR-S9-P3), Project 2. It is a batch tool: it reads files and
exits. No database, no daemon, no dashboard, no live capture (so it is not a SIEM).

## Install

```bash
python -m venv .venv && source .venv/bin/activate     # Python 3.11+
pip install -r requirements.txt
pip install -e .                                       # optional: gives the `pyhunter` command
```

Without the editable install, use `python -m pyhunter ...` from the repo root.

Windows: use PowerShell or Windows Terminal (so the tables display correctly), and `python` instead of
`python3`. To record traffic you also need Npcap and an Administrator shell.

## Quick start: the guided menu

After `pip install -e .`, just type:

```
pyhunter
```

You get the banner and an arrow-key menu (Up/Down, Enter): analyze evidence, capture your lab
traffic, simulate an attack, test rules, find blind spots, tune a rule, ATT&CK coverage, reports,
SOAR export, and a full demo tour. Each action asks simple questions, finds your PCAP and log
files for you, then prints the **equivalent command** before running it, so you learn the CLI as
you go. Piped or scripted use (no terminal) prints the normal help instead. `pyhunter menu` opens
the menu explicitly. Without the editable install, use `python -m pyhunter`.

## Commands

| Command | What it does |
|---|---|
| `simulate <scenario.yaml> --out DIR` | Writes `capture.pcap`, `auth.log`, `security.xml` (EVTX XML export) and `ground_truth.json`. Writes files only, never sends packets. |
| `analyze --pcap F --log F [--log F] [--year Y] [--tz +01:00] [--offline] [--out analysis.json] [--json]` | Parses, detects, enriches IOCs and prints one incident timeline. `--log` takes an auth.log or an EVTX file (binary `.evtx` or XML export), repeatable. |
| `report --input analysis.json --out DIR [--scenarios DIR [--blindspots]]` | Writes `report.html`, `report.json` and `response_procedure.md` (NIST SP 800-61r2: containment, eradication, recovery, post-incident). The report has a summary, ATT&CK links and a limitations section; with `--scenarios` it adds the measured precision and recall of every rule (and with `--blindspots` the blind-spot sweep). |
| `export --input analysis.json --format soar [--out F]` | Alerts as JSON for the SOAR playbook (Project 3): `alert_id`, `type`, `sender`, `urls`, `received_at` plus ATT&CK, evidence and IOC enrichment. `urls` is empty for network alerts. |
| `validate-rules [--rules F]` | Checks the rule files: unknown fields (with a "did you mean"), wrong types, bad ATT&CK ids, unknown `after_rules`. Exit code 2 on the first problem. |
| `rules-doc [--scenarios DIR] [--out F]` | Writes the detection-rules documentation (logic, ATT&CK, blind spots, measured precision and recall) from the YAML: `docs/regles_detection.md`. |
| `test-rules --scenarios DIR` | Precision, recall and F1 of every rule against ground truth, per scenario and overall. |
| `tune --rule ID --scenarios DIR [--thresholds 3,5,10] [--windows 60,300] [--max-cvs 0.1,0.25]` | Sweeps threshold and window (or max variation for the beacon rule); shows recall versus false positives; recommends a setting. |
| `blindspots [--rule ID]` | Simulates the same attack at decreasing speed (or rising jitter) and reports the stealthiest attack each rule still catches, next to the math limit. |
| `coverage [--scenarios DIR] [--navigator layer.json]` | ATT&CK coverage matrix (covered, partial, gap) with measured recall; optional ATT&CK Navigator layer. |
| `vt-check` | Checks that your VirusTotal key (`VT_API_KEY`) works. |
| `capture --iface NAME --duration 60 --lab [--filter BPF] [--out F]` | Records packets to a PCAP (bounded, like tcpdump or Wireshark), then you run `analyze` on the file. `--list-interfaces` shows the names. |

Exit codes: `0` no findings, `1` findings of severity high or critical, `2` usage or input error.

Run the whole defense story with `./demo.sh` (Linux/macOS) or `.\demo.ps1` (Windows PowerShell).

## Detections (rules/default.yaml)

| Rule | Detects | ATT&CK |
|---|---|---|
| SCAN-001 | TCP port scan (distinct destination ports in a window) | T1046 |
| SCAN-002 | Service sweep: one lateral-movement port (22, 23, 135, 139, 445, 3389, 5985) on many hosts (an authorized admin scanner also matches) | T1046 |
| BF-001 | SSH brute force (auth.log failures) | T1110 |
| BF-003 | SSH username probing (`Invalid user`, `[preauth]` disconnects) | T1110 |
| BF-002 | RDP brute force (EVTX 4625, logon type 3 or 10: with NLA on, failed RDP logons are type 3) | T1110 |
| RDP-NET-001 | RDP connection flood (SYNs to port 3389) | T1110 |
| DNS-001 | High-entropy DNS names, counted per distinct name (tunneling or DGA) | T1071.004 |
| DNS-002 | DNS TXT/NULL queries with long names (tunnel tools) | T1071.004 |
| COMP-001 | Successful login after a brute force | T1078 |
| DGA-001 | Algorithmically generated domains (bigram model on the second-level label) | T1568.002 |
| BEACON-001 | Regular beaconing to an external host (low variation of connection intervals) | T1071.001 |

Rules are YAML, separate from the code. Fields: `id, title, kind, detector (count | distinct |
success_after | beacon), event_type, source, filter (a value or a list of values), min_value_len, entropy, ngram, exclude_suffixes, exclude_dst,
dst_scope, group_by, threshold, window, max_cv, interval, severity, attack, kill_chain, response,
blind_spots`. Adding a rule needs no code change, and `validate-rules` rejects typos. Rules written like the course sheet (`titre`, `seuil`, `fenetre`, `severite: haute`, `condition: echecs_auth >= 10`) are accepted and translated. In YAML, quote `"NULL"` (a bare `NULL` means null; the validator catches this).

## Capturing traffic

`pyhunter capture --iface eth0 --duration 60 --lab --out lab.pcap` records packets into a file and
prints its SHA-256; then `pyhunter analyze --pcap lab.pcap`. It is a bounded recording, not live
detection: it stops after `--duration` (max 3600 s) or `--max-packets`, and the analysis is a
separate offline step (so PyHunter stays a forensic tool, not a SIEM).

- Needs root on Linux/macOS, or Administrator with Npcap on Windows.
- `--filter` (BPF) needs libpcap (Npcap on Windows).
- `--lab` is mandatory: it confirms that you record your own isolated lab network. Captures can
  contain other people's data. Never record networks you are not authorized to monitor.

## Blind spots and tuning

`blindspots` answers "how stealthy can an attacker be before this rule goes blind?". For BF-001 it
finds that attacks slower than about 9 attempts per minute escape (the math limit is
`(threshold - 1) / window`), then `tune` shows which threshold and window close the gap without
false positives. `coverage` lists which ATT&CK techniques the rule set covers and which it does not.

## IOC enrichment (VirusTotal)

PyHunter looks up attacker IPs and queried domains on VirusTotal (private addresses are never sent).

1. Create a free account at virustotal.com, open your profile, and copy your **API key**. The free
   (public) key allows 4 requests per minute and 500 per day, and must not be used commercially.
   PyHunter waits 15 s between requests to respect the 4 per minute limit.
2. Give the key to PyHunter through an environment variable. Never put it in a file you commit.
   - PowerShell, this terminal only: `$env:VT_API_KEY = "your-key"`
   - PowerShell, permanent (open a new terminal after): `setx VT_API_KEY "your-key"`
   - Linux/macOS: `export VT_API_KEY="your-key"`
3. Test it: `pyhunter vt-check`.

Results are cached in `~/.pyhunter/vt_cache.json` (override with `--cache` or `PYHUNTER_CACHE`). The cache is consulted first: an answer younger than 24 h is reused without any request, so repeated runs cost no quota and no 15 s waits. `samples/vt_cache_demo.json` holds clearly marked synthetic values so the demo shows enrichment offline.
`--offline` uses the cache only and never fails; a network error, an invalid key or an exceeded quota
falls back to the cache; otherwise the IOC is marked `not_enriched`. An IOC unknown to VirusTotal is
reported as `unknown_to_vt`. Use `--no-enrich` to skip enrichment. Pre-warm the cache before a demo
so it works without internet.

Keep the key out of GitHub: `.env` and `*.key` are in `.gitignore`. If a key is ever pushed, revoke
it in your VirusTotal profile and create a new one.

## Scenarios

YAML files in `scenarios/` (steps, `stealth: low | medium | high`, seed, benign background). The same
seed gives byte-identical files. Step types: `port_scan`, `ssh_bruteforce`, `ssh_success`,
`rdp_bruteforce`, `rdp_success`, `dns_tunnel`, `dga`, `beacon`. `sc04_benign.yaml` has no attack and measures false
positives (mistyped passwords, normal Windows logons, CDN-like DNS names, web traffic).

Ground truth labels evidence as `pcap:<packet number>`, `auth.log:<line>` or `evtx:<record id>`.
Scoring: an alert is a true positive if its evidence overlaps a label of the rule's kind, otherwise a
false positive; a label no alert overlaps is a false negative. Precision = TP / (TP + FP);
recall = detected labels / all labels.

## Tests

```bash
python -m pytest -q                    # about 100 tests; lab-capture tests skip until samples/lab has a run
python -m pytest --cov=pyhunter        # about 87% line coverage (needs pytest-cov)
```

## Performance

The PCAP is read packet by packet with scapy: about 9,000 packets per second on a modest machine (100,000 packets in
about 11 s); the rules themselves take well under a second. For a very large capture, filter it first:
`tcpdump -r in.pcap -w small.pcap 'tcp[tcpflags] & tcp-syn != 0 or port 53'`.

## Real lab evidence

`samples/lab/README.md` explains how to record a real lab run (nmap, hydra, RDP, binary `.evtx`) and store it with an
`expected.json`; `tests/test_lab_samples.py` then checks it on every test run.

## Limits

- The default rules (`rules/`) sit next to the package: use the editable install, or pass `--rules`.
- The simulator is a test harness. Rules must also be validated on real lab captures.
- The EVTX simulator writes the XML export form. The binary `.evtx` path (python-evtx) needs a real
  `.evtx` file to be exercised.
- auth.log: besides `Failed password` and `Accepted`, the parser reads `Invalid user ...` and `[preauth]` disconnects as `auth_probe` events (wording of OpenSSH 7 to 9: check your own log). Classic lines (`Nov 24 10:00:01`) have no year and no timezone, so pass `--year` (default: current) and `--tz` (UTC offset of the log host, e.g. `+01:00` for Tunisia; default UTC). ISO lines (`2026-11-24T10:00:01+01:00`, the default of recent Debian/Kali rsyslog) carry both and are converted to UTC automatically.
- The DGA model is a small bigram model: it fits English-like names, and misses dictionary-based DGAs.
- Beacon detection uses the variation of connection intervals: heavy jitter or allowlisted hosts evade it.
- Optional SOAR export: the format is not agreed with Project 3 yet (`urls` is empty for network alerts).
- `SCAN-002` cannot tell an authorized admin scanner from an attacker (`sc05_benign_heavy` shows it).
- Lab data is synthetic. Do not run PyHunter on traffic you are not authorized to analyze.
