#!/usr/bin/env bash
# Defense demo: simulate, analyze, break it with stealth, tune, fix. Run from the repo root.
set -u
OUT=out/demo; rm -rf "$OUT"; mkdir -p "$OUT"
step() { printf '\n\033[1;36m== %s\033[0m\n' "$1"; }

step "1. Simulate a noisy attack (labeled PCAP, auth.log, EVTX export, ground truth)"
python -m pyhunter simulate scenarios/sc01_full_attack_low.yaml --out "$OUT/low"

step "2. Analyze: one incident timeline with evidence, Kill Chain, ATT&CK, NIST"
python -m pyhunter analyze --pcap "$OUT/low/capture.pcap" --log "$OUT/low/auth.log" \
  --log "$OUT/low/security.xml" --year 2026 --offline --cache samples/vt_cache_demo.json --out "$OUT/analysis.json"

step "3. Write the HTML and JSON report, and the SOAR export"
python -m pyhunter report --input "$OUT/analysis.json" --out "$OUT/report" --scenarios scenarios
python -m pyhunter export --input "$OUT/analysis.json" --format soar --out "$OUT/soar_alerts.json"

step "4. Break it: score every rule on low, medium and high stealth attackers + a benign day"
python -m pyhunter test-rules --scenarios scenarios

step "5. Where exactly is each rule blind? Simulate slower and slower attacks"
python -m pyhunter blindspots

step "6. Fix it: sweep BF-001 threshold and window, with false positives measured"
python -m pyhunter tune --rule BF-001 --scenarios scenarios

step "7. What does the rule set cover in ATT&CK? (Navigator layer written)"
python -m pyhunter coverage --scenarios scenarios --navigator "$OUT/attack_layer.json"

# Optional, needs root and your own isolated lab network:
#   python -m pyhunter capture --iface eth0 --duration 60 --lab --out "$OUT/lab.pcap"
#   python -m pyhunter analyze --pcap "$OUT/lab.pcap" --offline
