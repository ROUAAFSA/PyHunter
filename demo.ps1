# Defense demo for Windows PowerShell. Run from the repo root:  .\demo.ps1
# If scripts are blocked:  powershell -ExecutionPolicy Bypass -File .\demo.ps1
$ErrorActionPreference = "Continue"
$Out = "out\demo"
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force $Out | Out-Null
function Step($title) { Write-Host "`n== $title" -ForegroundColor Cyan }

Step "1. Simulate a noisy attack (labeled PCAP, auth.log, EVTX export, ground truth)"
python -m pyhunter simulate scenarios/sc01_full_attack_low.yaml --out "$Out/low"

Step "2. Analyze: one incident timeline with evidence, Kill Chain, ATT&CK, NIST"
python -m pyhunter analyze --pcap "$Out/low/capture.pcap" --log "$Out/low/auth.log" --log "$Out/low/security.xml" --year 2026 --offline --cache samples/vt_cache_demo.json --out "$Out/analysis.json"

Step "3. Write the HTML and JSON report, and the SOAR export"
python -m pyhunter report --input "$Out/analysis.json" --out "$Out/report" --scenarios scenarios
python -m pyhunter export --input "$Out/analysis.json" --format soar --out "$Out/soar_alerts.json"

Step "4. Break it: score every rule on low, medium and high stealth attackers + a benign day"
python -m pyhunter test-rules --scenarios scenarios

Step "5. Where exactly is each rule blind? Simulate slower and slower attacks"
python -m pyhunter blindspots

Step "6. Fix it: sweep BF-001 threshold and window, with false positives measured"
python -m pyhunter tune --rule BF-001 --scenarios scenarios

Step "7. What does the rule set cover in ATT&CK? (Navigator layer written)"
python -m pyhunter coverage --scenarios scenarios --navigator "$Out/attack_layer.json"

Write-Host "`nReport: $Out\report\report.html" -ForegroundColor Green
# Optional, needs Administrator + Npcap and your own isolated lab network:
#   python -m pyhunter capture --list-interfaces
#   python -m pyhunter capture --iface "<name>" --duration 60 --lab --out "$Out/lab.pcap"
#   python -m pyhunter analyze --pcap "$Out/lab.pcap" --offline
