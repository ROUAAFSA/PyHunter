# Lab captures (real evidence)

Put each real lab run in its own folder here, for example `samples/lab/2026-11-ssh-rdp/`, containing the evidence
files and an `expected.json`. `tests/test_lab_samples.py` then checks automatically that PyHunter still detects
what you really did. With no folder here the test is skipped.

**Only record your own isolated lab** (host-only network, VMs you own). Never commit a capture of your normal
traffic: it contains personal data (visited domains, IPs).

## Protocol (about 1 hour)

1. Network: one host-only network with an attacker VM (Kali), a Linux target with sshd, and a Windows target with
   RDP enabled. Note the IPs and the clock time zone of each machine.
2. Start the capture on the host-only interface: `pyhunter capture --iface <name> --duration 900 --lab --out lab.pcap`.
3. Note the start and end time of each action:
   - scan: `nmap -sS -p 1-1024 <linux-target>`
   - SSH brute force: `hydra -l <user> -P small_wordlist.txt ssh://<linux-target>` (a 30-line wordlist is enough),
     then one successful login with the right password
   - RDP brute force against the Windows VM with your preferred tool, then one successful logon
   - (optional) a DNS tunnel or periodic `curl` loop to test `DNS-00x` and `BEACON-001`
4. Collect the logs: `/var/log/auth.log` from the Linux target; on Windows run
   `wevtutil epl Security sec.evtx` in an Administrator shell (this is the **binary** `.evtx` the tool must read).
5. Also record 10 minutes of normal use of the targets without any attack, to see false positives.
6. Run `pyhunter analyze --pcap lab.pcap --log auth.log --log sec.evtx --year 2026 --tz +01:00 --offline --out analysis.json`
   and look at every alert: real finding or rule to tune?

## expected.json

```json
{
  "description": "nmap + hydra ssh + rdp brute force from 192.168.56.10",
  "pcap": "lab.pcap",
  "logs": ["auth.log", "sec.evtx"],
  "year": 2026,
  "tz": "+01:00",
  "attacker": "192.168.56.10",
  "expect_rules": ["SCAN-001", "BF-001", "BF-002"],
  "forbid_rules": []
}
```

`expect_rules` must all fire, none of `forbid_rules` may fire, and `attacker` (optional) must be the attacker of
the first incident. If a rule you expected does not fire, that is a finding: tune it, or document the blind spot.
