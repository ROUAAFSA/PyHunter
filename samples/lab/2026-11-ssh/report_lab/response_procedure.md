# Response procedure (NIST SP 800-61r2)

## INC-001: attacker 192.168.79.128 (critical)

### Detection and Analysis

1. Keep the original evidence read-only and record the SHA-256 of every PCAP and log (listed in the report).
2. Confirm each alert against its evidence references before acting; note false-positive candidates.

### Containment

1. Treat the account as compromised: isolate the host from the network, disable the account, kill its sessions.
2. Block the scanning source at the firewall.
3. Block the source IP; temporarily lock the targeted accounts.

### Eradication

1. Look for persistence (new accounts, keys, scheduled tasks, services) and remove it; collect memory and disk images first.
2. Close or filter the ports the scan found open and that are not needed.
3. Disable password authentication for SSH (keys only); remove accounts that should not exist.

### Recovery

1. Rebuild or restore the host from a known-good image; issue new credentials and keys; return to service under heightened monitoring.
2. Check that exposed services still behave normally after the filter change.
3. Re-enable accounts with new credentials; watch auth.log for the same source for 7 days.

### Post-Incident Activity

1. Write the lessons learned: which rule fired first, which missed, how long detection took.
2. Re-run `pyhunter test-rules` and `tune` for any rule that missed or raised a false positive.
