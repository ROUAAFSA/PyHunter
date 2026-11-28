"""Scenario simulator: writes a labeled PCAP, auth.log, EVTX XML export and ground truth.

The simulator only writes files. It never opens a socket or sends a packet.
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from .parsers import parse_authlog_lines
from .schema import Event, RuleError, parse_iso, to_iso

STEALTH = {
    "low": {"scan_pps": 100.0, "attempts_per_min": 60.0, "dns_qps": 2.0,
            "beacon_interval": 15.0, "beacon_jitter": 0.05, "dga_qps": 1.0},
    "medium": {"scan_pps": 5.0, "attempts_per_min": 6.0, "dns_qps": 0.2,
               "beacon_interval": 45.0, "beacon_jitter": 0.25, "dga_qps": 0.2},
    "high": {"scan_pps": 0.2, "attempts_per_min": 2.0, "dns_qps": 0.05,
             "beacon_interval": 120.0, "beacon_jitter": 0.6, "dga_qps": 0.02},
}
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
USERS = ["root", "admin", "ubuntu", "test", "oracle", "postgres", "deploy", "pi"]
WORDS = ["mail", "update", "cloud", "portal", "intranet", "wiki", "calendar", "files", "login",
         "news", "static", "api", "docs", "support", "office", "backup", "monitor", "mirror"]
TLDS = ["com", "net", "org", "tn"]
FILES = {"pcap": "capture.pcap", "auth": "auth.log", "evtx": "security.xml", "truth": "ground_truth.json"}


def load_scenario(path: str | Path) -> dict:
    p = Path(path)
    try:
        sc = yaml.safe_load(p.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RuleError(f"cannot read scenario {p}: {exc}") from exc
    if not isinstance(sc, dict) or "id" not in sc:
        raise RuleError(f"scenario {p}: must be a mapping with an 'id'")
    if sc.get("stealth", "low") not in STEALTH:
        raise RuleError(f"scenario {sc['id']}: stealth must be one of {list(STEALTH)}")
    return sc


def _ports(spec) -> list[int]:
    if isinstance(spec, list):
        return [int(x) for x in spec]
    a, _, b = str(spec).partition("-")
    return list(range(int(a), int(b or a) + 1))


class _Sim:
    def __init__(self, sc: dict):
        self.sc = sc
        self.rng = random.Random(int(sc.get("seed", 1)))
        self.t0 = parse_iso(sc.get("start", "2026-11-24T10:00:00Z"))
        self.cursor = self.t0
        self.rates = STEALTH[sc.get("stealth", "low")]
        self.attacker = sc.get("attacker", "10.0.0.5")
        self.victim = sc.get("victim", "10.0.0.20")
        self.win_victim = sc.get("windows_victim", "10.0.0.30")
        self.dns_server = sc.get("dns_server", "10.0.0.2")
        self.host = sc.get("linux_host", "linux-lab")
        self.pcap: list[tuple[datetime, dict, str | None]] = []
        self.auth: list[tuple[datetime, str, str | None]] = []
        self.evtx: list[tuple[datetime, dict, str | None]] = []
        self.labels: list[dict] = []

    # -- helpers
    def gap(self, rate_per_sec: float) -> float:
        return (1.0 / rate_per_sec) * self.rng.uniform(0.8, 1.2)

    def add_syn(self, t, src, dst, port, label=None):
        self.pcap.append((t, {"kind": "syn", "src": src, "dst": dst, "port": port,
                              "sport": self.rng.randint(1024, 65535)}, label))

    def add_dns(self, t, src, name, label=None, qtype="A"):
        self.pcap.append((t, {"kind": "dns", "src": src, "dst": self.dns_server, "name": name,
                              "sport": self.rng.randint(1024, 65535), "qtype": qtype}, label))

    def add_auth(self, t, ok: bool, user, ip, label=None):
        t = t.replace(microsecond=0)
        mon, day, hms = MONTHS[t.month - 1], t.day, t.strftime("%H:%M:%S")
        pid = self.rng.randint(1000, 60000)
        port = self.rng.randint(1024, 65535)
        if ok:
            msg = f"Accepted password for {user} from {ip} port {port} ssh2"
        else:
            inv = "invalid user " if user not in ("root", "admin", "ubuntu") else ""
            msg = f"Failed password for {inv}{user} from {ip} port {port} ssh2"
        self.auth.append((t, f"{mon} {day:2d} {hms} {self.host} sshd[{pid}]: {msg}", label))

    def add_evtx(self, t, ok: bool, user, ip, logon, label=None):
        self.evtx.append((t, {"eid": 4624 if ok else 4625, "user": user, "ip": ip, "logon": logon}, label))

    def new_label(self, kind, attack, src, target, start, end):
        lab = {"id": f"L{len(self.labels) + 1}", "kind": kind, "attack": attack, "src_ip": src,
               "target": target, "start": to_iso(start), "end": to_iso(end), "refs": []}
        self.labels.append(lab)
        return lab["id"]

    # -- attack steps
    def step_port_scan(self, s):
        src, dst = s.get("src", self.attacker), s.get("target", self.victim)
        pps = float(s.get("ports_per_sec", self.rates["scan_pps"]))
        ports = _ports(s.get("ports", "1-1024"))
        t = self.cursor
        start = t
        times = []
        for _ in ports:
            times.append(t)
            t += timedelta(seconds=self.gap(pps))
        lab = self.new_label("port_scan", "T1046", src, dst, start, times[-1])
        for p, tt in zip(ports, times):
            self.add_syn(tt, src, dst, p, lab)
        return times[-1]

    def _bruteforce(self, s, kind):
        src = s.get("src", self.attacker)
        n = int(s.get("attempts", 40))
        rpm = float(s.get("rate_per_min", self.rates["attempts_per_min"]))
        t = self.cursor
        start = t
        times = []
        for _ in range(n):
            times.append(t)
            t += timedelta(seconds=self.gap(rpm / 60.0))
        target = s.get("target", self.victim if kind == "ssh" else self.win_victim)
        lab = self.new_label(f"{kind}_bruteforce", "T1110", src, target, start, times[-1])
        users = s.get("usernames", USERS)
        for tt in times:
            user = self.rng.choice(users)
            if kind == "ssh":
                self.add_auth(tt, False, user, src, lab)
            else:
                self.add_syn(tt, src, target, 3389, lab)
                self.add_evtx(tt, False, user, src, 10, lab)
        return times[-1]

    def step_ssh_bruteforce(self, s):
        return self._bruteforce(s, "ssh")

    def step_rdp_bruteforce(self, s):
        return self._bruteforce(s, "rdp")

    def step_ssh_success(self, s):
        src, t = s.get("src", self.attacker), self.cursor + timedelta(seconds=3)
        lab = self.new_label("compromise", "T1078", src, self.victim, t, t)
        self.add_auth(t, True, s.get("user", "admin"), src, lab)
        return t

    def step_rdp_success(self, s):
        src, t = s.get("src", self.attacker), self.cursor + timedelta(seconds=3)
        target = s.get("target", self.win_victim)
        lab = self.new_label("compromise", "T1078", src, target, t, t)
        self.add_syn(t, src, target, 3389, lab)
        self.add_evtx(t, True, s.get("user", "administrator"), src, 10, lab)
        return t

    def step_dns_tunnel(self, s):
        src = s.get("src", self.victim)
        domain = s.get("domain", "example.net")
        n = int(s.get("queries", 30))
        qps = float(s.get("qps", self.rates["dns_qps"]))
        t = self.cursor
        start = t
        times = []
        for _ in range(n):
            times.append(t)
            t += timedelta(seconds=self.gap(qps))
        lab = self.new_label("dns_tunnel", "T1071.004", src, self.dns_server, start, times[-1])
        alphabet = "abcdefghijklmnopqrstuvwxyz234567"
        for tt in times:
            label = "".join(self.rng.choice(alphabet) for _ in range(self.rng.randint(22, 30)))
            self.add_dns(tt, src, f"{label}.{domain}", lab)
        return times[-1]

    def step_beacon(self, s):
        """Regular connections to a C2 server. jitter is the +/- fraction of the interval."""
        src, dst = s.get("src", self.victim), s.get("dst", "203.0.113.50")
        port = int(s.get("port", 443))
        interval = float(s.get("interval", self.rates["beacon_interval"]))
        jitter = float(s.get("jitter", self.rates["beacon_jitter"]))
        n = int(s.get("count", 20))
        t = self.cursor
        times = []
        for _ in range(n):
            times.append(t)
            t += timedelta(seconds=interval * (1 + self.rng.uniform(-jitter, jitter)))
        lab = self.new_label("beaconing", "T1071.001", src, dst, times[0], times[-1])
        for tt in times:
            self.add_syn(tt, src, dst, port, lab)
        return times[-1]

    def step_dga(self, s):
        """Malware resolving many random-looking domains."""
        src = s.get("src", self.victim)
        n = int(s.get("queries", 40))
        qps = float(s.get("qps", self.rates["dga_qps"]))
        t = self.cursor
        times = []
        for _ in range(n):
            times.append(t)
            t += timedelta(seconds=self.gap(qps))
        lab = self.new_label("dga", "T1568.002", src, self.dns_server, times[0], times[-1])
        for tt in times:
            name = "".join(self.rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(self.rng.randint(10, 16)))
            self.add_dns(tt, src, f"{name}.{self.rng.choice(['com', 'net', 'info', 'biz'])}", lab)
        return times[-1]

    # -- benign background
    def background(self, bg: dict, span: tuple[datetime, datetime]):
        a, b = span
        total = max((b - a).total_seconds(), 60.0)

        def when(margin=30.0):
            return a + timedelta(seconds=self.rng.uniform(0, max(total - margin, 1.0)))

        def host():
            return f"10.0.0.{self.rng.randint(50, 99)}"

        for _ in range(int(bg.get("users_mistyping", 0))):  # SSH users who mistype a password
            t, ip, user = when(), host(), self.rng.choice(["alice", "bob", "carol", "dave"])
            for _ in range(self.rng.randint(1, 3)):
                self.add_auth(t, False, user, ip)
                t += timedelta(seconds=self.rng.uniform(3, 8))
            self.add_auth(t, True, user, ip)
        for _ in range(int(bg.get("windows_logons", 0))):  # interactive and network logons
            t, ip = when(), host()
            user = self.rng.choice(["alice", "bob", "carol", "dave"])
            if self.rng.random() < 0.15:
                self.add_evtx(t, False, user, ip, 2)
                t += timedelta(seconds=5)
            self.add_evtx(t, True, user, ip, self.rng.choice([2, 3]))
        for _ in range(int(bg.get("normal_dns", 0))):
            name = f"{self.rng.choice(WORDS)}.{self.rng.choice(WORDS)}.{self.rng.choice(TLDS)}"
            self.add_dns(when(2), host(), name)
        for _ in range(int(bg.get("cdn_noise", 0))):  # random-looking but legitimate names
            h = "".join(self.rng.choice("0123456789abcdef") for _ in range(self.rng.randint(14, 20)))
            self.add_dns(when(2), host(), f"{h}.cloudfront.net")
        for _ in range(int(bg.get("web_traffic", 0))):
            self.add_syn(when(2), host(), f"203.0.113.{self.rng.randint(1, 250)}",
                         self.rng.choice([80, 443]))
        for _ in range(int(bg.get("keepalive", 0))):  # legitimate periodic traffic
            h = host()
            for dst, port, every, jit in (("10.0.0.200", 8443, 60.0, 0.02),  # internal monitoring agent
                                          ("203.0.113.99", 443, 120.0, 0.02),  # chat keep-alive (allowlisted)
                                          ("203.0.113.80", 443, 900.0, 0.01)):  # slow update check
                t = a + timedelta(seconds=self.rng.uniform(0, every))
                while t < b:
                    self.add_syn(t, h, dst, port)
                    t += timedelta(seconds=every * (1 + self.rng.uniform(-jit, jit)))
        for _ in range(int(bg.get("txt_lookups", 0))):  # mail servers checking SPF/DKIM: short TXT names
            h = host()
            t = when(30)
            for _ in range(self.rng.randint(3, 12)):
                self.add_dns(t, h, f"{self.rng.choice(WORDS)}.{self.rng.choice(TLDS)}", qtype="TXT")
                t += timedelta(seconds=self.rng.uniform(0.5, 3))
        for _ in range(int(bg.get("admin_sweeps", 0))):  # authorized admin tool probing SMB across a subnet
            h = host()
            t = when(60)
            for i in range(self.rng.randint(12, 25)):
                self.add_syn(t + timedelta(seconds=i), h, f"10.0.1.{i + 1}", 445)
        for _ in range(int(bg.get("cron_noise", 0))):  # unrelated syslog lines
            t = when().replace(microsecond=0)
            self.auth.append((t, f"{MONTHS[t.month - 1]} {t.day:2d} {t.strftime('%H:%M:%S')} "
                                 f"{self.host} CRON[{self.rng.randint(1000, 9999)}]: session opened", None))


def _write_pcap(records, path: Path):
    from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, wrpcap

    pkts = []
    for t, d, _ in records:
        if d["kind"] == "syn":
            pkt = Ether() / IP(src=d["src"], dst=d["dst"]) / TCP(sport=d["sport"], dport=d["port"], flags="S")
        else:
            pkt = Ether() / IP(src=d["src"], dst=d["dst"]) / UDP(sport=d["sport"], dport=53) / DNS(
                rd=1, qd=DNSQR(qname=d["name"], qtype=d.get("qtype", "A")))
        pkt.time = t.timestamp()
        pkts.append(pkt)
    wrpcap(str(path), pkts)


def _evtx_xml(i: int, t: datetime, d: dict) -> str:
    ts = t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        '<Provider Name="Microsoft-Windows-Security-Auditing"/>'
        f'<EventID>{d["eid"]}</EventID><TimeCreated SystemTime="{ts}"/>'
        f'<EventRecordID>{i}</EventRecordID><Computer>WIN-LAB</Computer></System><EventData>'
        f'<Data Name="TargetUserName">{d["user"]}</Data><Data Name="LogonType">{d["logon"]}</Data>'
        f'<Data Name="IpAddress">{d["ip"]}</Data></EventData></Event>')


def _build(scenario):
    sc = scenario if isinstance(scenario, dict) else load_scenario(scenario)
    sim = _Sim(sc)
    steps = sc.get("steps") or []
    for step in steps:
        fn = getattr(sim, f"step_{step.get('type')}", None)
        if fn is None:
            raise RuleError(f"scenario {sc['id']}: unknown step type '{step.get('type')}'")
        end = fn(step)
        sim.cursor = end + timedelta(seconds=float(step.get("gap", 10)))
    end_all = sim.cursor if steps else sim.t0 + timedelta(seconds=float(sc.get("duration", 3600)))
    if sc.get("background"):
        sim.background(sc["background"], (sim.t0, max(end_all, sim.t0 + timedelta(seconds=120))))
    refs: dict[str, list[str]] = {}

    def finalize(records, source):
        records.sort(key=lambda r: r[0])
        for i, (_, _, label) in enumerate(records, start=1):
            if label:
                refs.setdefault(label, []).append(f"{source}:{i}")
        return records

    pcap = finalize(sim.pcap, "pcap")
    auth = finalize(sim.auth, "auth.log")
    evtx = finalize(sim.evtx, "evtx")
    for lab in sim.labels:
        lab["refs"] = refs.get(lab["id"], [])
    truth = {"scenario_id": sc["id"], "seed": sc.get("seed", 1), "stealth": sc.get("stealth", "low"),
             "start": to_iso(sim.t0), "files": FILES, "labels": sim.labels}
    return sim, pcap, auth, evtx, truth


def simulate(scenario: dict | str | Path, out_dir: str | Path) -> dict:
    """Generate the files of a scenario into out_dir and return the ground truth."""
    sim, pcap, auth, evtx, truth = _build(scenario)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if pcap:
        _write_pcap(pcap, out / FILES["pcap"])
    (out / FILES["auth"]).write_text("".join(f"{line}\n" for _, line, _ in auth), encoding="utf-8")
    (out / FILES["evtx"]).write_text(
        "".join(_evtx_xml(i, t, d) + "\n" for i, (t, d, _) in enumerate(evtx, start=1)), encoding="utf-8")
    (out / FILES["truth"]).write_text(json.dumps(truth, indent=2), encoding="utf-8")
    return truth


def simulate_events(scenario: dict | str | Path) -> tuple[list[Event], dict]:
    """Same scenario as simulate(), but returns normalized events in memory (no files).

    Used by `blindspots` for fast parameter sweeps. Event numbering matches the files.
    """
    sim, pcap, auth, evtx, truth = _build(scenario)
    events: list[Event] = []
    for i, (t, d, _) in enumerate(pcap, start=1):
        if d["kind"] == "syn":
            events.append(Event(t, "pcap", "tcp_syn", d["src"], d["dst"], d["port"], index=i))
        else:
            events.append(Event(t, "pcap", "dns_query", d["src"], d["dst"], 53, value=d["name"].lower(), index=i))
    evs, _ = parse_authlog_lines([line for _, line, _ in auth], sim.t0.year)
    events.extend(evs)
    for i, (t, d, _) in enumerate(evtx, start=1):
        events.append(Event(t, "evtx", "auth_success" if d["eid"] == 4624 else "auth_failure", d["ip"],
                            user=d["user"], logon_type=d["logon"], index=i))
    events.sort(key=lambda e: e.ts)
    return events, truth
