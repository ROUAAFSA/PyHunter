"""Parsers: PCAP, auth.log and EVTX (binary or XML export) into normalized events."""
from __future__ import annotations

import re
import struct
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .schema import Event, ParseError, parse_iso, parse_tz

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


# --------------------------------------------------------------------------- PCAP
DNS_QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT",
              28: "AAAA", 33: "SRV", 255: "ANY"}


def parse_pcap(path: str | Path) -> tuple[list[Event], dict]:
    """Read a PCAP with scapy (IPv4 and IPv6): TCP SYN (no ACK) and DNS queries (UDP or TCP) become events."""
    p = Path(path)
    if not p.exists():
        raise ParseError(f"PCAP not found: {p}")
    if p.stat().st_size == 0:
        raise ParseError(f"PCAP is empty: {p}")
    from scapy.all import DNSQR, DNS, IP, IPv6, TCP, UDP, PcapReader  # lazy: scapy import is slow
    from scapy.error import Scapy_Exception

    def dns_event(pkt, ts, ip, i, dport):
        if DNS not in pkt or DNSQR not in pkt or pkt[DNS].qr != 0:
            return None
        q = pkt[DNSQR]
        raw = q.qname
        name = raw.decode(errors="replace") if isinstance(raw, bytes) else str(raw)
        qt = DNS_QTYPES.get(int(q.qtype), str(int(q.qtype)))
        return Event(ts, "pcap", "dns_query", ip.src, ip.dst, dport, value=name.rstrip(".").lower(),
                     index=i, qtype=qt)

    events: list[Event] = []
    total = 0
    try:
        with PcapReader(str(p)) as reader:
            for i, pkt in enumerate(reader, start=1):
                total = i
                ip = pkt[IP] if IP in pkt else pkt[IPv6] if IPv6 in pkt else None
                if ip is None:
                    continue
                ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc)
                if TCP in pkt:
                    flags = int(pkt[TCP].flags)
                    if flags & 0x02 and not flags & 0x10:  # SYN without ACK
                        events.append(Event(ts, "pcap", "tcp_syn", ip.src, ip.dst,
                                            int(pkt[TCP].dport), index=i))
                    elif int(pkt[TCP].dport) == 53:  # DNS over TCP (zone transfers, large answers, some tunnels)
                        ev = dns_event(pkt, ts, ip, i, 53)
                        if ev:
                            events.append(ev)
                elif UDP in pkt:
                    ev = dns_event(pkt, ts, ip, i, int(pkt[UDP].dport))
                    if ev:
                        events.append(ev)
    except (Scapy_Exception, OSError, struct.error) as exc:
        raise ParseError(f"cannot read PCAP {p}: {exc}") from exc
    if total == 0:
        raise ParseError(f"PCAP contains no packets: {p}")
    return events, {"packets": total, "events": len(events)}


# ------------------------------------------------------------------------ auth.log
_LINE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+"
    r"(?P<proc>[^\s:\[]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")
_FAIL = re.compile(r"Failed \S+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+")
_OK = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+")
# Username probing and aborted pre-auth sessions (OpenSSH 7.x-9.x wording; check your own log):
#   Invalid user admin from 10.0.0.5 port 4444
#   Connection closed by invalid user admin 10.0.0.5 port 4444 [preauth]
#   Disconnected from authenticating user root 10.0.0.5 port 4444 [preauth]
_PROBE = re.compile(
    r"(?:Invalid user (?P<u1>\S*) from (?P<i1>[0-9a-fA-F:.]+)"
    r"|(?:Connection closed by|Disconnected from) (?:invalid|authenticating) user (?P<u2>\S*) "
    r"(?P<i2>[0-9a-fA-F:.]+) port \d+ \[preauth\])")


# rsyslog high-precision format (default on recent Debian/Kali): 2026-11-24T10:00:01.123456+01:00 host sshd[1]: ...
_ISO_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+(?P<host>\S+)\s+"
    r"(?P<proc>[^\s:\[]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")


def _iso_log_ts(text: str, tz) -> datetime:
    t = text.replace(",", ".").replace(" ", "T")
    t = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", t)
    has_tz = t.endswith("Z") or re.search(r"[+-]\d\d:\d\d$", t) is not None
    dt = parse_iso(t)
    return dt if has_tz else dt.replace(tzinfo=tz).astimezone(timezone.utc)


def parse_authlog_lines(lines, year: int, tz=timezone.utc) -> tuple[list[Event], dict]:
    """Parse sshd lines (iterable of str). Both syslog timestamp styles are accepted.

    Classic lines ('Nov 24 10:00:01') have no year and no zone: `year` and `tz` (the log host's
    UTC offset) complete them. ISO lines carry both. Malformed lines are counted and skipped.
    """
    events: list[Event] = []
    malformed = 0
    total = 0
    prev_month = 0
    for n, raw in enumerate(lines, start=1):
        line = raw.rstrip("\n")
        if not line.strip():
            continue
        total += 1
        try:
            m = _LINE.match(line)
            if m and m["mon"] in MONTHS:
                hh, mm, ss = (int(x) for x in m["time"].split(":"))
                if MONTHS[m["mon"]] < prev_month:  # Dec -> Jan: the log crossed New Year
                    year += 1
                prev_month = MONTHS[m["mon"]]
                ts = datetime(year, MONTHS[m["mon"]], int(m["day"]), hh, mm, ss,
                              tzinfo=tz).astimezone(timezone.utc)
                proc, msg = m["proc"], m["msg"]
            else:
                iso = _ISO_LINE.match(line)
                if not iso:
                    malformed += 1
                    continue
                ts = _iso_log_ts(iso["ts"], tz)
                proc, msg = iso["proc"], iso["msg"]
        except ValueError:
            malformed += 1
            continue
        if proc != "sshd":
            continue
        f = _FAIL.search(msg)
        if f:
            events.append(Event(ts, "auth.log", "auth_failure", f["ip"], user=f["user"], index=n))
            continue
        o = _OK.search(msg)
        if o:
            events.append(Event(ts, "auth.log", "auth_success", o["ip"], user=o["user"], index=n))
            continue
        pr = _PROBE.search(msg)
        if pr:
            events.append(Event(ts, "auth.log", "auth_probe", pr["i1"] or pr["i2"],
                                user=pr["u1"] or pr["u2"] or None, index=n))
    return events, {"lines": total, "malformed": malformed, "events": len(events)}


def parse_authlog(path: str | Path, year: int | None = None, tz=None) -> tuple[list[Event], dict]:
    p = Path(path)
    if not p.exists():
        raise ParseError(f"log not found: {p}")
    zone = parse_tz(tz) if not isinstance(tz, timezone) else tz
    now = datetime.now(timezone.utc)
    with open(p, encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    events, stats = parse_authlog_lines(lines, year or now.year, zone)
    if year is None and events and max(e.ts for e in events) > now + timedelta(days=1):
        # no --year and the log would end in the future: it is last year's log (e.g. December read in January)
        events, stats = parse_authlog_lines(lines, now.year - 1, zone)
    if stats["lines"] == 0:
        raise ParseError(f"log is empty: {p}")
    if stats["malformed"] and not events:
        raise ParseError(f"no readable sshd lines in {p} ({stats['malformed']} lines in an unknown format)")
    return events, stats


# ---------------------------------------------------------------------------- EVTX
def _strip_ns(tag: str) -> str:
    return tag.split("}")[-1]


def _event_from_xml(xml: str, fallback_index: int) -> Event | None:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    system = next((c for c in root if _strip_ns(c.tag) == "System"), None)
    data = next((c for c in root if _strip_ns(c.tag) == "EventData"), None)
    if system is None:
        return None
    eid = rec = ts = None
    for c in system:
        name = _strip_ns(c.tag)
        if name == "EventID":
            eid = (c.text or "").strip()
        elif name == "EventRecordID":
            rec = (c.text or "").strip()
        elif name == "TimeCreated":
            ts = c.attrib.get("SystemTime")
    if eid not in ("4625", "4624") or not ts:
        return None
    fields = {}
    if data is not None:
        for d in data:
            if _strip_ns(d.tag) == "Data" and d.attrib.get("Name"):
                fields[d.attrib["Name"]] = (d.text or "").strip()
    ip = fields.get("IpAddress")
    if ip in (None, "", "-"):
        return None
    try:
        logon = int(fields["LogonType"]) if fields.get("LogonType") else None
        index = int(rec) if rec else fallback_index
        when = parse_iso(ts)
    except ValueError:
        return None
    return Event(when, "evtx", "auth_failure" if eid == "4625" else "auth_success", ip,
                 user=fields.get("TargetUserName"), logon_type=logon, index=index)


def parse_evtx(path: str | Path) -> tuple[list[Event], dict]:
    """Parse a binary .evtx (python-evtx) or its XML export; keeps events 4624/4625."""
    p = Path(path)
    if not p.exists():
        raise ParseError(f"EVTX not found: {p}")
    head = p.read_bytes()[:8]
    if not head:
        raise ParseError(f"EVTX is empty: {p}")
    xml_records: list[str] = []
    if head == b"ElfFile\x00":
        try:
            from Evtx.Evtx import Evtx  # python-evtx

            with Evtx(str(p)) as log:
                xml_records = [rec.xml() for rec in log.records()]
        except Exception as exc:  # python-evtx raises several exception types
            raise ParseError(f"cannot read EVTX {p}: {exc}") from exc
    else:
        text = p.read_text(encoding="utf-8", errors="replace")
        xml_records = re.findall(r"<Event[\s>].*?</Event>", text, flags=re.S)
        if not xml_records:
            raise ParseError(f"no <Event> records found in {p}")
    events = []
    skipped = 0
    for i, xml in enumerate(xml_records, start=1):
        ev = _event_from_xml(xml, i)
        if ev:
            events.append(ev)
        else:
            skipped += 1
    return events, {"records": len(xml_records), "skipped": skipped, "events": len(events)}


# ------------------------------------------------------------------ type detection
def is_evtx(path: str | Path) -> bool:
    p = Path(path)
    if not p.exists():
        raise ParseError(f"file not found: {p}")
    with open(p, "rb") as fh:
        chunk = fh.read(4096)
    return chunk[:8] == b"ElfFile\x00" or b"<Event" in chunk
