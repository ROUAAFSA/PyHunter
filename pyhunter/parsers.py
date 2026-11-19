"""Parsers: PCAP, auth.log and EVTX (binary or XML export) into normalized events."""
from __future__ import annotations

import re
import struct
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from .schema import Event, ParseError, parse_iso

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


# --------------------------------------------------------------------------- PCAP
def parse_pcap(path: str | Path) -> tuple[list[Event], dict]:
    """Read a PCAP with scapy: TCP SYN (no ACK) and DNS queries become events."""
    p = Path(path)
    if not p.exists():
        raise ParseError(f"PCAP not found: {p}")
    if p.stat().st_size == 0:
        raise ParseError(f"PCAP is empty: {p}")
    from scapy.all import DNSQR, DNS, IP, TCP, UDP, PcapReader  # lazy: scapy import is slow
    from scapy.error import Scapy_Exception

    events: list[Event] = []
    total = 0
    try:
        with PcapReader(str(p)) as reader:
            for i, pkt in enumerate(reader, start=1):
                total = i
                if IP not in pkt:
                    continue
                ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc)
                ip = pkt[IP]
                if TCP in pkt:
                    flags = int(pkt[TCP].flags)
                    if flags & 0x02 and not flags & 0x10:  # SYN without ACK
                        events.append(Event(ts, "pcap", "tcp_syn", ip.src, ip.dst,
                                            int(pkt[TCP].dport), index=i))
                elif UDP in pkt and DNS in pkt and DNSQR in pkt and pkt[DNS].qr == 0:
                    raw = pkt[DNSQR].qname
                    name = raw.decode(errors="replace") if isinstance(raw, bytes) else str(raw)
                    events.append(Event(ts, "pcap", "dns_query", ip.src, ip.dst,
                                        int(pkt[UDP].dport), value=name.rstrip(".").lower(), index=i))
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


def parse_authlog_lines(lines, year: int) -> tuple[list[Event], dict]:
    """Parse sshd lines (iterable of str). Malformed lines are counted and skipped."""
    events: list[Event] = []
    malformed = 0
    total = 0
    for n, raw in enumerate(lines, start=1):
        line = raw.rstrip("\n")
        if not line.strip():
            continue
        total += 1
        m = _LINE.match(line)
        if not m or m["mon"] not in MONTHS:
            malformed += 1
            continue
        if m["proc"] != "sshd":
            continue
        try:
            hh, mm, ss = (int(x) for x in m["time"].split(":"))
            ts = datetime(year, MONTHS[m["mon"]], int(m["day"]), hh, mm, ss, tzinfo=timezone.utc)
        except ValueError:
            malformed += 1
            continue
        msg = m["msg"]
        f = _FAIL.search(msg)
        if f:
            events.append(Event(ts, "auth.log", "auth_failure", f["ip"], user=f["user"], index=n))
            continue
        o = _OK.search(msg)
        if o:
            events.append(Event(ts, "auth.log", "auth_success", o["ip"], user=o["user"], index=n))
    return events, {"lines": total, "malformed": malformed, "events": len(events)}


def parse_authlog(path: str | Path, year: int | None = None) -> tuple[list[Event], dict]:
    p = Path(path)
    if not p.exists():
        raise ParseError(f"log not found: {p}")
    year = year or datetime.now(timezone.utc).year
    with open(p, encoding="utf-8", errors="replace") as fh:
        events, stats = parse_authlog_lines(fh, year)
    if stats["lines"] == 0:
        raise ParseError(f"log is empty: {p}")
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
