"""Bounded packet capture to a PCAP file (like tcpdump or Wireshark's recording).

This is deliberately NOT continuous live detection: the capture ends after a duration or a
packet count, and the file is analyzed afterwards with `pyhunter analyze`. Capturing needs
root (Linux/macOS) or Administrator with Npcap (Windows) and must only be done on your own
isolated lab network: captures can contain other people's data.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable

from scapy.error import Scapy_Exception

from .schema import PyHunterError, sha256_file

MAX_DURATION = 3600
MAX_PACKETS = 1_000_000


class CaptureError(PyHunterError):
    pass


def list_interfaces() -> list[dict]:
    """Interfaces as {name, description, ip}. On Windows the name looks like \\Device\\NPF_{GUID};
    scapy also accepts the friendly description, which is easier to type."""
    from scapy.all import conf

    out = []
    for iface in conf.ifaces.values():
        out.append({"name": str(getattr(iface, "name", "")),
                    "description": str(getattr(iface, "description", "") or ""),
                    "ip": str(getattr(iface, "ip", "") or "")})
    return out


_VIRTUAL = ("miniport", "bluetooth", "teredo", "6to4", "isatap", "kernel debug", "wi-fi direct",
            "virtual wifi", "pseudo")


def classify_interface(i: dict) -> tuple[int, str]:
    """(rank, note): 0 = recommended, 1 = usable, 2 = virtual or disconnected (usually silent)."""
    text = f"{i.get('name', '')} {i.get('description', '')}".lower()
    ip = i.get("ip", "") or ""
    if "loopback" in text or ip.startswith("127."):
        return 1, "loopback: only traffic of this machine itself"
    if any(k in text for k in _VIRTUAL):
        return 2, "virtual adapter, usually carries no traffic"
    if not ip or ip.startswith("169.254."):
        return 2, "no IP address: not connected"
    return 0, "recommended"


def rank_interfaces(ifaces: list[dict]) -> list[dict]:
    """Interfaces with a 'rank' and a 'note', best candidates first."""
    out = []
    for i in ifaces:
        rank, note = classify_interface(i)
        out.append({**i, "rank": rank, "note": note})
    return sorted(out, key=lambda x: x["rank"])


def capture(iface: str, duration: float, out: str | Path, max_packets: int = 100_000,
            bpf: str | None = None, lab_confirmed: bool = False,
            sniffer: Callable[..., list] | None = None) -> dict:
    """Record packets from `iface` into `out`; returns a summary with the file's SHA-256."""
    if not lab_confirmed:
        raise CaptureError("refusing to capture without --lab: confirm that this is your own isolated "
                           "lab network and that you are authorized to record its traffic")
    if not 1 <= duration <= MAX_DURATION:
        raise CaptureError(f"--duration must be between 1 and {MAX_DURATION} seconds")
    if not 1 <= max_packets <= MAX_PACKETS:
        raise CaptureError(f"--max-packets must be between 1 and {MAX_PACKETS}")
    if sniffer is None:
        from scapy.all import sniff as sniffer  # type: ignore[assignment]
    started = time.time()
    try:
        packets = sniffer(iface=iface, timeout=duration, count=max_packets, filter=bpf, store=True)
    except PermissionError as exc:
        raise CaptureError("permission denied: run as root (Linux/macOS) or Administrator with Npcap "
                           "installed (Windows)") from exc
    except Scapy_Exception as exc:
        hint = " (BPF filters need libpcap, or Npcap on Windows)" if bpf else ""
        raise CaptureError(f"cannot capture on '{iface}': {exc}{hint}") from exc
    except (OSError, ValueError) as exc:
        raise CaptureError(f"cannot capture on '{iface}': {exc}. Try `pyhunter capture --list-interfaces`") from exc
    if len(packets) == 0:
        hint = ""
        if classify_interface({"name": iface, "description": iface, "ip": "x"})[0] == 2:
            hint = (" This looks like a virtual adapter that carries no traffic: choose your Wi-Fi or "
                    "Ethernet adapter (see `pyhunter capture --list-interfaces`).")
        raise CaptureError("no packets captured: check the interface name, the BPF filter, and that "
                           f"traffic flows while recording (browse, ping, run your lab attack).{hint}")
    from scapy.all import wrpcap

    path = Path(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(path), packets)
    return {"out": str(path), "iface": iface, "packets": len(packets),
            "seconds": round(time.time() - started, 1), "filter": bpf, "sha256": sha256_file(path)}
