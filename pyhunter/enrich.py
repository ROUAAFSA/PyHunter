"""IOC enrichment with VirusTotal, a local JSON cache and an offline mode.

Rules: offline mode never touches the network; a network failure falls back to the
cache; an IOC that cannot be enriched is marked 'not_enriched' and never fails the run.
"""
from __future__ import annotations

import ipaddress
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

from .schema import Alert

VT_URL = "https://www.virustotal.com/api/v3/{kind}/{value}"


def default_cache_path() -> Path:
    return Path(os.environ.get("PYHUNTER_CACHE", Path.home() / ".pyhunter" / "vt_cache.json"))


def _vt_fetch(kind: str, value: str, api_key: str, timeout: float) -> dict:
    req = urllib.request.Request(VT_URL.format(kind=kind, value=value), headers={"x-apikey": api_key})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https host)
        body = json.load(resp)
    stats = body["data"]["attributes"]["last_analysis_stats"]
    return {"malicious": int(stats.get("malicious", 0)), "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0))}


class Enricher:
    def __init__(self, cache_path: str | Path | None = None, offline: bool = False,
                 api_key: str | None = None, fetcher: Callable[[str, str], dict] | None = None,
                 timeout: float = 10.0, retries: int = 1):
        self.cache_path = Path(cache_path) if cache_path else default_cache_path()
        self.offline = offline
        self.api_key = api_key if api_key is not None else os.environ.get("VT_API_KEY")
        self.timeout, self.retries = timeout, retries
        self._fetcher = fetcher
        self.cache: dict = {}
        if self.cache_path.exists():
            try:
                self.cache = json.loads(self.cache_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.cache = {}

    def _save(self):
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(self.cache, indent=2), encoding="utf-8")
        except OSError:
            pass

    def _fetch(self, kind: str, value: str) -> dict:
        if self._fetcher:
            return self._fetcher(kind, value)
        if not self.api_key:
            raise RuntimeError("no VT_API_KEY set")
        return _vt_fetch(kind, value, self.api_key, self.timeout)

    def lookup(self, ioc_type: str, value: str) -> dict:
        res = {"ioc": value, "type": ioc_type, "status": "not_enriched",
               "malicious": None, "suspicious": None, "note": ""}
        if ioc_type == "ip":
            try:
                if ipaddress.ip_address(value).is_private:
                    res.update(status="skipped_private", note="private address, not sent to VirusTotal")
                    return res
            except ValueError:
                res["note"] = "invalid IP"
                return res
        key = f"{ioc_type}:{value}"
        cached = self.cache.get(key)
        if not self.offline:
            kind = "ip_addresses" if ioc_type == "ip" else "domains"
            last_err = ""
            for attempt in range(self.retries + 1):
                try:
                    stats = self._fetch(kind, value)
                    self.cache[key] = {**stats, "fetched_at": int(time.time())}
                    self._save()
                    res.update(status="enriched", malicious=stats["malicious"],
                               suspicious=stats["suspicious"])
                    return res
                except (urllib.error.URLError, OSError, RuntimeError, KeyError, ValueError) as exc:
                    last_err = str(exc)
            res["note"] = f"lookup failed ({last_err})"
        else:
            res["note"] = "offline mode"
        if cached:
            res.update(status="cached", malicious=cached["malicious"], suspicious=cached["suspicious"])
        return res


def extract_iocs(alerts: list[Alert]) -> list[tuple[str, str]]:
    """Attacker IPs and queried domains from the alerts, without duplicates."""
    seen: dict[tuple[str, str], None] = {}
    for a in alerts:
        if a.src_ip and a.kind != "dns_tunnel":
            seen[("ip", a.src_ip)] = None
        for d in a.details.get("domains", []):
            seen[("domain", d)] = None
    return list(seen)


def enrich_alerts(alerts: list[Alert], enricher: Enricher) -> list[dict]:
    return [enricher.lookup(t, v) for t, v in extract_iocs(alerts)]
