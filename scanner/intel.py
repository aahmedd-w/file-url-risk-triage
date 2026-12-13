"""Threat-intelligence sources.

OfflineIntel  - local CSV feeds (default; reproducible, no credentials).
OnlineIntel   - optional VirusTotal / URLhaus lookups. Only hashes and URLs
                are sent: uploaded file contents are never uploaded anywhere.
"""
import base64
import csv
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit


def normalise_url(url: str) -> str:
    url = url.strip()
    parts = urlsplit(url if "://" in url else "http://" + url)
    host = (parts.hostname or "").lower()
    path = parts.path or "/"
    query = ("?" + parts.query) if parts.query else ""
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme.lower()}://{host}{port}{path}{query}"


class OfflineIntel:
    def __init__(self, ioc_dir: Path):
        self.ioc_dir = Path(ioc_dir)
        self.hashes = {}   # sha256 or md5 -> record
        self.urls = {}     # normalised url -> record
        self.hosts = {}    # host -> record
        self.allowlist = set()
        self.reload()

    def reload(self):
        self.hashes.clear(); self.urls.clear(); self.hosts.clear(); self.allowlist.clear()
        hash_file = self.ioc_dir / "hash_iocs.csv"
        if hash_file.exists():
            for row in _read_csv(hash_file):
                rec = {"label": row.get("label", ""), "source": row.get("source", "local")}
                for key in ("sha256", "md5"):
                    if row.get(key):
                        self.hashes[row[key].strip().lower()] = rec
        url_file = self.ioc_dir / "url_iocs.csv"
        if url_file.exists():
            for row in _read_csv(url_file):
                rec = {"threat": row.get("threat", ""), "source": row.get("source", "local")}
                if row.get("url"):
                    self.urls[normalise_url(row["url"])] = rec
                if row.get("host"):
                    self.hosts[row["host"].strip().lower()] = rec
        allow = self.ioc_dir / "allowlist.txt"
        if allow.exists():
            for line in allow.read_text(encoding="utf-8").splitlines():
                line = line.strip().lower()
                if line and not line.startswith("#"):
                    self.allowlist.add(line)

    def lookup_hash(self, *hashes: str) -> Optional[dict]:
        for h in hashes:
            if h and h.lower() in self.hashes:
                return self.hashes[h.lower()]
        return None

    def lookup_url(self, url: str) -> Optional[dict]:
        norm = normalise_url(url)
        if norm in self.urls:
            return {**self.urls[norm], "match": "exact URL"}
        host = (urlsplit(norm).hostname or "").lower()
        if host in self.hosts:
            return {**self.hosts[host], "match": "host"}
        return None

    def is_allowlisted(self, registered_domain: str) -> bool:
        return registered_domain.lower() in self.allowlist


def _read_csv(path: Path):
    with open(path, newline="", encoding="utf-8") as fh:
        lines = (l for l in fh if l.strip() and not l.startswith("#"))
        yield from csv.DictReader(lines)


class OnlineIntel:
    """Thin wrappers. Every method returns a dict or None and never raises."""

    def __init__(self, vt_key: str = "", urlhaus_key: str = "", timeout: float = 6.0):
        self.vt_key, self.urlhaus_key, self.timeout = vt_key, urlhaus_key, timeout

    def _get(self, url, **kw):
        import requests
        return requests.get(url, timeout=self.timeout, **kw)

    def _post(self, url, **kw):
        import requests
        return requests.post(url, timeout=self.timeout, **kw)

    def virustotal_file(self, sha256: str) -> Optional[dict]:
        if not self.vt_key:
            return None
        try:
            r = self._get(f"https://www.virustotal.com/api/v3/files/{sha256}",
                          headers={"x-apikey": self.vt_key})
            if r.status_code == 404:
                return {"known": False}
            r.raise_for_status()
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            return {"known": True, **stats}
        except Exception as exc:  # network/API problems must not break a scan
            return {"error": str(exc)}

    def virustotal_url(self, url: str) -> Optional[dict]:
        if not self.vt_key:
            return None
        try:
            url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            r = self._get(f"https://www.virustotal.com/api/v3/urls/{url_id}",
                          headers={"x-apikey": self.vt_key})
            if r.status_code == 404:
                return {"known": False}
            r.raise_for_status()
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            return {"known": True, **stats}
        except Exception as exc:
            return {"error": str(exc)}

    def urlhaus_url(self, url: str) -> Optional[dict]:
        if not self.urlhaus_key:
            return None
        try:
            r = self._post("https://urlhaus-api.abuse.ch/v1/url/",
                           data={"url": url}, headers={"Auth-Key": self.urlhaus_key})
            r.raise_for_status()
            j = r.json()
            if j.get("query_status") != "ok":
                return {"known": False}
            return {"known": True, "threat": j.get("threat"), "url_status": j.get("url_status")}
        except Exception as exc:
            return {"error": str(exc)}

    def urlhaus_hash(self, sha256: str) -> Optional[dict]:
        if not self.urlhaus_key:
            return None
        try:
            r = self._post("https://urlhaus-api.abuse.ch/v1/payload/",
                           data={"sha256_hash": sha256}, headers={"Auth-Key": self.urlhaus_key})
            r.raise_for_status()
            j = r.json()
            if j.get("query_status") != "ok":
                return {"known": False}
            return {"known": True, "signature": j.get("signature"), "file_type": j.get("file_type")}
        except Exception as exc:
            return {"error": str(exc)}
