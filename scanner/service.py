"""Glue: run an engine, score its findings, store the result."""
import time

from .config import Config
from .file_inspector import FileInspector, YaraEngine
from .intel import OfflineIntel, OnlineIntel
from .sandbox import quarantined
from .scoring import SUSPICIOUS, make, score
from .storage import ScanStore
from .url_analyzer import UrlAnalyzer


class ScanService:
    def __init__(self, config=Config):
        self.config = config
        self.intel = OfflineIntel(config.IOC_DIR)
        self.online = (OnlineIntel(config.VIRUSTOTAL_API_KEY, config.URLHAUS_AUTH_KEY, config.NETWORK_TIMEOUT)
                       if config.ONLINE_LOOKUPS else None)
        self.yara = YaraEngine(config.RULES_DIR)
        self.files = FileInspector(self.intel, self.yara, self.online)
        self.urls = UrlAnalyzer(self.intel, self.online, config.FOLLOW_REDIRECTS, config.NETWORK_TIMEOUT)
        self.store = ScanStore(config.DATABASE_PATH)

    @property
    def mode(self) -> dict:
        return {"online": bool(self.online), "follow_redirects": self.config.FOLLOW_REDIRECTS,
                "yara": self.yara.available, "yara_note": self.yara.error,
                "virustotal": bool(self.online and self.config.VIRUSTOTAL_API_KEY),
                "urlhaus": bool(self.online and self.config.URLHAUS_AUTH_KEY)}

    def _finish(self, kind, target, findings, details, started, save):
        result = score(findings, self.config.SUSPICIOUS_THRESHOLD, self.config.MALICIOUS_THRESHOLD)
        result.update({"kind": kind, "target": target, "details": details,
                       "findings": [f.to_dict() for f in findings],
                       "duration_ms": round((time.perf_counter() - started) * 1000, 2),
                       "mode": self.mode})
        if save:
            result["id"] = self.store.save(result)
        return result

    def scan_file(self, filename: str, data: bytes, save: bool = True) -> dict:
        started = time.perf_counter()
        av_blocked = None
        with quarantined(data, self.config.QUARANTINE_DIR) as (path, record):
            try:
                with open(path, "rb") as fh:  # analysis reads the quarantined copy as bytes only
                    content = fh.read()
            except OSError as exc:
                # The host antivirus (e.g. Microsoft Defender) removed or locked the
                # copy as soon as it was written. Analyse the in-memory bytes instead.
                content, av_blocked = data, str(exc)
            findings, details = self.files.inspect(filename, content)
        if av_blocked:
            record["host_av_blocked"] = av_blocked
            findings.append(make("host-av", "Host antivirus blocked the quarantined copy (it recognised this file)",
                                 50, force_verdict=SUSPICIOUS))
        details["isolation"] = record           # proves the copy was deleted
        return self._finish("file", filename, findings, details, started, save)

    def scan_url(self, url: str, save: bool = True) -> dict:
        started = time.perf_counter()
        findings, details = self.urls.analyze(url)
        return self._finish("url", url.strip(), findings, details, started, save)
