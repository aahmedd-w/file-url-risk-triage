"""Central configuration.

Every value can be overridden with an environment variable so the same code
runs offline (default, reproducible) or online (optional threat-intel lookups).
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _flag(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


class Config:
    # --- storage -----------------------------------------------------------
    DATABASE_PATH = Path(os.environ.get("TRIAGE_DB", BASE_DIR / "instance" / "scans.db"))
    # Isolated working area for uploaded files. Files live here only while
    # being scanned and are deleted straight after.
    QUARANTINE_DIR = Path(os.environ.get("TRIAGE_QUARANTINE", BASE_DIR / "instance" / "quarantine"))
    MAX_UPLOAD_MB = int(os.environ.get("TRIAGE_MAX_UPLOAD_MB", "25"))

    # --- detection data ----------------------------------------------------
    RULES_DIR = BASE_DIR / "rules"
    IOC_DIR = BASE_DIR / "data" / "ioc"

    # --- classification thresholds (risk score 0-100) ---------------------
    SUSPICIOUS_THRESHOLD = int(os.environ.get("TRIAGE_SUSPICIOUS_AT", "30"))
    MALICIOUS_THRESHOLD = int(os.environ.get("TRIAGE_MALICIOUS_AT", "70"))

    # --- optional online features (OFF by default) ------------------------
    # Offline mode is the default so results are reproducible without
    # private credentials and nothing contacts suspicious hosts.
    ONLINE_LOOKUPS = _flag("TRIAGE_ONLINE", False)
    VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")
    URLHAUS_AUTH_KEY = os.environ.get("URLHAUS_AUTH_KEY", "")
    # Following redirects means connecting to the submitted URL. Keep this
    # off unless your supervisor has approved it.
    FOLLOW_REDIRECTS = _flag("TRIAGE_FOLLOW_REDIRECTS", False)
    NETWORK_TIMEOUT = float(os.environ.get("TRIAGE_TIMEOUT", "6"))

    SECRET_KEY = os.environ.get("TRIAGE_SECRET", "dev-only-change-me")
