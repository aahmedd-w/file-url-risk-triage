"""Isolated handling of uploaded files.

The uploaded file is:
  * written to a fresh, random directory inside the quarantine area,
  * given a random name with NO extension, so it cannot be opened or run by
    double-clicking,
  * marked read-only,
  * only ever read as bytes (never executed, imported or opened by another
    program),
  * deleted, together with its directory, as soon as the scan finishes, even
    if the scan fails.

For stronger isolation run the whole app in the provided Docker container
(non-root user, read-only filesystem, no network in offline mode).
"""
import os
import secrets
import shutil
import stat
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


@contextmanager
def quarantined(data: bytes, quarantine_dir: Path):
    quarantine_dir = Path(quarantine_dir)
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="scan-", dir=quarantine_dir))
    path = workdir / secrets.token_hex(16)  # no extension on purpose
    record = {"stored_as": path.name, "deleted": False, "deleted_at": None}
    try:
        with open(path, "wb") as fh:
            fh.write(data)
        os.chmod(path, stat.S_IREAD)  # read-only, no execute bit
        yield path, record
    finally:
        if path.exists():
            os.chmod(path, stat.S_IREAD | stat.S_IWRITE)  # Windows needs write to delete
        shutil.rmtree(workdir, ignore_errors=True)
        record["deleted"] = not workdir.exists()
        record["deleted_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
