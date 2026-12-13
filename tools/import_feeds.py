"""Import public threat-intel dumps into the OFFLINE feeds (no API key needed).

Download the files yourself in a browser, then run e.g.:
    python -m tools.import_feeds urlhaus  path/to/urlhaus_csv.txt
    python -m tools.import_feeds bazaar   path/to/malwarebazaar_full.csv

URLhaus CSV columns : id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
MalwareBazaar CSV   : first_seen_utc,sha256_hash,md5_hash,sha1_hash,reporter,file_name,file_type_guess,
                      mime_type,signature,...
Lines starting with '#' are comments in both dumps.
"""
import csv
import sys
from datetime import date
from pathlib import Path

IOC_DIR = Path(__file__).resolve().parent.parent / "data" / "ioc"


def _rows(path):
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        yield from csv.reader(l for l in fh if l.strip() and not l.startswith("#"))


def import_urlhaus(path):
    tag = f"URLhaus dump {date.today()}"
    n = 0
    with open(IOC_DIR / "url_iocs.csv", "a", newline="", encoding="utf-8") as out:
        w = csv.writer(out)
        for row in _rows(path):
            if len(row) >= 6 and row[2].startswith("http"):
                w.writerow([row[2], "", row[5] or "malware_download", tag])
                n += 1
    return n


def import_bazaar(path):
    tag = f"MalwareBazaar dump {date.today()}"
    n = 0
    with open(IOC_DIR / "hash_iocs.csv", "a", newline="", encoding="utf-8") as out:
        w = csv.writer(out)
        for row in _rows(path):
            row = [c.strip().strip('"') for c in row]
            if len(row) >= 9 and len(row[1]) == 64:
                w.writerow([row[1], row[2], row[8] if row[8] not in ("", "n/a") else "malware", tag])
                n += 1
    return n


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("urlhaus", "bazaar"):
        sys.exit(__doc__)
    count = (import_urlhaus if sys.argv[1] == "urlhaus" else import_bazaar)(sys.argv[2])
    print(f"Imported {count} indicators")
