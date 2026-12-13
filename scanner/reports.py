"""Report export: CSV/JSON for history, JSON/HTML for a single scan."""
import csv
import io
import json

CSV_FIELDS = ["id", "created_at", "kind", "target", "verdict", "risk_score", "detected_type",
              "sha256", "md5", "top_reasons", "duration_ms"]


def history_csv(rows) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow({**r, "top_reasons": " | ".join(r["reasons"][:5])})
    return buf.getvalue()


def to_json(obj) -> str:
    return json.dumps(obj, indent=2, default=str)
