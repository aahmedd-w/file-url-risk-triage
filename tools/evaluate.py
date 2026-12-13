"""Reproducible evaluation for the research paper.

Compares the full scanner with an IOC-only BASELINE (hash / URL feed lookup,
which is what a plain blocklist does) on the labelled synthetic dataset, and
runs a threshold-sensitivity sweep.

    python -m tools.evaluate                # writes results/*.csv and results/evaluation.md
"""
import csv
import statistics
import tempfile
from pathlib import Path

from scanner.config import Config
from scanner.scoring import Finding, score
from scanner.service import ScanService
from tools.samples_lib import LABELLED_URLS, labelled_file_samples

LABELS = ["Clean", "Suspicious", "Malicious"]
OUT = Path("results")


def baseline_verdict(findings) -> str:
    """IOC-only baseline: flag only exact threat-feed or signature hits."""
    for f in findings:
        if f["check"] in ("hash-ioc", "url-ioc", "signature") and f["force_verdict"]:
            return "Malicious"
    return "Clean"


def binary_metrics(rows, key):
    tp = sum(r["label"] != "Clean" and r[key] != "Clean" for r in rows)
    fp = sum(r["label"] == "Clean" and r[key] != "Clean" for r in rows)
    fn = sum(r["label"] != "Clean" and r[key] == "Clean" for r in rows)
    tn = sum(r["label"] == "Clean" and r[key] == "Clean" for r in rows)
    p = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * rc / (p + rc) if p + rc else 0.0
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "precision": round(p, 3), "recall": round(rc, 3),
            "F1": round(f1, 3), "FPR": round(fp / (fp + tn), 3) if fp + tn else 0.0,
            "3-class accuracy": round(sum(r["label"] == r[key] for r in rows) / len(rows), 3)}


def confusion(rows, key):
    m = {a: {b: 0 for b in LABELS} for a in LABELS}
    for r in rows:
        m[r["label"]][r[key]] += 1
    return m


def run():
    tmp = Path(tempfile.mkdtemp())

    class EvalConfig(Config):
        DATABASE_PATH = tmp / "eval.db"
        QUARANTINE_DIR = tmp / "q"
        ONLINE_LOOKUPS = False
        FOLLOW_REDIRECTS = False

    svc = ScanService(EvalConfig)
    rows = []
    for name, data, label in labelled_file_samples(include_eicar=True):
        r = svc.scan_file(name, data, save=False)
        rows.append({"kind": "file", "sample": name.replace("‮", "[RLO]"), "label": label, "system": r["verdict"],
                     "baseline": baseline_verdict(r["findings"]), "score": r["risk_score"],
                     "ms": r["duration_ms"], "findings": r["findings"], "top_reason": (r["reasons"] or [""])[0]})
    for url, label in LABELLED_URLS:
        r = svc.scan_url(url, save=False)
        rows.append({"kind": "url", "sample": url, "label": label, "system": r["verdict"],
                     "baseline": baseline_verdict(r["findings"]), "score": r["risk_score"],
                     "ms": r["duration_ms"], "findings": r["findings"], "top_reason": (r["reasons"] or [""])[0]})

    OUT.mkdir(exist_ok=True)
    with open(OUT / "per_sample.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["kind", "sample", "label", "system_verdict", "baseline_verdict", "risk_score", "ms", "top_reason"])
        for r in rows:
            w.writerow([r["kind"], r["sample"], r["label"], r["system"], r["baseline"], r["score"], r["ms"], r["top_reason"]])

    # threshold sensitivity (suspicious threshold varies, malicious fixed at 70)
    sweep = []
    for t in range(10, 70, 5):
        for r in rows:
            r["sweep"] = score([Finding(**f) for f in r["findings"]], t, 70)["verdict"]
        m = binary_metrics(rows, "sweep")
        sweep.append({"suspicious_threshold": t, **m})
    with open(OUT / "threshold_sweep.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(sweep[0]))
        w.writeheader()
        w.writerows(sweep)

    lines = ["# Evaluation results", "",
             f"Dataset: {sum(r['kind'] == 'file' for r in rows)} synthetic files + "
             f"{sum(r['kind'] == 'url' for r in rows)} URLs (labels by construction; see tools/samples_lib.py). "
             "Offline mode, default thresholds 30/70. Positive class = Suspicious or Malicious.", ""]
    for subset in ("file", "url", "all"):
        sub = [r for r in rows if subset == "all" or r["kind"] == subset]
        lines += [f"## {subset.upper()} ({len(sub)} samples)", "",
                  "| Method | TP | FP | FN | TN | Precision | Recall | F1 | FPR | 3-class acc. |",
                  "|---|---|---|---|---|---|---|---|---|---|"]
        for key, name in (("baseline", "IOC-only baseline"), ("system", "Full scanner")):
            m = binary_metrics(sub, key)
            lines.append(f"| {name} | {m['TP']} | {m['FP']} | {m['FN']} | {m['TN']} | {m['precision']} | "
                         f"{m['recall']} | {m['F1']} | {m['FPR']} | {m['3-class accuracy']} |")
        lines.append("")
    cm = confusion(rows, "system")
    lines += ["## Confusion matrix, full scanner (rows = true label)", "",
              "| | " + " | ".join(LABELS) + " |", "|---|---|---|---|"]
    lines += [f"| **{a}** | " + " | ".join(str(cm[a][b]) for b in LABELS) + " |" for a in LABELS]
    lines += ["", "## Errors (for error analysis)", ""]
    errs = [r for r in rows if r["system"] != r["label"]]
    lines += [f"- `{r['sample']}`: expected {r['label']}, got {r['system']} (score {r['score']}): {r['top_reason'] or 'no indicators'}"
              for r in errs] or ["- none"]
    times = [r["ms"] for r in rows]
    lines += ["", f"Mean scan time {statistics.mean(times):.2f} ms, max {max(times):.2f} ms.", "",
              "Threshold sweep: see results/threshold_sweep.csv."]
    (OUT / "evaluation.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    run()
