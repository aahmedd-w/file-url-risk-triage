"""Write the harmless synthetic test files to ./samples for demos.

    python -m tools.make_samples            # without EICAR
    python -m tools.make_samples --eicar    # also writes eicar.com (your antivirus WILL react to it)
"""
import argparse
import csv
from pathlib import Path

from tools.samples_lib import LABELLED_URLS, labelled_file_samples


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="samples")
    ap.add_argument("--eicar", action="store_true")
    args = ap.parse_args()
    out = Path(args.out)
    (out / "files").mkdir(parents=True, exist_ok=True)
    with open(out / "file_labels.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["filename", "label"])
        for name, data, label in labelled_file_samples(args.eicar):
            safe = name.replace("\u202e", "[RLO]")  # keep the RLO trick out of the real file system
            (out / "files" / safe).write_bytes(data)
            w.writerow([safe, label])
    with open(out / "url_labels.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["url", "label"])
        w.writerows(LABELLED_URLS)
    print(f"Wrote samples to {out.resolve()}")


if __name__ == "__main__":
    main()
