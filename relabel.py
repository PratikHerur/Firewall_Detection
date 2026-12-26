#!/usr/bin/env python3
"""
relabel.py - fix the location and/or medium written inside a results file.

make_tables.py groups runs by the location and medium written INSIDE each file
(recorded when the run was made), not by the file name. If a run was labelled
wrongly (a typo, the WiFi name typed as the medium, a file renamed afterwards),
fix it here:

    python relabel.py results\\results_AHostel_Ethernet_20261125-213600.csv --location "A Hostel"
    python relabel.py results\\results_CSlab_BPGC-NAB_20261125-220300.csv --location "CS Lab" --medium WiFi

It changes the location/medium in every row of that file AND of its matching
udp_ file (same run), rebuilds the run_id column to match (it contains the
location and medium too), and saves an untouched copy of each original in
results\\old\\originals\\ first. Nothing else in the files is changed.
Running it again on a file it already fixed is safe.
"""
import argparse
import csv
import re
import shutil
import sys
from pathlib import Path

MEDIUMS = ("WiFi", "Ethernet", "Hotspot", "Other")


def relabel(path, location, medium):
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)
    if not fields or "location" not in fields or "medium" not in fields:
        print(f"  skipped {path.name}: no location/medium columns")
        return
    before = (rows[0]["location"], rows[0]["medium"]) if rows else ("", "")

    backup_dir = path.parent / "old" / "originals"
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup = backup_dir / path.name
    if not backup.exists():                 # keep the very first original
        shutil.copy2(path, backup)

    for r in rows:
        if location is not None:
            r["location"] = location
        if medium is not None:
            r["medium"] = medium
        # run_id is "<date-time>-<location>-<medium>": rebuild it from the new labels
        m = re.match(r"^(\d{8}-\d{6})", r.get("run_id") or "")
        if m and "run_id" in fields:
            loc_tag = re.sub(r"[^A-Za-z0-9]", "", r["location"]) or "unknown"
            r["run_id"] = f"{m.group(1)}-{loc_tag}-{r['medium']}"
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    after = (rows[0]["location"], rows[0]["medium"]) if rows else ("", "")
    print(f"  {path.name}: {before[0]} / {before[1]}  ->  {after[0]} / {after[1]}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", help="a results_*.csv file")
    ap.add_argument("--location", help='new location, e.g. "A Hostel"')
    ap.add_argument("--medium", help="new medium: WiFi, Ethernet, Hotspot or Other")
    args = ap.parse_args()

    if args.location is None and args.medium is None:
        sys.exit("Give --location and/or --medium.")
    medium = None
    if args.medium is not None:
        medium = next((m for m in MEDIUMS if m.lower() == args.medium.lower().replace("-", "")), None)
        if medium is None:
            sys.exit(f"--medium must be one of: {', '.join(MEDIUMS)}")
    location = " ".join(args.location.split()) if args.location else None

    path = Path(args.file)
    if not path.is_file():
        sys.exit(f"Not found: {path}")
    if not path.name.startswith("results_"):
        sys.exit("Give the results_*.csv file; its udp_ file is fixed automatically.")

    relabel(path, location, medium)
    # the matching UDP file: same name with udp_ instead of results_ (may have a suffix, e.g. _merged)
    stem = path.stem[len("results_"):]
    udp_files = sorted(path.parent.glob(f"udp_{stem}*.csv"))
    if not udp_files:
        print("  (no matching udp_ file found; that's fine if the run used --no-udp)")
    for u in udp_files:
        relabel(u, location, medium)


if __name__ == "__main__":
    main()
