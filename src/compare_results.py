#!/usr/bin/env python3
"""
Compare two results CSVs from placeholder_main.py, site by site, and list
everything that differs. Use it to turn single runs into network findings:

    python compare_results.py results_home_WiFi_....csv results_DBlock_WiFi_....csv

The first file is the BASELINE (e.g. home). The second is the network under
test (e.g. campus). A difference such as
    github.com   port_22   OPEN_VERIFIED -> FILTERED
means the site does run SSH (it answered at home), but this network blocks it.

Only results are compared, not timings. Writes compare_<A>_vs_<B>.csv next to
the second file and prints a summary.
Works with older result files that have no location/medium columns too.
"""
import csv
import sys
from collections import Counter
from pathlib import Path

# Columns that hold a result worth comparing (port columns are found automatically)
FIELDS = [
    ("dns", "classification"),
    ("dns_isp", "isp_status"),
    ("icmp", "icmp_success"),
    ("https", "https_classification"),
    ("https_status", "https_http_status"),
    ("https_cert_verified", "https_cert_verified"),
    ("https_block_keyword", "https_block_keyword"),
]

# Results that mean "this works"; used to label a change as blocked / unblocked
GOOD = {"OK", "SUCCESS", "yes", "OPEN_VERIFIED", "True"}


def load(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        sys.exit(f"{path} has no rows")
    by_domain = {r["domain"]: r for r in rows}
    first = rows[0]
    label = " ".join(x for x in (first.get("location"), first.get("medium")) if x) or Path(path).stem
    return by_domain, label, list(rows[0].keys())


def direction(a, b):
    if a in GOOD and b not in GOOD:
        return "WORSE"
    if b in GOOD and a not in GOOD:
        return "BETTER"
    return "CHANGED"


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    a_path, b_path = sys.argv[1], sys.argv[2]
    a, a_label, a_cols = load(a_path)
    b, b_label, b_cols = load(b_path)

    port_cols = sorted({c for c in a_cols + b_cols if c.startswith("port_") and c.endswith("_result")},
                       key=lambda c: int(c.split("_")[1]))
    fields = FIELDS + [(c.replace("_result", ""), c) for c in port_cols]

    changes = []
    only_a = sorted(set(a) - set(b))
    only_b = sorted(set(b) - set(a))
    for domain in sorted(set(a) & set(b)):
        for name, col in fields:
            va, vb = (a[domain].get(col) or "").strip(), (b[domain].get(col) or "").strip()
            if va != vb:
                changes.append({"domain": domain, "test": name,
                                "baseline": va or "(blank)", "this_network": vb or "(blank)",
                                "direction": direction(va, vb)})

    out = Path(b_path).with_name(f"compare_{Path(a_path).stem}_vs_{Path(b_path).stem}.csv")
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["domain", "test", "baseline", "this_network", "direction"])
        w.writeheader()
        w.writerows(changes)

    print(f"Baseline:     {a_label}  ({len(a)} sites)")
    print(f"This network: {b_label}  ({len(b)} sites)\n")
    if not changes:
        print("No differences.")
    for c in changes:
        print(f"{c['direction']:<8} {c['domain']:<32} {c['test']:<20} {c['baseline']} -> {c['this_network']}")

    print(f"\nWorse here, by test: {dict(Counter(c['test'] for c in changes if c['direction'] == 'WORSE'))}")
    if only_a:
        print(f"Only in baseline: {', '.join(only_a)}")
    if only_b:
        print(f"Only in this file: {', '.join(only_b)}")
    print(f"Written: {out}")


if __name__ == "__main__":
    main()
