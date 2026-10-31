#!/usr/bin/env python3
# """Placeholder main: reads a CSV of domains, hands each one to dns_test2.py,
# then pings the IP it found with icmp_test.py, prints what they report back,
# and writes one row per domain to a results CSV.

    # python placeholder_main.py                        # sample_sites.csv -> results.csv
    # python placeholder_main.py --input mylist.csv     # your own domain list
    # python placeholder_main.py --output out.csv -v    # -v prints the full result
# """
import argparse
import csv
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import dns_test2 as dns_test 
import icmp_test
import https_test
import port_test


# Output columns, in order. First the headline DNS result, then the
# per-resolver DNS evidence, then the ICMP result.
DNS_DETAIL_COLUMNS = [
    "isp_status", "isp_ips", "isp_time_ms",
    "google_status", "google_ips", "google_time_ms",
    "cloudflare_status", "cloudflare_ips", "cloudflare_time_ms",
]

COLUMNS = (
    [
        "domain",
        "dns_success",
        "usable_ip",
        "resolver",
        "classification",
        "latency_ms",
        "error_type",
        "error_message",
    ]
    + DNS_DETAIL_COLUMNS
    + icmp_test.ICMP_COLUMNS
    + ["icmp_error_type", "icmp_error_message"]
    + https_test.HTTPS_COLUMNS
    + ["https_error_type", "https_error_message"]
    + port_test.PORT_COLUMNS
    + ["port_error_type", "port_error_message"]
)


def read_domains(path):
    """CSV with a 'domain' column, or one domain per line."""
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = [r for r in csv.reader(f) if r and r[0].strip() and not r[0].strip().startswith("#")]
    header = [c.strip().lower() for c in rows[0]]
    if "domain" in header:
        i = header.index("domain")
        rows = rows[1:]
    else:
        i = 0
    return [r[i].strip().lower() for r in rows if len(r) > i and r[i].strip()]


def build_row(domain, result, icmp_result, https_result, port_result):
    """Turn the DNS and ICMP results into one CSV row (a dict keyed by COLUMNS)."""
    d = result["data"]
    e = result["error"] or {}

    row = {
        "domain": domain,
        "dns_success": "yes" if result["status"] == "success" else "no",
        "usable_ip": result["ip"] or "",
        "resolver": d.get("resolver") or "",
        "classification": d.get("classification") or "",
        "latency_ms": "" if d.get("latency_ms") is None else d["latency_ms"],
        "error_type": e.get("type", ""),
        "error_message": e.get("message", ""),
    }
    # Per-resolver columns
    for key in DNS_DETAIL_COLUMNS:
        value = d.get(key)
        row[key] = "" if value is None else value

    # ICMP columns
    row.update(icmp_result["data"])
    icmp_error = icmp_result["error"] or {}
    row["icmp_error_type"] = icmp_error.get("type", "")
    row["icmp_error_message"] = icmp_error.get("message", "")
    
    #HTTPS_COLUMNS
    row.update(https_result["data"])
    https_error = https_result["error"] or {}
    row["https_error_type"] = https_error.get("type", "")
    row["https_error_message"] = https_error.get("message", "")
    
    #PORT_COLUMNS
    row.update(port_result["data"])
    port_error = port_result["error"] or {}
    row["port_error_type"] = port_error.get("type", "")
    row["port_error_message"] = port_error.get("message", "")
    return row


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default=str(Path(__file__).with_name("websites.csv")))
    ap.add_argument("--output", default=str(Path(__file__).with_name("results.csv")),
                    help="CSV file to write the results to (overwritten each run)")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--resolvers", default="8.8.8.8,1.1.1.1")
    ap.add_argument("-v", "--verbose", action="store_true", help="print the full result of each lookup")
    args = ap.parse_args(argv)

    config = SimpleNamespace(timeout=args.timeout,
                             resolvers=[r.strip() for r in args.resolvers.split(",") if r.strip()])
    domains = read_domains(args.input)
    print(f"{len(domains)} domains from {args.input}\n")

    with open(args.output, "w", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=COLUMNS)
        writer.writeheader()

        for domain in domains:
            result = dns_test.run(domain, config)          # <- the hand-over and the report back
            if result["status"] == "success":
                d = result["data"]
                print(f"{domain:<28} success  {d['classification']:<8} {result['ip']:<16} via {d['resolver']:<8} {d['latency_ms']} ms")
            else:
                e = result["error"]
                print(f"{domain:<28} failure  {e['type']}: {e['message']}")
            if args.verbose:
                print(json.dumps(result, indent=2))

            # ICMP test: ping the usable IP that the DNS test found
            icmp_result = icmp_test.run(domain, result["ip"], config)
            if icmp_result["status"] == "success":
                i = icmp_result["data"]
                print(f"{'':<28} icmp     {i['icmp_received']}/{i['icmp_sent']} replies, avg {i['icmp_avg_ms']} ms")
            else:
                e = icmp_result["error"]
                print(f"{'':<28} icmp     {icmp_result['status']}: {e['type']}: {e['message']}")
            if args.verbose:
                print(json.dumps(icmp_result, indent=2))
                
            https_result = https_test.run(domain, result["ip"], config)
            if https_result["status"] == "success":
                h = https_result["data"]
                print(f"{'':<28} https    {h['https_http_status']} in {h['https_latency_ms']} ms")
            else:
                e = https_result["error"]
                print(f"{'':<28} https    failure: {e['type']}: {e['message']}")
            if args.verbose:
                print(json.dumps(https_result, indent=2))
                
            port_result = port_test.run(domain, result["ip"], config)
            p = port_result["data"]
            if port_result["status"] == "success":
                results = " ".join(f"{n}:{p[f'port_{n}_result']}" for n in port_test.PORTS)
                print(f"{'':<28} port     {results} (self-check: {p['port_selfcheck']})")
            else:
                e = port_result["error"]
                print(f"{'':<28} port     failure: {e['type']}: {e['message']}")
            if args.verbose:
                print(json.dumps(port_result, indent=2))

            writer.writerow(build_row(domain, result, icmp_result, https_result, port_result))
            out.flush()    # keep what's done so far even if the run is interrupted

    print(f"\nResults written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())