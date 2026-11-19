#!/usr/bin/env python3
"""
Placeholder main: reads a list of domains, and for each one runs the DNS test,
then pings, tests HTTPS and tests ports on the IP the DNS test found. Prints a
summary line per test and writes one row per domain to a results CSV.

    python placeholder_main.py --location home --medium WiFi
    python placeholder_main.py --location "D Block" --medium WiFi --input mylist.csv
    python placeholder_main.py --location Lab --medium Ethernet --output lab.csv -v

If --location / --medium are left out, it asks for them.
Each run writes a NEW file, results/results_<location>_<medium>_<time>.csv
(the results folder is created next to this script), unless --output is given. Every row also records when and where it was taken
(timestamp_utc, location, medium, ssid, public_ip), so runs from different
networks can be compared with compare_results.py.
"""
import argparse
import csv
import datetime as dt
import json
import platform
import re
import subprocess
import sys
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import dns_test2 as dns_test
import icmp_test
import https_test
import port_test


# Output columns, in order. First where/when the row was taken, then the
# headline DNS result, the per-resolver DNS evidence, then ICMP, HTTPS, ports.
CONTEXT_COLUMNS = ["run_id", "timestamp_utc", "location", "medium", "ssid", "public_ip"]

DNS_DETAIL_COLUMNS = [
    "isp_status", "isp_ips", "isp_time_ms",
    "google_status", "google_ips", "google_time_ms",
    "cloudflare_status", "cloudflare_ips", "cloudflare_time_ms",
]

COLUMNS = (
    CONTEXT_COLUMNS
    + [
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

MEDIUMS = ("WiFi", "Ethernet", "Other")


# Where and when: collected once per run

def utc_now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def public_ip():
    """The address websites see this network as (after NAT). 'unavailable' if unknown."""
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            with urllib.request.urlopen(url, timeout=6) as r:
                ip = r.read().decode().strip()
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
                return ip
        except Exception:
            pass
    return "unavailable"


def wifi_ssid():
    """Best effort WiFi network name. Blank on Ethernet or if the OS won't say."""
    system = platform.system()
    try:
        if system == "Windows":
            out = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                                 capture_output=True, text=True, timeout=5).stdout
            m = re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.M)
            return m.group(1).strip() if m else ""
        if system == "Linux":
            out = subprocess.run(["iwgetid", "-r"], capture_output=True, text=True, timeout=5).stdout
            return out.strip()
        if system == "Darwin":
            out = subprocess.run(["networksetup", "-getairportnetwork", "en0"],
                                 capture_output=True, text=True, timeout=5).stdout
            return out.split(":", 1)[1].strip() if ":" in out else ""
    except Exception:
        pass
    return ""


def ask(prompt, choices=None):
    while True:
        value = input(prompt).strip()
        if not value:
            continue
        if choices is None:
            return value
        for c in choices:
            if value.lower() == c.lower():
                return c
        print(f"  pick one of: {', '.join(choices)}")


# Input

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


def build_row(context, domain, result, icmp_result, https_result, port_result):
    """Turn the results into one CSV row (a dict keyed by COLUMNS)."""
    d = result["data"]
    e = result["error"] or {}

    row = dict(context)
    row["timestamp_utc"] = utc_now()
    row.update({
        "domain": domain,
        "dns_success": "yes" if result["status"] == "success" else "no",
        "usable_ip": result["ip"] or "",
        "resolver": d.get("resolver") or "",
        "classification": d.get("classification") or "",
        "latency_ms": "" if d.get("latency_ms") is None else d["latency_ms"],
        "error_type": e.get("type", ""),
        "error_message": e.get("message", ""),
    })
    # Per-resolver columns
    for key in DNS_DETAIL_COLUMNS:
        value = d.get(key)
        row[key] = "" if value is None else value

    # ICMP columns
    row.update(icmp_result["data"])
    icmp_error = icmp_result["error"] or {}
    row["icmp_error_type"] = icmp_error.get("type", "")
    row["icmp_error_message"] = icmp_error.get("message", "")

    # HTTPS columns
    row.update(https_result["data"])
    https_error = https_result["error"] or {}
    row["https_error_type"] = https_error.get("type", "")
    row["https_error_message"] = https_error.get("message", "")

    # Port columns
    row.update(port_result["data"])
    port_error = port_result["error"] or {}
    row["port_error_type"] = port_error.get("type", "")
    row["port_error_message"] = port_error.get("message", "")
    return row


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", default=str(Path(__file__).with_name("websites.csv")))
    ap.add_argument("--output", default=None,
                    help="CSV to write (default: a new results/results_<location>_<medium>_<time>.csv each run)")
    ap.add_argument("--location", help='where you are, e.g. home, "D Block", "Lab CP"')
    ap.add_argument("--medium", help="WiFi, Ethernet or Other")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--resolvers", default="8.8.8.8,1.1.1.1")
    ap.add_argument("-v", "--verbose", action="store_true", help="print the full result of each lookup")
    args = ap.parse_args(argv)

    location = args.location or ask("Location (e.g. home, D Block, Lab CP): ")
    medium = args.medium or ask("Medium (WiFi / Ethernet / Other): ", MEDIUMS)
    medium = next((m for m in MEDIUMS if m.lower() == medium.lower()), medium)

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    loc_tag = re.sub(r"[^A-Za-z0-9]", "", location) or "unknown"
    if args.output:
        output = args.output
    else:
        results_dir = Path(__file__).with_name("results")
        results_dir.mkdir(exist_ok=True)
        output = str(results_dir / f"results_{loc_tag}_{medium}_{stamp}.csv")

    print("Collecting network context...")
    context = {
        "run_id": f"{stamp}-{loc_tag}-{medium}",
        "location": location,
        "medium": medium,
        "ssid": wifi_ssid() if medium == "WiFi" else "",
        "public_ip": public_ip(),
    }
    print(f"  location={location}  medium={medium}  ssid={context['ssid'] or '-'}  public_ip={context['public_ip']}")

    config = SimpleNamespace(timeout=args.timeout,
                             resolvers=[r.strip() for r in args.resolvers.split(",") if r.strip()])
    domains = read_domains(args.input)
    print(f"{len(domains)} domains from {args.input}\n")

    with open(output, "w", newline="", encoding="utf-8") as out:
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
                extra = f", too-fast: {p['port_fast_connect']}" if p.get("port_fast_connect") else ""
                print(f"{'':<28} port     {results} (self-check: {p['port_selfcheck']}{extra})")
            else:
                e = port_result["error"]
                print(f"{'':<28} port     failure: {e['type']}: {e['message']}")
            if args.verbose:
                print(json.dumps(port_result, indent=2))

            writer.writerow(build_row(context, domain, result, icmp_result, https_result, port_result))
            out.flush()    # keep what's done so far even if the run is interrupted

    print(f"\nResults written to {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
