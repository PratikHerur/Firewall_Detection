#!/usr/bin/env python3
"""
main.py - the single entry point of the Campus Firewall Probe.

Reads the list of sites to test and, for each site, calls every test module
in order, stage by stage:

    1. dns_test2.py   DNS: network resolver vs Google vs Cloudflare
    2. icmp_test.py   ping the IP the DNS test found
    3. https_test.py  TCP -> TLS -> HTTP on port 443
       sni_test.py    only if HTTPS failed: blocked by address, by name, or bad DNS address?
    4. port_test.py   TCP connect + service check on several ports
    5. app_test.py    (only with --app) open the site in a real browser and
                      record every piece that failed to load

and, once per run before the sites, udp_test.py (UDP: calls, clock sync,
HTTP/3, outside DNS), saved to its own udp_<location>_<medium>_<time>.csv.

It prints one summary line per test and writes one row per site to a results
CSV, so a single command runs the whole probe:

    python main.py --location "A Hostel" --medium WiFi
    python main.py --location Lab --medium Ethernet
    python main.py --location home --medium WiFi --input mylist.csv -v
    python main.py --location "A Hostel" --medium WiFi --app     # + browser test

If --location / --medium are left out, it asks for them.
Each run writes a NEW file, results/results_<location>_<medium>_<time>.csv
(the results folder is created next to this script), unless --output is given.
Every row also records when and where it was taken (timestamp_utc, location,
medium, ssid, public_ip), so runs can be compared with compare_results.py and
turned into tables with make_tables.py.
"""
import sys
if sys.version_info < (3, 9):
    sys.exit("This tool needs Python 3.9 or newer.")

import argparse
import csv
import datetime as dt
import json
import platform
import re
import subprocess
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import dns_test2 as dns_test
import icmp_test
import https_test
import port_test
import sni_test
import app_test
import udp_test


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
        "category",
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
    + sni_test.SNI_COLUMNS
    + port_test.PORT_COLUMNS
    + ["port_error_type", "port_error_message"]
    + app_test.APP_COLUMNS
)

MEDIUMS = ("WiFi", "Ethernet", "Other")


# Where and when: collected once per run

def utc_now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def public_ip():
    """The address websites see this network as (after NAT). 'unavailable' if unknown."""
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            with urllib.request.urlopen(url, timeout=6, context=https_test._new_context()) as r:
                ip = r.read().decode().strip()
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
                return ip
        except Exception:
            pass
    return "unavailable"


def _cmd(args):
    """Run a command and return its output, or '' if it is missing or fails."""
    try:
        out = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=5)
        return out.stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def wifi_ssid():
    """
    Best effort WiFi network name. Blank on Ethernet, or if the OS won't say.
    Windows: netsh. Linux: nmcli, then iwgetid, then iw. macOS: networksetup,
    then ipconfig getsummary (newer macOS versions may hide the name unless
    the terminal has Location permission; the run still works without it).
    """
    system = platform.system()
    if system == "Windows":
        m = re.search(r"^\s*SSID\s*:\s*(.+)$", _cmd(["netsh", "wlan", "show", "interfaces"]), re.M)
        return m.group(1).strip() if m else ""

    if system == "Linux":
        for line in _cmd(["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"]).splitlines():
            if line.startswith("yes:"):
                return line[4:].strip()
        name = _cmd(["iwgetid", "-r"]).strip()
        if name:
            return name
        m = re.search(r"^\s*ssid\s+(.+)$", _cmd(["iw", "dev"]), re.M)
        return m.group(1).strip() if m else ""

    if system == "Darwin":
        # find the WiFi interface (usually en0, not always)
        ports = _cmd(["networksetup", "-listallhardwareports"])
        m = re.search(r"Hardware Port:\s*(?:Wi-Fi|AirPort)\s*\nDevice:\s*(\S+)", ports)
        iface = m.group(1) if m else "en0"
        out = _cmd(["networksetup", "-getairportnetwork", iface])
        if ":" in out and "not associated" not in out.lower():
            name = out.split(":", 1)[1].strip()
            if name and name != "<redacted>":
                return name
        m = re.search(r"^\s*SSID\s*:\s*(.+)$", _cmd(["ipconfig", "getsummary", iface]), re.M)
        if m and m.group(1).strip() != "<redacted>":
            return m.group(1).strip()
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

def default_site_list():
    """websites.csv in the repo's main folder (next to src/); falls back to one inside src/."""
    here = Path(__file__).resolve().parent
    main_folder = here.parent / "websites.csv"
    return main_folder if main_folder.exists() else here / "websites.csv"


DOMAIN_RE = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")
LIST_COLUMNS = ("domain", "url", "link", "website", "site", "hostname", "host")


def to_domain(value):
    """'https://www.bbc.com/news' -> 'www.bbc.com'. Returns '' if it isn't a domain."""
    v = (value or "").strip().lower()
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)   # drop https://
    v = re.split(r"[/?#]", v, maxsplit=1)[0]       # drop /path
    v = v.split("@")[-1].split(":")[0].rstrip(".")  # drop user@ and :port
    return v if DOMAIN_RE.match(v) else ""


def read_domains(path):
    """
    Read the list of sites to test. Accepts:
      - one domain or link per line, or
      - a CSV with a column named domain / url / link / website / site / host
        (other columns, e.g. category or notes, are ignored).
    Full links are cut down to the hostname, title rows and blank or
    non-domain cells are skipped, and duplicates are removed.
    """
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = [r for r in csv.reader(f) if r and any(c.strip() for c in r)]

    col = None
    for r_i, r in enumerate(rows[:5]):                   # header may sit under a title row
        header = [c.strip().lower() for c in r]
        match = next((h for h in LIST_COLUMNS if h in header), None)
        if match:
            col = header.index(match)
            rows = rows[r_i + 1:]
            break

    domains = []
    for r in rows:
        if r[0].strip().startswith("#"):
            continue
        cells = [r[col]] if col is not None and len(r) > col else ([] if col is not None else r)
        for cell in cells:                                 # no header: first cell that is a domain
            d = to_domain(cell)
            if d:
                if d not in domains:
                    domains.append(d)
                break
    return domains


def _index_column(rows):
    """If this CSV is an index of other CSV files, return (header_row, path_col, name_col)."""
    for r_i, r in enumerate(rows[:5]):
        header = [c.strip().lower() for c in r]
        path_col = next((i for i, h in enumerate(header) if "path" in h or h in ("file", "filename")), None)
        if path_col is not None:
            name_col = next((i for i, h in enumerate(header)
                             if i != path_col and ("name" in h or "category" in h or "sheet" in h)), None)
            return r_i, path_col, name_col
    return None


def read_sites(path):
    """
    Return [(domain, category), ...] from any of these:
      - a folder: every .csv in it is one category, named after the file
      - an index CSV: a column with file paths (e.g. Relative_File_Path) pointing
        to one site list per category, and a name column (e.g. Sheet_Name)
      - a plain site list (see read_domains); category comes from a 'category'
        column if there is one, otherwise it is left blank
    Paths in an index are relative to the index file's own folder.
    A domain listed under two categories is kept once, under the first.
    """
    path = Path(path)
    sites, seen = [], set()

    def add(domain, category):
        if domain not in seen:
            seen.add(domain)
            sites.append((domain, category))

    if path.is_dir():
        for f in sorted(path.glob("*.csv")):
            for d in read_domains(f):
                add(d, f.stem)
        return sites

    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = [r for r in csv.reader(f) if r and any(c.strip() for c in r)]
    if not rows:
        return sites

    index = _index_column(rows)
    if index:
        r_i, path_col, name_col = index
        for r in rows[r_i + 1:]:
            if len(r) <= path_col or not r[path_col].strip():
                continue
            rel = r[path_col].strip().replace("\\", "/")   # Windows-style paths work everywhere
            sub = (path.parent / rel).resolve()
            name = r[name_col].strip() if name_col is not None and len(r) > name_col else sub.stem
            if not sub.exists():
                print(f"  warning: {sub} listed in {path.name} but not found, skipped")
                continue
            for d in read_domains(sub):
                add(d, name)
        return sites

    # plain list: take a 'category' column if present
    header = [c.strip().lower() for c in rows[0]]
    cat_col = header.index("category") if "category" in header else None
    domains = read_domains(path)
    if cat_col is None:
        for d in domains:
            add(d, "")
        return sites
    lookup = {}
    for r in rows[1:]:
        for cell in r:
            d = to_domain(cell)
            if d and len(r) > cat_col:
                lookup.setdefault(d, r[cat_col].strip())
                break
    for d in domains:
        add(d, lookup.get(d, ""))
    return sites


def build_row(context, domain, category, result, icmp_result, https_result, sni_result, port_result, app_result=None):
    """Turn the results into one CSV row (a dict keyed by COLUMNS)."""
    d = result["data"]
    e = result["error"] or {}

    row = dict(context)
    row["timestamp_utc"] = utc_now()
    row.update({
        "domain": domain,
        "category": category,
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

    # SNI columns (only filled when the HTTPS test failed)
    row.update(sni_result["data"])

    # Port columns
    row.update(port_result["data"])
    port_error = port_result["error"] or {}
    row["port_error_type"] = port_error.get("type", "")
    row["port_error_message"] = port_error.get("message", "")

    # Application test columns (blank unless the run used --app)
    if app_result:
        row.update(app_result["data"])
    return row


UDP_CONTEXT = ["run_id", "timestamp_utc", "location", "medium", "ssid"]


def run_udp(context, path):
    """Run the UDP test once for this run and write it to its own CSV."""
    print("UDP test (calls, clock sync, HTTP/3, outside DNS)...")
    rows = udp_test.run_all()
    stamp = utc_now()
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=UDP_CONTEXT + udp_test.UDP_COLUMNS)
        writer.writeheader()
        for r in rows:
            writer.writerow({**{k: context.get(k, "") for k in UDP_CONTEXT},
                             "timestamp_utc": stamp, **r})
    for r in rows:
        ms = f"{r['reply_ms']} ms" if r["reply_ms"] != "" else ""
        print(f"  {r['service']:<5} {r['host']:<22} {r['result']:<14} {ms}")
    print()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", default=str(default_site_list()),
                    help="site list to test (default: websites.csv in the repo's main folder)")
    ap.add_argument("--output", default=None,
                    help="CSV to write (default: a new results/results_<location>_<medium>_<time>.csv each run)")
    ap.add_argument("--location", help='where you are, e.g. home, "D Block", "Lab CP"')
    ap.add_argument("--medium", help="WiFi, Ethernet or Other")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--resolvers", default="8.8.8.8,1.1.1.1")
    ap.add_argument("-v", "--verbose", action="store_true", help="print the full result of each lookup")
    ap.add_argument("--app", action="store_true",
                    help="also open every site in a real browser (application test, about 10 s per site; needs Playwright)")
    ap.add_argument("--no-udp", action="store_true", help="skip the UDP test (run once per run, not per site)")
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
    # the UDP results sit next to the main results file, with a matching name
    out_path = Path(output)
    udp_output = out_path.with_name("udp_" + out_path.name.replace("results_", "", 1))

    dns_ok, dns_info = dns_test.system_dns_status()
    if not dns_ok:
        print("WARNING: Python can't read this computer's DNS settings, so the network's own DNS")
        print("         can't be tested (DNS results will say NO_SYSTEM_DNS; the other tests still run")
        print("         using Google and Cloudflare DNS).")
        print(f"         To fix: {dns_info}\n")

    if https_test.ca_store_status() == "system":
        print("WARNING: the 'certifi' package isn't installed in this Python. Without it, some normal")
        print("         sites can wrongly show as INTERCEPTED (Windows in particular lacks some")
        print("         trusted certificates until a browser downloads them). Fix it with:")
        print(f"         \"{sys.executable}\" -m pip install certifi\n")

    if https_test.ca_store_status() == "missing":
        print("WARNING: Python on this computer has no trusted certificates, so the HTTPS test")
        print("         cannot check any site. Fix it with:  pip install certifi")
        print("         (on macOS you can also run 'Install Certificates.command' from the Python folder)\n")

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
    sites = read_sites(args.input)
    categories = sorted({c for _, c in sites if c})
    print(f"{len(sites)} sites in {len(categories)} categories from {args.input}")
    if categories:
        print("  " + ", ".join(categories))
    print()
    if not sites:
        print("No sites found. Check the --input file (see read_sites in main.py for the formats it accepts).")
        return 1

    if not args.no_udp:
        run_udp(context, udp_output)

    tester = None
    if args.app:
        print("Starting the browser for the application test...")
        tester = app_test.AppTester()
        if tester.available:
            print("  ready\n")
        else:
            print(f"  WARNING: {tester.problem}")
            print("  The run continues without the application test (app_result = NOT_AVAILABLE).\n")

    with open(output, "w", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=COLUMNS)
        writer.writeheader()

        for domain, category in sites:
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

            # Only runs when HTTPS failed: was it the address or the name?
            sni_result = sni_test.run(domain, result["ip"], https_result, result["data"], config)
            sv = sni_result["data"]["sni_verdict"]
            if sv:
                print(f"{'':<28} sni      {sv} (real IP + neutral name: {sni_result['data']['sni_real_ip_neutral_name'] or '-'}, "
                      f"neutral IP + real name: {sni_result['data']['sni_neutral_ip_real_name'] or '-'})")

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

            app_result = None
            if tester is not None:
                app_result = tester.check(domain)
                a = app_result["data"]
                extra = f", {a['app_failed']} pieces failed ({a['app_failed_types']})" if a["app_failed"] else ""
                print(f"{'':<28} app      {a['app_result']}{extra}")

            writer.writerow(build_row(context, domain, category, result, icmp_result, https_result, sni_result,
                                      port_result, app_result))
            out.flush()    # keep what's done so far even if the run is interrupted

    if tester is not None:
        tester.close()

    print(f"\nResults written to {output}")
    if not args.no_udp:
        print(f"UDP results written to {udp_output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
