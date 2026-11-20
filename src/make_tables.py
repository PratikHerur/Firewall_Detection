#!/usr/bin/env python3
"""
make_tables.py - turn all results files into one table per test script.

Reads every results CSV written by main.py (default: the results/ folder next
to this script) and builds, for each test script (DNS, ICMP, HTTPS, ports, and
UDP if the runs include it):

  - a SUMMARY table: how many sites got each result, per location + medium
  - a DETAIL table: one row per site, one column per location + medium

    python make_tables.py
    python make_tables.py --results results --out results/tables

Output (in results/tables/ by default):
  tables.html   all tables on one page; open it in a browser, or send it on.
                Rows whose result differs between runs are marked, and a
                checkbox hides the rows that are the same everywhere.
  dns.csv, icmp.csv, https.csv, ports.csv, udp.csv, summary.csv   the same tables for Excel

If the same location + medium was run more than once, the latest run is used.
Files without a 'location' column (made by older versions) are skipped.
Public IP addresses are left out of the tables on purpose.
"""
import argparse
import csv
import html
from collections import Counter, OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent

# ---- how each script's result is shown -------------------------------------

DNS_CLASS = {"OK": "good", "BLOCKED": "bad", "SPOOFED": "bad", "FAILURE": "warn", "NO_SYSTEM_DNS": "neutral"}
ICMP_CLASS = {"yes": "good", "no": "bad", "error": "neutral", "skipped": "neutral"}
HTTPS_GOOD = {"OK"}
HTTPS_WARN = {"HTTP_ERROR", "CERT_ERROR"}
HTTPS_NEUTRAL = {"NO_IP", "INVALID_INPUT", "LOCAL_NO_CA", ""}

PORT_SHORT = OrderedDict([
    ("OPEN_VERIFIED", ("OK", "good")),
    ("SUSPECT_PROXY", ("PRX", "bad")),
    ("OPEN_SILENT", ("SIL", "warn")),
    ("OPEN_UNEXPECTED", ("UNX", "warn")),
    ("RESET_AFTER_CONNECT", ("RST", "bad")),
    ("CLOSED", ("CLS", "neutral")),
    ("FILTERED", ("FLT", "neutral")),
    ("UNREACHABLE", ("UNR", "bad")),
    ("ERROR", ("ERR", "neutral")),
])


NOT_RESULTS = {"not tested", "not run"}   # cells that aren't a result, ignored when comparing runs


def dns_cell(r):
    v = r.get("classification", "")
    return v, DNS_CLASS.get(v, "neutral")


def icmp_cell(r):
    v = r.get("icmp_success", "")
    if v == "yes" and r.get("icmp_avg_ms"):
        return f"yes ({float(r['icmp_avg_ms']):.0f} ms)", "good"
    return v, ICMP_CLASS.get(v, "neutral")


def https_cell(r):
    v = r.get("https_classification", "")
    if v == "HTTP_ERROR" and r.get("https_http_status"):
        v = f"HTTP_ERROR {r['https_http_status']}"
    base = v.split()[0] if v else ""
    cls = ("good" if base in HTTPS_GOOD else "warn" if base in HTTPS_WARN
           else "neutral" if base in HTTPS_NEUTRAL else "bad")
    return v, cls


SNI_CLASS = {"BY_NAME": "bad", "BY_IP": "bad", "BY_NAME_AND_IP": "bad", "NETWORK_DNS_IP": "bad",
             "UNCLEAR": "warn", "CONTROL_FAILED": "neutral"}


def sni_cell(r):
    if "sni_verdict" not in r:
        return "not tested", "neutral"          # run made before the SNI test existed
    v = r.get("sni_verdict", "")
    if not v:
        return "not needed", "good"             # HTTPS worked (or no IP), nothing to explain
    return v, SNI_CLASS.get(v, "neutral")


def app_cell(r):
    if "app_result" not in r:
        return "not tested", "neutral"          # run made before the application test existed
    v = r.get("app_result", "")
    if not v:
        return "not run", "neutral"             # run without --app
    if v == "LOADED_WITH_FAILURES" and r.get("app_failed"):
        return f"{v} ({r['app_failed']} failed: {r.get('app_failed_types', '')})", "warn"
    if v == "LOADED":
        return v, "good"
    if v.startswith("HTTP_ERROR"):
        return v, "warn"
    if v == "NOT_AVAILABLE":
        return v, "neutral"
    return v, "bad"                              # FAILED_..., TIMEOUT


def port_list(rows):
    ports = set()
    for r in rows:
        for k in r:
            if k.startswith("port_") and k.endswith("_result"):
                try:
                    ports.add(int(k.split("_")[1]))
                except ValueError:
                    pass
    return sorted(ports)


def port_cell(r, ports):
    """Returns ([(port, short, cls), ...], plain text for CSV)."""
    parts = []
    for p in ports:
        v = r.get(f"port_{p}_result", "")
        short, cls = PORT_SHORT.get(v, (v or "-", "neutral"))
        parts.append((p, short, cls))
    text = " ".join(f"{p}:{s}" for p, s, _ in parts)
    return parts, text


# ---- loading ----------------------------------------------------------------

def load_runs(folder):
    """{(location, medium): {"meta": {...}, "rows": {domain: row}}}, latest run per pair."""
    runs = {}
    for f in sorted(Path(folder).glob("*.csv")):
        if f.name.startswith(("compare_", "udp_")):
            continue
        with open(f, newline="", encoding="utf-8-sig") as fh:
            rows = list(csv.DictReader(fh))
        if not rows or "location" not in rows[0] or "domain" not in rows[0]:
            print(f"  skipped {f.name} (not a main.py results file, or made by an older version)")
            continue
        first = rows[0]
        key = (first["location"], first["medium"])
        stamp = first.get("timestamp_utc", "") or first.get("run_id", "")
        if key in runs and runs[key]["meta"]["stamp"] >= stamp:
            print(f"  skipped {f.name} (a later run exists for {key[0]} {key[1]})")
            continue
        if key in runs:
            print(f"  skipped {runs[key]['meta']['file']} (a later run exists for {key[0]} {key[1]})")
        runs[key] = {
            "meta": {"file": f.name, "stamp": stamp, "location": key[0], "medium": key[1],
                     "ssid": first.get("ssid", ""), "date": stamp[:10]},
            "rows": {r["domain"]: r for r in rows},
        }
    return OrderedDict(sorted(runs.items(), key=lambda kv: (kv[0][0].lower(), kv[0][1])))


# ---- building tables ----------------------------------------------------------

def build(runs):
    keys = list(runs)
    labels = [f"{loc} · {med}" for loc, med in keys]
    all_rows = [r for k in keys for r in runs[k]["rows"].values()]
    ports = port_list(all_rows)

    # every site seen in any run, with its category
    sites = OrderedDict()
    for k in keys:
        for d, r in runs[k]["rows"].items():
            sites.setdefault(d, r.get("category", ""))
    order = sorted(sites, key=lambda d: (sites[d].lower(), d))

    tables = OrderedDict()
    for name, fn in (("DNS", dns_cell), ("ICMP", icmp_cell), ("HTTPS", https_cell), ("SNI", sni_cell),
                     ("App", app_cell)):
        detail = []
        for d in order:
            cells = []
            for k in keys:
                r = runs[k]["rows"].get(d)
                cells.append(fn(r) if r else ("not tested", "neutral"))
            values = {c[0].split(" (")[0] for c in cells if c[0] not in NOT_RESULTS}
            detail.append({"site": d, "category": sites[d], "cells": cells, "differs": len(values) > 1})
        tables[name] = detail

    port_detail = []
    for d in order:
        cells, texts = [], []
        for k in keys:
            r = runs[k]["rows"].get(d)
            if r:
                parts, text = port_cell(r, ports)
            else:
                parts, text = [], "not tested"
            cells.append(parts)
            texts.append(text)
        tested = {t for t in texts if t != "not tested"}
        port_detail.append({"site": d, "category": sites[d], "cells": cells, "texts": texts,
                            "differs": len(tested) > 1})
    tables["Ports"] = port_detail

    # summaries: count of each result per run
    summaries = OrderedDict()
    for name in ("DNS", "ICMP", "HTTPS", "SNI", "App"):
        counts = [Counter() for _ in keys]
        for row in tables[name]:
            for i, (v, _) in enumerate(row["cells"]):
                if v not in NOT_RESULTS:
                    counts[i][v.split(" (")[0]] += 1
        results = sorted({v for c in counts for v in c})
        summaries[name] = [(v, [c[v] for c in counts]) for v in results]

    port_summary = []
    for p in ports:
        line = []
        for k in keys:
            vals = [r.get(f"port_{p}_result", "") for r in runs[k]["rows"].values()]
            n = len(vals)
            ok = sum(v == "OPEN_VERIFIED" for v in vals)
            prx = sum(v == "SUSPECT_PROXY" for v in vals)
            line.append(f"{ok}/{n} OK" + (f", {prx} PRX" if prx else ""))
        port_summary.append((f"port {p}", line))
    summaries["Ports"] = port_summary

    return keys, labels, ports, tables, summaries


# ---- UDP (one small file per run, made by main.py) ------------------------------

UDP_CLASS = {"OK": "good", "SUSPECT_PROXY": "bad", "BAD_REPLY": "bad", "REJECTED": "bad",
             "NO_REPLY": "bad", "NO_DNS": "neutral", "ERROR": "neutral"}


def load_udp(folder):
    """{(location, medium): {probe: row}} from udp_*.csv, latest run per pair."""
    found = {}
    for f in sorted(Path(folder).glob("udp_*.csv")):
        with open(f, newline="", encoding="utf-8-sig") as fh:
            rows = list(csv.DictReader(fh))
        if not rows or "location" not in rows[0]:
            continue
        key = (rows[0]["location"], rows[0]["medium"])
        stamp = rows[0].get("timestamp_utc", "")
        if key in found and found[key][0] >= stamp:
            continue
        found[key] = (stamp, {f"{r['service']} {r['host']}:{r['port']}": r for r in rows})
    return {k: v[1] for k, v in found.items()}


def build_udp(udp, keys):
    """Detail rows and summary for the UDP section, in the same column order as the other tables."""
    probes = OrderedDict()
    for k in keys:
        for name, r in udp.get(k, {}).items():
            probes.setdefault(name, r.get("purpose", ""))
    detail = []
    for name, purpose in probes.items():
        cells = []
        for k in keys:
            r = udp.get(k, {}).get(name)
            if not r:
                cells.append(("not tested", "neutral"))
                continue
            v = r["result"]
            text = f"{v} ({float(r['reply_ms']):.0f} ms)" if v == "OK" and r.get("reply_ms") else v
            cells.append((text, UDP_CLASS.get(v, "neutral")))
        values = {c[0].split(" (")[0] for c in cells if c[0] not in NOT_RESULTS}
        detail.append({"site": name, "category": purpose, "cells": cells, "differs": len(values) > 1})
    counts = [Counter() for _ in keys]
    for row in detail:
        for i, (v, _) in enumerate(row["cells"]):
            if v not in NOT_RESULTS:
                counts[i][v.split(" (")[0]] += 1
    summary = [(v, [c[v] for c in counts]) for v in sorted({v for c in counts for v in c})]
    return detail, summary


# ---- output -------------------------------------------------------------------

INTRO = {
    "DNS": "Does the site's name resolve on this network's own DNS, and does it agree with Google and Cloudflare? "
           "OK = normal, BLOCKED = only public DNS answered, SPOOFED = network DNS gave a fake/private address, "
           "FAILURE = no resolver could resolve it.",
    "ICMP": "Do ping replies come back from the site's IP? yes (average round trip) / no.",
    "HTTPS": "TCP → TLS → HTTP on port 443. OK = real certificate and a reply; INTERCEPTED = certificate not trusted "
             "(often a firewall); TLS_RESET = cut off during the handshake (often filtering by site name); "
             "HTTP_ERROR = the site answered with an error (a 403 is often the site's own bot blocking).",
    "SNI": "Only for sites whose HTTPS test failed: why? The tool swaps the site's address and name separately using a "
           "neutral server. BY_NAME = blocked because of the site's name (read from the unencrypted start of the "
           "connection); BY_IP = blocked because of its address; BY_NAME_AND_IP = both; NETWORK_DNS_IP = the "
           "address the network's DNS gave fails, but the one from Google/Cloudflare works; UNCLEAR = both swaps "
           "got through (probably the site itself); not needed = HTTPS worked.",
    "App": "Only for runs made with --app: each site opened in a real browser. LOADED = the page and every piece of it "
           "loaded; LOADED_WITH_FAILURES = the page loaded but some pieces failed (media = video/audio, script, image, "
           "xhr/fetch = data the page asks for); HTTP_ERROR = the page answered with an error; FAILED_... = the page "
           "itself didn't load (the browser's own reason); TIMEOUT = it never finished loading. Some failures (ads, "
           "trackers) happen on every network, so look for failures that appear on one network and not another.",
    "Ports": "TCP connection to each port on the site's IP. OK = the right service answered; PRX = connected too fast, "
             "a device in the middle probably answered; SIL = connected but silent; UNX = wrong protocol answered; "
             "RST = cut off after connecting; CLS = refused; FLT = no reply; UNR = no route. "
             "A port that is FLT everywhere usually just means the site doesn't use it.",
    "UDP": "Run once per location and medium (not per site), against public services that always answer UDP: "
           "outside DNS servers, STUN (video and voice calls), NTP (clock sync) and QUIC (HTTP/3, the fast web). "
           "OK = valid reply; NO_REPLY = dropped on the way; REJECTED = an 'unreachable' error came back; "
           "BAD_REPLY = something answered wrongly; SUSPECT_PROXY = answered in under 2 ms, so probably by a "
           "local device rather than the real service.",
}

ROW_HEADS = {"UDP": ("Probe", "Used for")}

CSS = """
:root{--bg:#fbfaf7;--fg:#1f1d1a;--muted:#6b665e;--line:#e4e0d8;--head:#f1eee8;
--good:#dcefdc;--good-fg:#1d5a2a;--bad:#f6d9d6;--bad-fg:#8a1f17;--warn:#f7ebcc;--warn-fg:#7a5a06;
--neutral:#efede9;--neutral-fg:#5e5a53;--diff:#3d6fd6}
@media (prefers-color-scheme:dark){:root{--bg:#18171a;--fg:#ece9e4;--muted:#a19c94;--line:#34323a;--head:#232228;
--good:#1f3b25;--good-fg:#a6dcb0;--bad:#47221f;--bad-fg:#f3b0a8;--warn:#43381a;--warn-fg:#ecd28a;
--neutral:#2a292e;--neutral-fg:#b9b4ad;--diff:#7ea2f0}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1200px;margin:0 auto;padding:28px 16px 64px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 6px}h3{font-size:15px;margin:18px 0 6px}
p.lead,p.note{color:var(--muted);margin:4px 0 12px;max-width:80ch}
nav{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}
nav a{color:var(--fg);text-decoration:none;border:1px solid var(--line);border-radius:999px;padding:4px 12px;background:var(--head)}
.wrap{overflow-x:auto;border:1px solid var(--line);border-radius:8px}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{padding:6px 9px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;white-space:nowrap}
th{background:var(--head);position:sticky;top:0;font-weight:600}
td.site{font-weight:500}td.cat{color:var(--muted)}
tr.differs td.site::before{content:"● ";color:var(--diff)}
.c{display:inline-block;padding:1px 7px;border-radius:5px}
.good{background:var(--good);color:var(--good-fg)}.bad{background:var(--bad);color:var(--bad-fg)}
.warn{background:var(--warn);color:var(--warn-fg)}.neutral{background:var(--neutral);color:var(--neutral-fg)}
.p{display:inline-block;padding:0 5px;margin:1px 2px 1px 0;border-radius:4px;font-size:12px}
label.toggle{display:inline-flex;gap:6px;align-items:center;margin:4px 0 10px;color:var(--muted);cursor:pointer}
body.only-diff tr.same{display:none}
.runs td{white-space:normal}
"""

JS = """
document.getElementById('onlydiff').addEventListener('change',e=>{
  document.body.classList.toggle('only-diff',e.target.checked);});
"""


def esc(s):
    return html.escape(str(s))


def write_html(path, runs, keys, labels, ports, tables, summaries):
    h = []
    h.append(f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
             f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>Firewall Probe Tables</title><style>{CSS}</style></head><body><main>")
    h.append("<h1>Campus Firewall Probe: results by script</h1>")
    h.append(f"<p class='lead'>{len(keys)} runs (location · medium), "
             f"{len(tables['DNS'])} sites. One section per test script: a summary, then every site.</p>")
    h.append("<nav>" + "".join(f"<a href='#{n.lower()}'>{n}</a>" for n in tables) + "</nav>")

    h.append("<h3>Runs</h3><div class='wrap'><table class='runs'><tr><th>Location</th><th>Medium</th>"
             "<th>WiFi name</th><th>Date (UTC)</th><th>File</th></tr>")
    for k in keys:
        m = runs[k]["meta"]
        h.append(f"<tr><td>{esc(m['location'])}</td><td>{esc(m['medium'])}</td><td>{esc(m['ssid'] or '-')}</td>"
                 f"<td>{esc(m['date'])}</td><td>{esc(m['file'])}</td></tr>")
    h.append("</table></div>")
    h.append("<label class='toggle'><input type='checkbox' id='onlydiff'> "
             "Show only sites whose result differs between runs (marked ●)</label>")

    run_heads = "".join(f"<th>{esc(l)}</th>" for l in labels) + "</tr>"
    for name, detail in tables.items():
        a, b = ROW_HEADS.get(name, ("Site", "Category"))
        head = f"<tr><th>{a}</th><th>{b}</th>" + run_heads
        h.append(f"<h2 id='{name.lower()}'>{name}</h2><p class='note'>{esc(INTRO[name])}</p>")
        first = "Port" if name == "Ports" else "Result"
        h.append(f"<h3>Summary</h3><div class='wrap'><table><tr><th>{first}</th>"
                 + "".join(f"<th>{esc(l)}</th>" for l in labels) + "</tr>")
        for v, counts in summaries[name]:
            h.append(f"<tr><td>{esc(v)}</td>" + "".join(f"<td>{esc(c)}</td>" for c in counts) + "</tr>")
        h.append("</table></div>")
        h.append(f"<h3>{'Every probe' if name == 'UDP' else 'Every site'}</h3><div class='wrap'><table>" + head)
        for row in detail:
            cls = "differs" if row["differs"] else "same"
            h.append(f"<tr class='{cls}'><td class='site'>{esc(row['site'])}</td><td class='cat'>{esc(row['category'])}</td>")
            if name == "Ports":
                for parts in row["cells"]:
                    if not parts:
                        h.append("<td><span class='c neutral'>not tested</span></td>")
                    else:
                        h.append("<td>" + "".join(f"<span class='p {c}'>{p} {esc(s)}</span>" for p, s, c in parts) + "</td>")
            else:
                for v, c in row["cells"]:
                    h.append(f"<td><span class='c {c}'>{esc(v or '-')}</span></td>")
            h.append("</tr>")
        h.append("</table></div>")
    h.append(f"<script>{JS}</script></main></body></html>")
    Path(path).write_text("".join(h), encoding="utf-8")


def write_csvs(out, keys, labels, tables, summaries):
    for name, detail in tables.items():
        with open(out / f"{name.lower()}.csv", "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            a, b = ROW_HEADS.get(name, ("site", "category"))
            w.writerow([a.lower(), b.lower().replace(" ", "_"), "differs_between_runs"] + labels)
            for row in detail:
                vals = row["texts"] if name == "Ports" else [v for v, _ in row["cells"]]
                w.writerow([row["site"], row["category"], "yes" if row["differs"] else ""] + vals)
    with open(out / "summary.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["script", "result"] + labels)
        for name, lines in summaries.items():
            for v, counts in lines:
                w.writerow([name, v] + counts)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", default=str(HERE / "results"), help="folder with main.py results files")
    ap.add_argument("--out", default=None, help="where to write the tables (default: <results>/tables)")
    args = ap.parse_args()

    runs = load_runs(args.results)
    if not runs:
        raise SystemExit(f"No usable results files in {args.results}")
    out = Path(args.out) if args.out else Path(args.results) / "tables"
    out.mkdir(parents=True, exist_ok=True)

    keys, labels, ports, tables, summaries = build(runs)
    udp = load_udp(args.results)
    if any(k in udp for k in keys):
        tables["UDP"], summaries["UDP"] = build_udp(udp, keys)
    write_html(out / "tables.html", runs, keys, labels, ports, tables, summaries)
    write_csvs(out, keys, labels, tables, summaries)

    print(f"\n{len(keys)} runs: " + "; ".join(f"{loc} / {med}" for loc, med in keys))
    print(f"{len(tables['DNS'])} sites, ports {', '.join(map(str, ports))}")
    for name, detail in tables.items():
        what = "probes" if name == "UDP" else "sites"
        print(f"  {name:<6} {what} that differ between runs: {sum(r['differs'] for r in detail)}")
    print(f"\nWritten to {out}  (open tables.html in a browser)")


if __name__ == "__main__":
    main()
