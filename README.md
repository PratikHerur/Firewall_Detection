# Campus Firewall Probe

A command-line tool that tells you **what your current network connection can and can't reach, and at which stage a connection breaks.** It's built for students: run it where you are (a hostel room, a lab, the library) on the connection you use (WiFi or Ethernet), and it shows where your traffic is being stopped or changed.

## Why this exists

"The network" is rarely one thing. On the same campus, a site can load in one building and fail in another, work over Ethernet but not WiFi, or work on port 443 and fail on port 22. From the user's side it all looks like "the site is down", and a browser can't tell you why.

Common reasons the same network behaves differently from place to place:

- **Different subnets or VLANs.** Wired, WiFi, guest, lab and hostel networks are often separate segments with their own firewall rules.
- **Different policies per connection type.** Ethernet ports and WiFi SSIDs can be mapped to different rules.
- **Port-based rules.** Many networks allow web ports (80, 443) and restrict others such as SSH (22), FTP (21), mail or game ports.
- **Different DNS per segment.** Each subnet may get a different resolver, and some resolvers filter or rewrite answers.
- **Address-based filtering.** A site is served from many IP addresses, and a rule may drop some of them.
- **Inspection of the connection itself.** Some devices read the hostname in the TLS handshake (SNI) and block, reset or intercept the connection.
- **Proxies.** Some devices answer a connection on the real server's behalf, so "connected" doesn't mean you reached the server.
- **Sign-in state.** Captive portals can allow traffic only after login.

## The idea: find the stage of discrepancy

A connection to a website goes through stages in order. Each stage depends on the one before it. The tool runs every stage and records the **first one that fails or behaves unexpectedly**. That stage tells you where the restriction is applied.

| # | Stage | Question | Module | Key column |
|---|---|---|---|---|
| 1 | DNS | Does the name resolve, and does the network's resolver agree with public ones? | [`dns_test2.py`](src/dns_test2.py) | `classification` |
| 2 | Reachability | Do ping replies come back? | [`icmp_test.py`](src/icmp_test.py) | `icmp_success` |
| 3 | TCP connect | Does the port accept a connection, or is it dropped or refused? | [`port_test.py`](src/port_test.py) | `port_<n>_result` |
| 4 | Path integrity | Did the connection reach the real server, or did a device in the middle answer? | [`port_test.py`](src/port_test.py) | `port_selfcheck`, `port_fast_connect` |
| 5 | TLS | Does the handshake finish with the site's real certificate? | [`https_test.py`](src/https_test.py) | `https_classification`, `https_stage_failed` |
| 5b | Name or address? | If HTTPS failed: was it blocked because of the site's address, its name, or a bad address from the network's DNS? | [`sni_test.py`](src/sni_test.py) | `sni_verdict` |
| 6 | HTTP | Does the site answer, or does a block page come back? | [`https_test.py`](src/https_test.py) | `https_http_status`, `https_block_keyword` |
| 7 | Application | Does the site actually work in a real browser, or do some pieces (video, scripts, login) fail? (with `--app`) | [`app_test.py`](src/app_test.py) | `app_result`, `app_failed_types` |
| + | UDP | Do calls, clock sync, HTTP/3 and outside DNS get out? (once per run, not per site) | [`udp_test.py`](src/udp_test.py) | `result` in `udp_*.csv` |

**One run shows where a connection stops. Two runs show what the network changed.** A failure can come from the website itself (it doesn't run SSH, or it blocks scripts as bots). To separate that from a network restriction, run the tool on a second network (for example home, or another building) and compare the two with `compare_results.py`. A result that works on one network and fails on the other is a real discrepancy between them.

## The scripts

[`main.py`](src/main.py) is the one script you run. It calls the four test modules in order for every site and writes everything to one results file. The other scripts are listed so you can see what each stage does and where its method comes from.

### Flow control
![Campus Firewall Probe Workflow](assets/workflow.png)

| Script | What it does | Sources |
|---|---|---|
| [`main.py`](src/main.py) | Runs every test for every site, records where and when the run happened, writes the results CSV | Public IP lookup: [ipify](https://www.ipify.org/), [ifconfig.me](https://ifconfig.me/) |
| [`dns_test2.py`](src/dns_test2.py) | Resolves each site with the network's own DNS, Google and Cloudflare, and classifies the answer | [dnspython](https://dnspython.readthedocs.io/), [RFC 1035 (DNS)](https://www.rfc-editor.org/rfc/rfc1035), [Python `ipaddress`](https://docs.python.org/3/library/ipaddress.html), [Google Public DNS](https://developers.google.com/speed/public-dns), [Cloudflare 1.1.1.1](https://developers.cloudflare.com/1.1.1.1/) |
| [`icmp_test.py`](src/icmp_test.py) | Pings the site's IP and records replies, loss and round-trip time | [icmplib](https://github.com/ValentinBELYN/icmplib), [RFC 792 (ICMP)](https://www.rfc-editor.org/rfc/rfc792) |
| [`https_test.py`](src/https_test.py) | Connects on port 443 and checks TCP, then the TLS handshake and certificate, then the HTTP reply | [Python `ssl`](https://docs.python.org/3/library/ssl.html), [Python `socket`](https://docs.python.org/3/library/socket.html), [RFC 8446 (TLS 1.3)](https://www.rfc-editor.org/rfc/rfc8446), [RFC 6066 (SNI)](https://www.rfc-editor.org/rfc/rfc6066), [RFC 9110 (HTTP)](https://www.rfc-editor.org/rfc/rfc9110), [cryptography x509](https://cryptography.io/en/latest/x509/) |
| [`sni_test.py`](src/sni_test.py) | Only when the HTTPS test failed: swaps the site's address and name separately (using a neutral public server) to find out whether the address, the name, or the network DNS's address is the problem | [RFC 6066 (SNI)](https://www.rfc-editor.org/rfc/rfc6066), [RFC 8446 (TLS alerts)](https://www.rfc-editor.org/rfc/rfc8446#section-6), [Python `ssl`](https://docs.python.org/3/library/ssl.html) |
| [`port_test.py`](src/port_test.py) | Tries TCP connections on several ports, checks the right service answers, and flags connections a middlebox probably answered | [Python `socket`](https://docs.python.org/3/library/socket.html), [RFC 9293 (TCP)](https://www.rfc-editor.org/rfc/rfc9293), [RFC 5737 (unroutable test addresses)](https://www.rfc-editor.org/rfc/rfc5737), [RFC 4253 (SSH banner)](https://www.rfc-editor.org/rfc/rfc4253), [RFC 959 (FTP reply)](https://www.rfc-editor.org/rfc/rfc959) |
| [`app_test.py`](src/app_test.py) | With `--app`: opens each site in a real headless browser and records every piece of the page that failed to load, what kind it was and why | [Playwright for Python](https://playwright.dev/python/), [Chromium network error codes](https://source.chromium.org/chromium/chromium/src/+/main:net/base/net_error_list.h) |
| [`udp_test.py`](src/udp_test.py) | Once per run: sends real UDP requests to public services that always answer (outside DNS, STUN for calls, NTP for clock sync, QUIC for HTTP/3) and checks for a valid reply | [RFC 1035 (DNS)](https://www.rfc-editor.org/rfc/rfc1035), [RFC 5389 (STUN)](https://www.rfc-editor.org/rfc/rfc5389), [RFC 5905 (NTP)](https://www.rfc-editor.org/rfc/rfc5905), [RFC 9000 (QUIC, version negotiation)](https://www.rfc-editor.org/rfc/rfc9000) |
| [`compare_results.py`](src/compare_results.py) | Compares two results files site by site and lists what changed | [Python `csv`](https://docs.python.org/3/library/csv.html) |
| [`make_tables.py`](src/make_tables.py) | Builds one table per test script (DNS, ICMP, HTTPS, ports) across every location and medium, as a web page and CSVs | [Python `csv`](https://docs.python.org/3/library/csv.html), [Python `html`](https://docs.python.org/3/library/html.html) |

## Requirements

- Python 3.9 or newer
- From the repo's main folder: `python -m pip install -r requirements.txt` (dnspython, icmplib, certifi, cryptography)

### Works on Windows, macOS and Linux

The tool is plain Python, so it runs on any operating system and any processor (Intel/AMD or ARM, e.g. Apple Silicon Macs or a Raspberry Pi). The parts that differ between systems are handled for you:

| | Windows | macOS | Linux |
|---|---|---|---|
| Command | `python main.py ...` | `python3 main.py ...` | `python3 main.py ...` |
| Ping | icmplib, or the system `ping` | icmplib (no admin needed) | icmplib if allowed, otherwise the system `ping` (no `sudo` needed) |
| Network's own DNS | read from Windows settings | read from `/etc/resolv.conf` | read from `/etc/resolv.conf` (with systemd-resolved this is the local stub `127.0.0.53`, which forwards to the network's DNS) |
| WiFi name | `netsh` | `networksetup` / `ipconfig` | `nmcli`, `iwgetid` or `iw` |
| Trusted certificates | Windows list + `certifi` | system list + `certifi` | system list + `certifi` |

Notes:

- **Ping:** the `icmp_method` column says how each ping was sent. If nothing can send pings, the result says so instead of guessing.
- **WiFi name:** best effort. Newer macOS versions may hide it unless the terminal has Location permission; the run works either way, the `ssid` column is just blank.
- **Certificates:** the tool trusts the computer's own list of certificate authorities **plus** `certifi` (the standard public list). The computer's list alone isn't complete everywhere: Windows only downloads some trusted roots when a browser first needs them (so a normal site like example.com can fail the check from Python), and the python.org installer on macOS starts with no list at all. Without `certifi`, those normal sites would wrongly look `INTERCEPTED`. A firewall's own certificate is in neither list, so real interception is still caught. If neither list exists, the tool warns at the start and marks HTTPS results `LOCAL_NO_CA` (a problem with the computer, not the network).
- **DNS:** on a computer where Python can't read any DNS settings, the DNS result is `NO_SYSTEM_DNS` (again, the computer, not the network). The tool warns at the start of the run and says what to check on that system (e.g. `/etc/resolv.conf` on Linux, `scutil --dns` on macOS, `ipconfig /all` on Windows). The other tests still run, using Google and Cloudflare DNS.

## Usage

```sh
cd src
python main.py --location "A Hostel" --medium WiFi     # Windows
python3 main.py --location "A Hostel" --medium WiFi    # macOS / Linux
```

If you leave out `--location` or `--medium`, it asks for them. It tests every site listed through `websites.csv` (the category files in `data_sheets/`) and writes a **new** file each run into a `results` folder (created next to the script), named after where and when you ran it:

```
src/results/results_AHostel_WiFi_20261117-143000.csv
```

### Options

- `--location <name>`: where you are, e.g. `home`, `"D Block"`, `"Lab CP"`. *(Available)*
- `--medium <WiFi|Ethernet|Other>`: the connection you're testing. *(Available)*
- `--input <file or folder>`: the sites to test. Default: `websites.csv` in the repo's main folder, which is an index: each row names a category (`Sheet_Name`) and points to that category's site list in `data_sheets/` (`Relative_File_Path`). You can also give one category file (e.g. `--input "../data_sheets/Gaming.csv"`), the whole `data_sheets` folder, or any list with one domain or link per line. Full links are cut down to the hostname, and each result row records the site's `category`. *(Available)*
- `--output <file>`: choose the results file name yourself. *(Available)*
- `--timeout <seconds>`: connect timeout. Default 5. *(Available)*
- `-v`: print the full result of every test. *(Available)*
- `--no-udp`: skip the UDP test. *(Available)*
- `--app`: also open every site in a real browser (application test). Adds about 10 seconds per site and needs Playwright (see below). *(Available)*
- `--target <host>`: test one site only. *(Planned)*
- `--ports <list>`: choose the ports to test. *(Planned; for now, edit `PORTS` in `port_test.py`)*

The UDP test runs once at the start and is saved next to the main results, as `src/results/udp_<location>_<medium>_<time>.csv`.

### Optional: the application test (`--app`)

```sh
python -m pip install playwright
python -m playwright install chromium
python main.py --location "A Hostel" --medium WiFi --app
```

On Linux, if the browser complains about missing libraries: `python -m playwright install-deps chromium`. If Playwright isn't installed, the run still works; it warns and marks `app_result` as `NOT_AVAILABLE`.

### Before you run

- **Turn off any VPN or "1.1.1.1 / WARP" app.** Otherwise you're testing the VPN, not the network.
- **Set DNS to automatic (DHCP).** If you've set 8.8.8.8 or 1.1.1.1 by hand, the "network's own resolver" in the DNS test is really Google or Cloudflare, and DNS filtering will be invisible.
- **Use one connection at a time.** For an Ethernet test, turn WiFi off.
- **Log in to the captive portal first**, if the network has one.

### Compare two runs

```sh
python compare_results.py results/results_home_WiFi_....csv results/results_ABlock_WiFi_....csv
```

The first file is the baseline. The script lists every result that differs, per site and per test, labelled `WORSE` (worked on the baseline, fails here), `BETTER` or `CHANGED`, and saves the list as `compare_<baseline>_vs_<other>.csv`.

### Make tables for every location and medium

```sh
python make_tables.py
```

Reads every results file in `src/results/` and writes `src/results/tables/`:

- `tables.html`: one section per test script (DNS, ICMP, HTTPS, SNI, application, ports, UDP). Each has a summary (how many sites got each result, per location and medium) and a table of every site, with one column per location and medium. Sites whose result differs between runs are marked ●, and a checkbox hides the rest. Open it in a browser or send it on.
- `dns.csv`, `icmp.csv`, `https.csv`, `sni.csv`, `app.csv`, `ports.csv`, `udp.csv`, `summary.csv`: the same tables, for Excel.

If a location and medium was run more than once, the latest run is used. Public IPs are left out of the tables.

## Reading the results

Every row starts with where and when it was taken: `run_id`, `timestamp_utc`, `location`, `medium`, `ssid`, `public_ip`. Then read each site left to right, stage by stage. The first stage that isn't normal is the one that matters; later stages usually just follow from it.

### DNS (`classification`)

- `OK`: the network's resolver returned a real public address.
- `BLOCKED`: the network's resolver failed, but Google or Cloudflare answered. The name is filtered at DNS.
- `SPOOFED`: the network's resolver returned a private or fake address (often a block page). The name is rewritten at DNS.
- `FAILURE`: no resolver could resolve it. Usually the name doesn't exist.
- `NO_SYSTEM_DNS`: this computer has no DNS settings Python can read, so the network's resolver wasn't tested. A setup problem, not a block.

### Name or address? (`sni_verdict`)

When the HTTPS test fails, the tool works out why. At the start of every HTTPS connection your computer says the site's name out loud, unencrypted (the SNI), so a firewall can block by **name** as well as by **address**. The tool swaps the two separately, using a neutral public server the network allows (`example.com`, or a fallback):

| Probe | Address | Name sent | Question |
|---|---|---|---|
| `sni_real_ip_neutral_name` | the site's | the neutral server's | Is the **address** reachable? |
| `sni_neutral_ip_real_name` | the neutral server's | the site's | Is the **name** allowed? |
| `sni_public_dns_ip` | from Google/Cloudflare DNS | the site's | Was the network DNS's address the problem? |

A probe gets through if the server answers the handshake (`handshake`, or a TLS `alert` such as "I don't host that name"). It's blocked on `timeout`, `reset`, `closed`, `tcp_fail` or `not_tls`. `same_cert_as_site` means the neutral server, asked for the site's name, came back with the same (fake) certificate as the failed site connection: something reacting to the name answered.

- `BY_NAME`: blocked because of the site's name.
- `BY_IP`: blocked because of the site's address.
- `BY_NAME_AND_IP`: both.
- `NETWORK_DNS_IP`: the address from the network's DNS fails, but the address Google/Cloudflare DNS gives for the same name works.
- `UNCLEAR`: both swaps got through. Probably the site itself, or a rule that needs name and address together.
- `CONTROL_FAILED`: even the neutral server failed here, so this network can't be tested this way.
- blank: not needed (HTTPS worked, or no address to test).

`closed` (the connection was closed without a TLS answer) is counted as blocked, but a few servers close like this when they don't host a name, so treat a verdict that rests on `closed` with care.

### Ports (`port_<n>_result`)

- `OPEN_VERIFIED`: the port accepted a connection and the expected service replied.
- `OPEN_SILENT`: connected, but nothing identifiable replied. Inconclusive.
- `OPEN_UNEXPECTED`: connected, but the wrong protocol replied.
- `SUSPECT_PROXY`: connected, but **a device in the middle probably answered**, not the site. Set when either:
  - the self-check found that this network answers even for an address that can't exist (`port_selfcheck = tcp_terminating`), or
  - the port connected in **under half the time** the site's own web server took (port 443 or 80). Nothing can reach the site and come back faster than the site itself, so something nearby answered. These ports are also listed in `port_fast_connect`.
- `RESET_AFTER_CONNECT`: connected, then cut off before the service answered.
- `CLOSED`: actively refused. The host is reachable but nothing listens on that port.
- `FILTERED`: no reply at all. Something is silently dropping the traffic.
- `UNREACHABLE`: the network reported no route.

### HTTPS (`https_classification`, `https_stage_failed`)

- `OK`: TCP, TLS with a trusted certificate, and HTTP all worked.
- `HTTP_ERROR`: everything worked but the site answered 4xx/5xx. A 403 is often the site's own bot protection, not the network. Compare with another network before concluding.
- `INTERCEPTED`: the certificate isn't trusted, often because a firewall presented its own. If the page looks like a block page, the matching word is in `https_block_keyword`.
- `CERT_ERROR`: the certificate was rejected for another reason (expired, wrong name).
- `TCP_TIMEOUT`, `TCP_REFUSED`, `TCP_FAIL`: stopped at TCP.
- `TLS_RESET`: reset during the handshake. This often means filtering on the hostname (SNI).
- `TLS_TIMEOUT`, `TLS_FAIL`: other handshake failures.
- `NO_RESPONSE`: TLS worked, but no HTTP data came back.
- `LOCAL_NO_CA`: this computer's Python has no trusted certificates, so nothing could be checked. Fix with `pip install certifi`.

### UDP (`udp_*.csv`, one row per probe)

UDP has no connection to accept or refuse, so the test uses public services that always answer, and checks the reply really answers our request:

| Probe | Stands for | Port |
|---|---|---|
| DNS to 8.8.8.8 and 1.1.1.1 | asking outside DNS servers directly | 53 |
| STUN (Google, Cloudflare) | video and voice calls (Meet, WhatsApp, Discord) | 19302, 3478 |
| NTP (Google, Cloudflare, pool.ntp.org) | clock sync | 123 |
| QUIC (Google, YouTube, Cloudflare) | HTTP/3, the faster way many sites load | 443 |

- `OK`: a valid reply to our exact request came back.
- `NO_REPLY`: nothing came back. Since these services always answer, this means it was dropped on the way.
- `REJECTED`: an "unreachable" error came back instead.
- `BAD_REPLY`: something answered, but wrongly (e.g. "example.com doesn't exist" from a DNS server). A device in the middle may be answering.
- `SUSPECT_PROXY`: a valid reply in under 2 ms. No public service is that close, so a local device probably answered.
- `NO_DNS`: the service's name couldn't be resolved, so it wasn't tested.

If QUIC is blocked, websites still load (browsers fall back to TCP); calls with STUN blocked often fail or keep dropping.

### Application (`app_result`, with `--app`)

A page pulls in many pieces (scripts, images, video, data), often from other domains. A network can block just one of them, so the page opens but the video never plays. The browser test records every piece that failed:

- `LOADED`: the page and every piece of it loaded.
- `LOADED_WITH_FAILURES`: the page loaded, but some pieces failed. `app_failed_types` says what kind (`media` = video/audio, `script`, `image`, `xhr`/`fetch` = data the page asks for), `app_failed_domains` where from, and `app_failed_errors` why (e.g. `ERR_CONNECTION_RESET`).
- `HTTP_ERROR_<code>`: the page answered with an error.
- `FAILED_<reason>`: the page itself didn't load; the reason is the browser's own (e.g. `FAILED_ERR_CONNECTION_RESET`, `FAILED_ERR_CERT_AUTHORITY_INVALID`).
- `TIMEOUT`: the page never finished loading.
- `app_left_site = yes`: the page ended up on a different site (a login portal or block page shows up here, in `app_final_url`).

Failures the browser causes itself are not counted: cancelled requests (`ERR_ABORTED`) and the browser's own security rules (`ERR_BLOCKED_BY_ORB`, `ERR_BLOCKED_BY_RESPONSE`, `ERR_BLOCKED_BY_CSP`, `ERR_BLOCKED_BY_CLIENT`). Some pieces (ads, trackers) still fail on every network. Compare with another network: a failure that appears only here (e.g. `media` from a video domain) is a partial restriction.

### Rules of thumb

- **Read stage by stage.** A DNS failure explains everything after it.
- **One run isn't proof.** Compare with another network, and repeat surprising results at a different time.
- **A website's port results mostly show the website's own firewall.** `FILTERED` on github.com:8080 just means GitHub doesn't run anything there. It becomes a finding only when the same site and port work on another network.
- **`FILTERED` doesn't say who dropped the packets.** It could be the network, an upstream provider, or the destination.
- **The timing check has a blind spot.** When a site's server is very close (under about 20 ms, common with CDNs), the comparison isn't reliable, so the check is skipped.

## Optional: confirming results with your own server

Testing against websites can't always tell "the network blocked this port" from "the website doesn't use it", and a device in the middle can fake a successful connection. The strongest check is to test against a server you control and **compare what your laptop saw with what the server actually received**.

The setup used so far:

- **A small cloud server** (e.g. AWS EC2) with a public IP and the test ports open in its firewall.
- **`survey_listeners.py`** on the server: answers each test port with a known reply (`SURVEY-OK-<port>`, or a "survey test page" on HTTP ports), so the client can tell your server answered and not a middlebox.
- **`survey_fingerprint.py`** on the server: logs the first packet (SYN) of every incoming connection, with its TTL, window size and TCP options, to `syn_fingerprints.csv`.
- **`survey_compare.py`**: joins the client results with the server log and gives a verdict per port:
  - `OK`: the server received your own, unmodified connection.
  - `OPEN_BUT_SYN_ALTERED`: the server received a connection, but not the one your laptop sent. A proxy opened its own.
  - `NO_SYN_AT_SERVER`: nothing arrived. Dropped on the way (check the server's own firewall first).

Server setup:

- Give it a public IP. Private addresses such as `192.168.x.x` and `10.x.x.x` aren't reachable from outside their own network.
- Open the test ports in the provider's firewall (e.g. the AWS security group) and in the server's OS firewall.
- Use key-based SSH only, expose only the ports you test, and keep nothing private on the machine.
- If the IP changes after the server is stopped and started, update the target address (or attach a fixed IP).

*Current status:* the server check works with results from the Windows survey kit (`survey_client.ps1`). Feeding `port_test.py` results into it is planned.

## Example: what one run found

A Block hostel WiFi, compared with a home Jio WiFi baseline (one run each, November 2026). Treat it as an illustration, not a final result.

| Test | Stage where it differed | What happened |
|---|---|---|
| SSH (22) to own server | none | Reached the server untouched |
| FTP (21) to own server | Path integrity | "Connected" in 10 ms; a campus device opened its own connection to the server |
| HTTP (80, 8080) to own server | HTTP | Campus answered `403 Forbidden` itself; the server was never contacted |
| HTTPS (443) to own server | Path integrity | A campus device took the connection and waited; the server was never contacted |
| Ports 23, 25, 2121, 3074, 27015 | TCP connect | Dropped; nothing reached the server |
| Ping | Reachability | No replies |
| 15 of 19 gaming websites | TLS | Certificate rejected: the handshake was intercepted based on the site name |
| DNS for 100 websites | none | Campus DNS matched Google and Cloudflare for every site |

## Privacy

Results files contain your public IP, WiFi name, location and the time of the run. Keep them out of any public repository. If friends run the tool for you, tell them what it records.

## Limitations

- A run describes one connection at one moment. It shows where a connection fails, not who is responsible.
- Throttling and deeper content filtering can be invisible to these tests.
- Only test networks and servers you're authorised to use.

## Running with Docker (any OS)
 
Docker packs Python, the libraries and these scripts into one image, so the tool runs the same way on
Windows, macOS and Linux without installing Python. Install Docker Desktop (Windows/macOS) or Docker
Engine (Linux), open it, and run these commands from the repo's main folder.
 
Build the image once (and again after you change any code):
 
    docker build -t netsurvey .
 
Run it (Windows PowerShell or macOS Terminal):
 
    docker run --rm -it -v "${PWD}/src/results:/survey/src/results" netsurvey --location "A Hostel" --medium WiFi
 
On Linux, add `--network host` so the container uses the computer's own network directly:
 
    docker run --rm -it --network host -v "${PWD}/src/results:/survey/src/results" netsurvey --location "A Hostel" --medium WiFi
 
The browser test (`--app`) needs a bigger image with Chromium in it (over 1 GB). Build it once, and
keep `--shm-size=1g` when running it, because Chromium needs more shared memory than Docker gives by
default:
 
    docker build -t netsurvey-app --build-arg WITH_BROWSER=1 .
    docker run --rm -it --shm-size=1g -v "${PWD}/src/results:/survey/src/results" netsurvey-app --location "A Hostel" --medium WiFi --app
 
The `-v` part links the container's results folder to `src/results` on your computer, so the results
files appear there as usual. The tool prints paths like `/survey/src/results/...`: that is the same
folder, seen from inside the container.
 
### How Docker results compare with a normal run
 
We checked this by running the tool in Docker and normally, at the same place, and comparing the two
files with `compare_results.py`: on Windows (home Jio WiFi, with and without `--app`) and on macOS
(home WiFi). The check runs are in `src/results/docker_checks/`.
 
DNS, ping, HTTPS, blocking (including DNS-based blocks) and the results of every port matched. The
differences that remained were sites changing their answer from minute to minute (mostly 403 bot
checks), plus these small effects of Docker:
 
- **Proxy labels on port 21.** Docker adds a small delay to every connection, so a few more nearby
  sites get labelled `SUSPECT_PROXY` (a normal run says `OPEN_SILENT`, "can't tell"). For distant
  servers both agree.
- **Sites that never answer, in the browser test.** A normal run reports `FAILED_ERR_CONNECTION_TIMED_OUT`;
  Docker reports `FAILED_ERR_CONNECTION_REFUSED`. The site fails either way. The port test is not
  affected.
- **Bot-check pages in the browser test.** On some 403 bot-check pages (mostly Cloudflare), Docker's
  browser logs one extra failed request. Docker runs the Linux version of Chromium, which bot checks
  treat a little differently.
- **The WiFi name is not recorded,** because the container cannot see the WiFi adapter. Always give
  `--medium`.
- **File names use UTC time,** because the container has no time zone set.
 
Why the differences: on Windows and macOS, Docker runs Linux in a small hidden virtual machine and
opens each connection again from your computer on the container's behalf. On Linux with
`--network host` there is no such relay, so results are the same as a normal run.
 
For survey numbers that will be reported, a normal (non-Docker) run is still the reference. Docker is
the easy way to install and run the tool and see what is blocked.
 
