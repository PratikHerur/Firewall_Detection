"""
dns_test.py

Queries DNS resolvers in this order:
    1. ISP/system-configured DNS
    2. Google DNS (8.8.8.8)
    3. Cloudflare DNS (1.1.1.1)

Classifications: 
    OK       - ISP DNS returns a usable public IPv4 address.
    BLOCKED  - ISP DNS fails or returns no usable answer,
               but public DNS returns a usable public IPv4 address.
    SPOOFED  - ISP DNS returns a non-public IPv4 address,
               while public DNS returns a usable public IPv4 address.
    FAILURE  - No resolver returns a usable public IPv4 address.
    NO_SYSTEM_DNS - This computer has no DNS settings Python can read (seen on
               some Linux setups without /etc/resolv.conf). The network's own
               resolver could not be tested; public DNS was used instead.
               A local setup problem, not a network block.

Works on Windows, macOS and Linux (read from /etc/resolv.conf). On Windows the
DNS servers come from the adapter that is actually connected (the one with a
default route), asked from Windows through PowerShell. The registry, which
dnspython reads by default, also keeps DNS servers of adapters that are no longer
connected (for example campus DNS on a laptop now at home); querying those first
made every lookup time out. If PowerShell gives nothing, the registry is used. On Linux with systemd-resolved, the "ISP" resolver
is the local stub 127.0.0.53, which forwards to the network's DNS.

The selected IP:
    - ISP DNS IP when classification is OK.
    - Public DNS IP when classification is BLOCKED or SPOOFED.
    - None when classification is FAILURE.

What main.py calls:
    run(domain, config) -> {"status": "success" | "failure",
                            "ip":     usable IP | None,
                            "data":   {...flat, one CSV row's worth...},
                            "error":  None | {"type": ..., "message": ...}}

    success: classification is OK, BLOCKED or SPOOFED. ip is the usable IP.
    failure: classification is FAILURE (or the domain was empty). ip is None;
             error type is one of NXDOMAIN, TIMEOUT, NO_PUBLIC_IP, DNS_FAIL,
             INVALID_INPUT.
    data (both cases): domain, classification, ip, resolver, latency_ms, and
             per resolver (isp / google / cloudflare): *_status, *_ips,
             *_time_ms.

    config is accepted because main.py passes it to every test, but it is not
    used yet: resolvers and timeouts come from the constants below.

run_dns_test(domain) does the actual work and returns the detailed dictionary.
"""

import functools
import ipaddress
import platform
import subprocess
import time

import dns.exception
import dns.resolver

# Configuration

DNS_RESOLVERS = [
    ("ISP", None),
    ("Google", "8.8.8.8"),
    ("Cloudflare", "1.1.1.1"),
]

DNS_TIMEOUT = 3.0
DNS_LIFETIME = 5.0


# Can Python read this computer's own DNS settings?

def system_dns_fix_hint():
    """What to check when the computer's DNS settings can't be read, per OS."""
    system = platform.system()
    if system == "Linux":
        return ("Check that /etc/resolv.conf exists and has a 'nameserver' line "
                "(run: cat /etc/resolv.conf). If it is missing, reconnect to the network; "
                "on systems with systemd-resolved, 'resolvectl status' shows the DNS servers in use.")
    if system == "Darwin":
        return ("macOS writes /etc/resolv.conf when you connect to a network. "
                "Turn WiFi off and on (or replug Ethernet), then run again. "
                "'scutil --dns' shows the DNS servers macOS is using.")
    if system == "Windows":
        return ("Reconnect to the network, then check that 'ipconfig /all' lists 'DNS Servers' "
                "for the adapter you are testing.")
    return ("This system keeps its DNS settings somewhere Python's DNS library cannot read. "
            "Run the tool on Windows, macOS or Linux to test the network's own DNS.")


# Windows: DNS servers of the connected adapter only

# IPv4 DNS servers of the adapters that have a default route (the connection in
# use), best route first. Adapters that are unplugged, off, or virtual without a
# gateway (such as Docker's) have no default route, so they are left out.
_WINDOWS_ACTIVE_DNS_PS = (
    "$routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore "
    "-ErrorAction SilentlyContinue | ForEach-Object { "
    "$m = (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 "
    "-ErrorAction SilentlyContinue).InterfaceMetric; "
    "[pscustomobject]@{ Idx = $_.InterfaceIndex; Metric = $_.RouteMetric + $m } } | "
    "Sort-Object Metric; "
    "foreach ($r in $routes) { "
    "(Get-DnsClientServerAddress -InterfaceIndex $r.Idx -AddressFamily IPv4 "
    "-ErrorAction SilentlyContinue).ServerAddresses }"
)


def parse_server_list(text):
    """IPv4 addresses from PowerShell output, one per line, in order, no repeats."""
    servers = []
    for line in text.splitlines():
        line = line.strip()
        try:
            if isinstance(ipaddress.ip_address(line), ipaddress.IPv4Address) and line not in servers:
                servers.append(line)
        except ValueError:
            continue
    return servers


@functools.lru_cache(maxsize=1)
def windows_active_dns():
    """
    The DNS servers Windows is really using, or [] if they can't be found
    (then the registry list from dnspython is used, as before). Asked once per run.
    """
    if platform.system() != "Windows":
        return []
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_ACTIVE_DNS_PS],
            capture_output=True, text=True, timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_server_list(out.stdout)


def system_resolver():
    """A resolver set up like the network's own DNS (the "ISP" lookup)."""
    resolver = dns.resolver.Resolver(configure=True)
    active = windows_active_dns()
    if active:
        resolver.nameservers = active
    return resolver


def system_dns_status():
    """
    (True, servers) if the system DNS settings can be read,
    (False, hint) if not. main.py calls this once at the start of a run.
    """
    try:
        servers = system_resolver().nameservers
    except dns.resolver.NoResolverConfiguration:
        return False, system_dns_fix_hint()
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}. " + system_dns_fix_hint()
    if not servers:
        return False, system_dns_fix_hint()
    return True, [str(x) for x in servers]


# IP validation

def is_usable_public_ip(ip_address):
    """
    Return True if the address is a globally routable IPv4 address.
    """

    try:
        address = ipaddress.ip_address(ip_address)

        return (
            isinstance(address, ipaddress.IPv4Address)
            and address.is_global
        )

    except ValueError:
        return False


# Query one DNS resolver

def query_dns(domain, resolver_name, nameserver):
    """
    Query a resolver for A records.

    nameserver=None means use the system-configured resolver.
    """

    start_time = time.perf_counter()

    try:
        # Only the ISP lookup needs the system DNS configuration.
        if nameserver is None:
            resolver = system_resolver()
        else:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = [nameserver]

        resolver.timeout = DNS_TIMEOUT
        resolver.lifetime = DNS_LIFETIME

        answers = resolver.resolve(
            domain,
            "A",
            lifetime=DNS_LIFETIME,
        )

        response_time_ms = (
            time.perf_counter() - start_time
        ) * 1000

        addresses = sorted({
            str(answer) for answer in answers
        })

        usable_addresses = [
            address
            for address in addresses
            if is_usable_public_ip(address)
        ]

        return {
            "resolver": resolver_name,
            "nameserver": nameserver or "SYSTEM_DEFAULT",
            "status": "SUCCESS" if addresses else "NO_RECORDS",
            "ip_addresses": addresses,
            "usable_public_ips": usable_addresses,
            "response_time_ms": round(response_time_ms, 2),
            "error": None,
        }

    except dns.resolver.NXDOMAIN:
        status = "NXDOMAIN"
        error = "Domain does not exist according to this resolver"

    except dns.resolver.NoResolverConfiguration:
        status = "NO_SYSTEM_DNS"
        error = ("No system DNS configuration found on this computer. "
                 + system_dns_fix_hint())

    except dns.resolver.NoAnswer:
        status = "NO_RECORDS"
        error = "No A records returned"

    except dns.resolver.NoNameservers as exc:
        # dnspython's own message says how each server failed
        status = "NO_NAMESERVERS"
        details = " ".join(str(exc).split())
        error = f"No nameserver returned a usable response: {details}"

    except dns.exception.Timeout:
        status = "TIMEOUT"
        error = "DNS query timed out"

    except Exception as exc:
        status = "ERROR"
        error = f"{type(exc).__name__}: {exc}"

    response_time_ms = (
        time.perf_counter() - start_time
    ) * 1000

    return {
        "resolver": resolver_name,
        "nameserver": nameserver or "SYSTEM_DEFAULT",
        "status": status,
        "ip_addresses": [],
        "usable_public_ips": [],
        "response_time_ms": round(response_time_ms, 2),
        "error": error,
    }


# Run the complete DNS test (detailed result)

def run_dns_test(domain):
    """
    Query ISP, Google, and Cloudflare DNS in order.

    Returns a dictionary containing the three query results,
    final classification, selected IP and which resolver it came from.
    """

    domain = domain.strip().rstrip(".")

    if not domain:
        return {
            "domain": domain,
            "classification": "FAILURE",
            "selected_ip": None,
            "selected_resolver": None,
            "resolver_results": {},
            "error": "Domain cannot be empty",
        }

    resolver_results = {}

    # Query all three resolvers, in the specified order.
    for resolver_name, nameserver in DNS_RESOLVERS:
        resolver_results[resolver_name] = query_dns(
            domain,
            resolver_name,
            nameserver,
        )

    isp_result = resolver_results["ISP"]
    google_result = resolver_results["Google"]
    cloudflare_result = resolver_results["Cloudflare"]

    # Gather usable public IPv4 addresses from public resolvers.
    public_dns_addresses = (
        google_result["usable_public_ips"]
        + cloudflare_result["usable_public_ips"]
    )

    # Prefer Google DNS when it returns a usable address;
    # otherwise, use Cloudflare DNS.
    public_selected_ip = None
    public_selected_resolver = None

    if google_result["usable_public_ips"]:
        public_selected_ip = google_result["usable_public_ips"][0]
        public_selected_resolver = "Google"

    elif cloudflare_result["usable_public_ips"]:
        public_selected_ip = cloudflare_result["usable_public_ips"][0]
        public_selected_resolver = "Cloudflare"

    # Determine the ISP resolver's result.
    isp_addresses = isp_result["ip_addresses"]
    isp_usable_addresses = isp_result["usable_public_ips"]

    if isp_usable_addresses:
        classification = "OK"
        selected_ip = isp_usable_addresses[0]
        selected_resolver = "ISP"

    elif isp_result["status"] == "NO_SYSTEM_DNS" and public_selected_ip is not None:
        # The network resolver was never asked, so this says nothing about blocking.
        classification = "NO_SYSTEM_DNS"
        selected_ip = public_selected_ip
        selected_resolver = public_selected_resolver

    elif public_selected_ip is None:
        classification = "FAILURE"
        selected_ip = None
        selected_resolver = None

    elif isp_addresses:
        # ISP DNS returned an address, but none was globally routable.
        classification = "SPOOFED"
        selected_ip = public_selected_ip
        selected_resolver = public_selected_resolver

    else:
        # ISP DNS failed or returned no address, but public DNS worked.
        classification = "BLOCKED"
        selected_ip = public_selected_ip
        selected_resolver = public_selected_resolver

    return {
        "domain": domain,
        "classification": classification,
        "selected_ip": selected_ip,
        "selected_resolver": selected_resolver,
        "resolver_results": resolver_results,
        "public_dns_usable_addresses": sorted(
            set(public_dns_addresses)
        ),
        "error": None,
    }



# Public function: the one main.py calls

def failure_error(result):
    """
    Pick the error type and message for a FAILURE result,
    based on what each resolver reported.
    """

    if result["error"]:
        return {"type": "INVALID_INPUT", "message": result["error"]}

    resolver_results = result["resolver_results"]

    statuses = {
        item["status"] for item in resolver_results.values()
    }

    message = "; ".join(
        f"{name}: {item['status']}"
        for name, item in resolver_results.items()
    )

    if statuses == {"NXDOMAIN"}:
        error_type = "NXDOMAIN"

    elif statuses == {"TIMEOUT"}:
        error_type = "TIMEOUT"

    elif resolver_results["ISP"]["ip_addresses"]:
        # The ISP answered, but only with non-public addresses,
        # and no public resolver could confirm a real one.
        error_type = "NO_PUBLIC_IP"
        message += (
            "; ISP returned only non-public addresses "
            f"{resolver_results['ISP']['ip_addresses']}"
        )

    else:
        error_type = "DNS_FAIL"

    return {"type": error_type, "message": message}


def flatten_resolvers(resolver_results):
    """
    Turn the nested per-resolver results into flat key/value pairs.
    """

    flat = {}

    for name, _ in DNS_RESOLVERS:
        item = resolver_results.get(name, {})
        prefix = name.lower()

        flat[f"{prefix}_status"] = item.get("status")
        flat[f"{prefix}_ips"] = ";".join(item.get("ip_addresses", []))
        flat[f"{prefix}_time_ms"] = item.get("response_time_ms")

    return flat


def run(domain, config):
    """
    Run the DNS test and report back as:

        {"status": "success" | "failure",
         "ip":     usable IP, or None on failure,
         "data":   flat dict, ready to be written as CSV columns,
         "error":  None, or {"type": ..., "message": ...}}
    """

    result = run_dns_test(domain)

    data = {
        "domain": result["domain"],
        "classification": result["classification"],
        "ip": result["selected_ip"],
        "resolver": result["selected_resolver"],
        "latency_ms": None,
    }
    data.update(flatten_resolvers(result["resolver_results"]))

    if result["classification"] == "FAILURE":
        return {
            "status": "failure",
            "ip": None,
            "data": data,
            "error": failure_error(result),
        }

    selected = result["resolver_results"][result["selected_resolver"]]
    data["latency_ms"] = selected["response_time_ms"]

    return {
        "status": "success",
        "ip": result["selected_ip"],
        "data": data,
        "error": None,
    }


# Standalone testing

if __name__ == "__main__":
    import json

    domain = input("Enter domain: ").strip()

    result = run(domain, {})

    print(json.dumps(result, indent=4))