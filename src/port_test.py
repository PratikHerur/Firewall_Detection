"""
port_test.py

Tests whether TCP ports on an IP are really usable, not just "connectable".

Why: on some networks a device in the middle completes the TCP handshake for
any address and port, so "connect succeeded" proves nothing. This module
therefore does two extra things:

    1. SELF-CHECK  - once per run, it tries to connect to 192.0.2.1 (a reserved
       documentation address that is never routable) on the same ports.
       On a normal network every attempt times out. If one succeeds, the
       network is "tcp_terminating": something answers for destinations that
       do not exist, so unverified TCP successes cannot be trusted.
    2. SERVICE CHECK - after connecting, it checks that the right protocol
       answers (an SSH banner on 22, an HTTP reply on 80, a TLS handshake on
       443, ...).

Per-port results:
    OPEN_VERIFIED       - the expected protocol answered. The port is really usable.
    OPEN_UNEXPECTED     - connected and data came back, but not the expected protocol.
    OPEN_SILENT         - connected, but the service sent nothing (could not verify).
    SUSPECT_PROXY       - connected, but treat as not open, because either
                          (a) the self-check says this network answers for
                          non-existent addresses and the port was silent, or
                          (b) the port connected in under half the time the
                          site's real web server took (see fast_connect_ports):
                          too fast to have reached the site, so a device in
                          the middle answered. Flagged ports are also listed
                          in port_fast_connect.
    RESET_AFTER_CONNECT - connected, then closed or reset before the protocol answered.
    CLOSED              - the host actively refused (RST).
    FILTERED            - no answer at all (timeout), the typical firewall drop.
    UNREACHABLE         - the network reported no route / unreachable.
    ERROR               - anything else.

Self-check outcomes (column port_selfcheck):
    clean             - 192.0.2.1 never answered (normal).
    tcp_terminating   - a connection to 192.0.2.1 succeeded.
    rst_injected      - 192.0.2.1 actively refused instead of timing out.

What main.py calls (same shape as icmp_test.run and https_test.run):
    run(domain, ip, config) -> {"status": "success" | "failure",
                                "ip":     the IP tested | None,
                                "data":   {...flat, keys are PORT_COLUMNS...},
                                "error":  None | {"type": ..., "message": ...}}

    success: at least one port is OPEN_VERIFIED.
    failure: NO_IP, or NO_VERIFIED_PORT (error message lists every port's result).

    config is main.py's SimpleNamespace (a plain dict also works). Used if present:
        port_target_ip        test this IP instead of the one from the DNS test
                              (use it to point the test at a server you control)
        timeout               seconds for each TCP connect (default 4)
        port_connect_timeout  overrides timeout
        port_banner_timeout   seconds to wait for the service to speak (default 4)

The ports tested are the PORTS list below. PORT_COLUMNS is built from it, so
change PORTS here (not in config) to keep the CSV columns consistent.

Note: testing 21/22/gaming ports against ordinary website IPs mostly shows the
website's own firewall. For a meaningful port survey, point port_target_ip at a
server you control with those ports open.
"""

import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor


# Configuration

PORTS = [21, 22, 80, 443, 8080, 27015]

# Which protocol check to run on each port. Ports not listed get the generic
# check (connect, then see whether the service sends anything).
SERVICES = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    80: "http",
    443: "tls",
    8080: "http",
    8443: "tls",
}

CONNECT_TIMEOUT = 4.0
BANNER_TIMEOUT = 4.0
SELF_CHECK_ADDRESS = "192.0.2.1"   # RFC 5737 TEST-NET-1, never routed
SELF_CHECK_TIMEOUT = 2.0

BANNER_PREFIX = {"ssh": b"SSH-", "ftp": b"220", "smtp": b"220", "http": b"HTTP/"}


def columns_for(ports):
    columns = ["port_selfcheck", "port_target_ip"]
    for port in ports:
        columns += [f"port_{port}_result", f"port_{port}_ms"]
    columns += ["port_verified_open", "port_fast_connect"]
    return columns


PORT_COLUMNS = columns_for(PORTS)


# Helpers

def _ms(start):
    return round((time.perf_counter() - start) * 1000, 2)


def _cfg(config, name, default):
    """Read a setting from a SimpleNamespace, a dict, or None."""
    if config is None:
        return default
    if isinstance(config, dict):
        return config.get(name, default)
    return getattr(config, name, default)


# Self-check: does the network answer for an address that cannot exist?

_selfcheck_cache = {}


def selfcheck(ports, timeout=SELF_CHECK_TIMEOUT):
    """Run once per process (cached). Returns clean / tcp_terminating / rst_injected."""

    key = (SELF_CHECK_ADDRESS, tuple(ports))
    if key in _selfcheck_cache:
        return _selfcheck_cache[key]

    outcome = "clean"
    for port in ports:
        try:
            sock = socket.create_connection((SELF_CHECK_ADDRESS, port), timeout=timeout)
            sock.close()
            outcome = "tcp_terminating"
            break
        except ConnectionRefusedError:
            outcome = "rst_injected"
        except OSError:
            pass  # timeout or no route: what a normal network does

    _selfcheck_cache[key] = outcome
    return outcome


# Timing check: did a port connect faster than the site is physically away?

FAST_RATIO = 0.5        # flag a port that connects in under half the reference time
FAST_MIN_REF_MS = 20.0  # skip the check when the site is very close (CDN edge):
                        # at a few ms, normal jitter makes the comparison meaningless
REFERENCE_PORTS = (443, 80)


def fast_connect_ports(outcomes):
    """
    outcomes: {port: (result, connect_ms)}.

    The reference is the fastest connect among REFERENCE_PORTS that were
    OPEN_VERIFIED (a real web server answered, so that time is the real round
    trip to the site). Any other port that connected in under FAST_RATIO of
    that time, without the expected protocol answering, was almost certainly
    answered by a device in the middle, not by the site.

    Returns a sorted list of flagged ports.
    """
    refs = [ms for p, (res, ms) in outcomes.items()
            if p in REFERENCE_PORTS and res == "OPEN_VERIFIED" and ms]
    if not refs:
        return []
    ref = min(refs)
    if ref < FAST_MIN_REF_MS:
        return []
    return sorted(
        p for p, (res, ms) in outcomes.items()
        if p not in REFERENCE_PORTS and ms is not None
        and res in ("OPEN_SILENT", "OPEN_UNEXPECTED", "RESET_AFTER_CONNECT")
        and ms < FAST_RATIO * ref
    )


# Probe one port

def _check_service(sock, domain, port, timeout):
    """After a successful connect: does the right protocol answer?"""

    kind = SERVICES.get(port)
    sock.settimeout(timeout)

    try:
        if kind == "tls":
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE  # certificate trust is the HTTPS test's job
            with context.wrap_socket(sock, server_hostname=domain):
                return "OPEN_VERIFIED"

        if kind == "http":
            sock.sendall(
                f"HEAD / HTTP/1.0\r\nHost: {domain}\r\nConnection: close\r\n\r\n".encode()
            )

        data = sock.recv(64)

    except (ConnectionResetError, ConnectionAbortedError, ssl.SSLEOFError):
        return "RESET_AFTER_CONNECT"
    except socket.timeout:
        return "OPEN_SILENT"
    except ssl.SSLError:
        return "OPEN_UNEXPECTED"
    except OSError:
        return "ERROR"

    if not data:
        return "RESET_AFTER_CONNECT"   # closed straight away

    expected = BANNER_PREFIX.get(kind)
    if expected is None or data.startswith(expected):
        return "OPEN_VERIFIED"
    return "OPEN_UNEXPECTED"


def probe_port(domain, ip, port, connect_timeout=CONNECT_TIMEOUT, banner_timeout=BANNER_TIMEOUT):
    """Return (result, connect_ms) for one port."""

    start = time.perf_counter()
    try:
        sock = socket.create_connection((ip, port), timeout=connect_timeout)
    except socket.timeout:
        return "FILTERED", None
    except ConnectionRefusedError:
        return "CLOSED", _ms(start)
    except OSError:
        return "UNREACHABLE", _ms(start)

    connect_ms = _ms(start)
    try:
        return _check_service(sock, domain, port, banner_timeout), connect_ms
    finally:
        try:
            sock.close()
        except OSError:
            pass


# Public function: the one main.py calls

def run(domain, ip, config):
    """
    Test every port in PORTS on the IP and report back as:

        {"status": "success" | "failure",
         "ip":     the IP tested, or None,
         "data":   flat dict with the PORT_COLUMNS keys,
         "error":  None, or {"type": ..., "message": ...}}
    """

    domain = (domain or "").strip().rstrip(".")
    target = _cfg(config, "port_target_ip", None) or ip
    data = {column: None for column in columns_for(PORTS)}
    data["port_target_ip"] = target

    if not target:
        return {
            "status": "failure", "ip": None, "data": data,
            "error": {"type": "NO_IP",
                      "message": "The DNS test found no usable IP, so there is nothing to test"},
        }

    connect_timeout = _cfg(config, "port_connect_timeout", _cfg(config, "timeout", CONNECT_TIMEOUT))
    banner_timeout = _cfg(config, "port_banner_timeout", BANNER_TIMEOUT)

    check = selfcheck(PORTS)
    data["port_selfcheck"] = check

    with ThreadPoolExecutor(max_workers=len(PORTS)) as pool:
        outcomes = list(pool.map(
            lambda p: probe_port(domain, target, p, connect_timeout, banner_timeout),
            PORTS,
        ))

    fast = fast_connect_ports(dict(zip(PORTS, outcomes)))
    data["port_fast_connect"] = ";".join(str(p) for p in fast)

    verified = []
    summary = []
    for port, (result, ms) in zip(PORTS, outcomes):
        if check == "tcp_terminating" and result == "OPEN_SILENT":
            result = "SUSPECT_PROXY"
        if port in fast:
            result = "SUSPECT_PROXY"
        data[f"port_{port}_result"] = result
        data[f"port_{port}_ms"] = ms
        summary.append(f"{port}:{result}")
        if result == "OPEN_VERIFIED":
            verified.append(port)

    data["port_verified_open"] = ";".join(str(p) for p in verified)

    if verified:
        return {"status": "success", "ip": target, "data": data, "error": None}

    return {
        "status": "failure",
        "ip": target,
        "data": data,
        "error": {"type": "NO_VERIFIED_PORT",
                  "message": f"self-check {check}; " + ", ".join(summary)},
    }


# Standalone testing:  python port_test.py <ip> [domain] [--ports 22,80,443]

if __name__ == "__main__":
    import json
    import sys

    args = [a for a in sys.argv[1:]]
    if "--ports" in args:
        i = args.index("--ports")
        PORTS = [int(p) for p in args[i + 1].split(",")]
        del args[i:i + 2]

    ip = args[0] if args else input("IP to test: ").strip()
    domain = args[1] if len(args) > 1 else ip

    print(json.dumps(run(domain, ip, None), indent=4))