"""
icmp_test.py

Pings the usable IP found by the DNS test and reports how many packets
were answered and how long they took.

Works on Windows, macOS and Linux (any CPU). It tries, in order:
    1. icmplib without admin/root rights
    2. icmplib with admin/root rights (works if the terminal is elevated)
    3. the operating system's own `ping` command, which every OS ships with
       and which may ping without admin/root rights.
The method that worked is recorded in the icmp_method column.

What main.py calls:
    run(domain, ip, config) -> {"status": "success" | "failure" | "skipped",
                                "data":   {...flat, one CSV row's worth...},
                                "error":  None | {"type": ..., "message": ...}}

    success: at least one packet got a reply.
    failure: no reply, or the ping could not be sent.
             error type is NO_REPLY, PERMISSION or ERROR.
    skipped: the DNS test found no usable IP, so there was nothing to ping.
             error type is NO_IP.

    data keys (always all present, blank when not known):
        icmp_success    "yes", "no", "error" or "skipped"
        icmp_sent, icmp_received, icmp_loss_pct,
        icmp_min_ms, icmp_avg_ms, icmp_max_ms,
        icmp_method     "icmplib", "icmplib_privileged" or "system_ping"

    config is accepted because main.py passes it to every test, but it is not
    used yet: the settings come from the constants below.
"""

import platform
import re
import subprocess

try:
    from icmplib import ping, SocketPermissionError, ICMPLibError
except ImportError:          # icmplib not installed: use the system ping only
    ping = None

    class SocketPermissionError(Exception):
        pass

    class ICMPLibError(Exception):
        pass


# Settings

PING_COUNT = 4             # packets to send
PING_INTERVAL = 0.5        # seconds between packets (icmplib)
PING_TIMEOUT = 2           # seconds to wait for each reply
SYSTEM_PING_DEADLINE = 10  # seconds the system ping may run in total


ICMP_COLUMNS = [
    "icmp_success",
    "icmp_sent",
    "icmp_received",
    "icmp_loss_pct",
    "icmp_min_ms",
    "icmp_avg_ms",
    "icmp_max_ms",
    "icmp_method",
]


def send_pings(ip, privileged):
    """Send the pings with icmplib and return its result object."""

    return ping(
        ip,
        count=PING_COUNT,
        interval=PING_INTERVAL,
        timeout=PING_TIMEOUT,
        privileged=privileged,
    )


# System ping fallback

def system_ping_command(ip):
    """The OS's own ping command, with the right flags for this OS."""
    system = platform.system()
    if system == "Windows":
        # -n count, -w timeout per reply in ms
        return ["ping", "-n", str(PING_COUNT), "-w", str(PING_TIMEOUT * 1000), ip]
    if system in ("Darwin", "FreeBSD", "OpenBSD", "NetBSD"):
        # -c count, -t overall timeout in seconds
        return ["ping", "-c", str(PING_COUNT), "-t", str(SYSTEM_PING_DEADLINE), ip]
    # Linux and others: -c count, -w overall deadline in seconds
    return ["ping", "-c", str(PING_COUNT), "-w", str(SYSTEM_PING_DEADLINE), ip]


def parse_system_ping(text):
    """
    Count replies and pull out round-trip times from ping's output.
    A reply line carries a TTL on every OS and in every language
    ("TTL=" on Windows, "ttl=" on macOS/Linux), so replies are counted by that.
    """
    replies = len(re.findall(r"\bttl[=:]\s*\d+", text, re.IGNORECASE))
    times = []
    for value in re.findall(r"(?:time|zeit|temps|tiempo|tempo|czas)\s*[=<]\s*([\d.,]+)",
                            text, re.IGNORECASE):
        try:
            times.append(float(value.replace(",", ".")))
        except ValueError:
            pass
    return replies, times


def system_ping(ip):
    """Ping with the OS command. Returns (sent, received, [times_ms])."""
    out = subprocess.run(
        system_ping_command(ip),
        capture_output=True, text=True, errors="replace",
        timeout=SYSTEM_PING_DEADLINE + 5,
    )
    replies, times = parse_system_ping(out.stdout + out.stderr)
    return PING_COUNT, min(replies, PING_COUNT), times


def run(domain, ip, config):
    """Ping the IP and report back in the standard format."""

    # Start with every column blank so the CSV always has the same columns.
    data = {column: "" for column in ICMP_COLUMNS}

    # Nothing to ping if the DNS test found no usable IP.
    if not ip:
        data["icmp_success"] = "skipped"
        return {
            "status": "skipped",
            "data": data,
            "error": {"type": "NO_IP", "message": "No usable IP from the DNS test"},
        }

    sent = received = None
    times = []

    # 1 and 2: icmplib, first without and then with admin/root rights
    if ping is not None:
        for privileged, method in ((False, "icmplib"), (True, "icmplib_privileged")):
            try:
                host = send_pings(ip, privileged=privileged)
            except SocketPermissionError:
                continue
            except (ICMPLibError, OSError, ValueError):
                break           # fall through to the system ping
            sent, received = host.packets_sent, host.packets_received
            if host.is_alive:
                times = [host.min_rtt, host.avg_rtt, host.max_rtt]
            data["icmp_method"] = method
            break

    # 3: the OS's own ping command
    if sent is None:
        try:
            sent, received, measured = system_ping(ip)
            if measured:
                times = [min(measured), sum(measured) / len(measured), max(measured)]
            data["icmp_method"] = "system_ping"
        except FileNotFoundError:
            data["icmp_success"] = "error"
            return {
                "status": "failure",
                "data": data,
                "error": {
                    "type": "PERMISSION",
                    "message": "Not allowed to send ICMP and no system ping found. "
                               "Run as administrator (Windows) or with sudo (macOS/Linux).",
                },
            }
        except (subprocess.SubprocessError, OSError) as exc:
            data["icmp_success"] = "error"
            return {
                "status": "failure",
                "data": data,
                "error": {"type": "ERROR", "message": f"{type(exc).__name__}: {exc}"},
            }

    # The pings were sent. Fill in the numbers.
    data["icmp_sent"] = sent
    data["icmp_received"] = received
    data["icmp_loss_pct"] = round((1 - received / sent) * 100) if sent else ""

    if received:
        data["icmp_success"] = "yes"
        if times:
            data["icmp_min_ms"] = round(times[0], 2)
            data["icmp_avg_ms"] = round(times[1], 2)
            data["icmp_max_ms"] = round(times[2], 2)
        return {"status": "success", "data": data, "error": None}

    data["icmp_success"] = "no"
    return {
        "status": "failure",
        "data": data,
        "error": {
            "type": "NO_REPLY",
            "message": f"{received} of {sent} packets answered",
        },
    }


# Standalone testing
if __name__ == "__main__":
    import json

    ip = input("Enter IP address: ").strip()

    result = run("", ip, {})

    print(json.dumps(result, indent=4))
