"""
icmp_test.py

Pings the usable IP found by the DNS test and reports how many packets
were answered and how long they took.

Uses the icmplib library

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
        icmp_min_ms, icmp_avg_ms, icmp_max_ms

    config is accepted because main.py passes it to every test, but it is not
    used yet: the settings come from the constants below.
"""

from icmplib import ping, SocketPermissionError, ICMPLibError


# Settings

PING_COUNT = 4          # packets to send
PING_INTERVAL = 0.5     # seconds between packets
PING_TIMEOUT = 2        # seconds to wait for each reply


ICMP_COLUMNS = [
    "icmp_success",
    "icmp_sent",
    "icmp_received",
    "icmp_loss_pct",
    "icmp_min_ms",
    "icmp_avg_ms",
    "icmp_max_ms",
]


def send_pings(ip, privileged):
    """Send the pings and return icmplib's result object."""

    return ping(
        ip,
        count=PING_COUNT,
        interval=PING_INTERVAL,
        timeout=PING_TIMEOUT,
        privileged=privileged,
    )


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

    try:
        try:
            # First try without admin/root rights.
            host = send_pings(ip, privileged=False)
        except SocketPermissionError:
            # Try the normal way.
            host = send_pings(ip, privileged=True)

    except SocketPermissionError:
        data["icmp_success"] = "error"
        return {
            "status": "failure",
            "data": data,
            "error": {
                "type": "PERMISSION",
                "message": "Not allowed to send ICMP. Run as administrator ",
            },
        }

    except ICMPLibError as exc:
        data["icmp_success"] = "error"
        return {
            "status": "failure",
            "data": data,
            "error": {"type": "ERROR", "message": f"{type(exc).__name__}: {exc}"},
        }

    except Exception as exc:
        data["icmp_success"] = "error"
        return {
            "status": "failure",
            "data": data,
            "error": {"type": "ERROR", "message": f"{type(exc).__name__}: {exc}"},
        }

    # The pings were sent. Fill in the numbers.
    data["icmp_sent"] = host.packets_sent
    data["icmp_received"] = host.packets_received
    data["icmp_loss_pct"] = round(host.packet_loss * 100)

    if host.is_alive:
        data["icmp_success"] = "yes"
        data["icmp_min_ms"] = round(host.min_rtt, 2)
        data["icmp_avg_ms"] = round(host.avg_rtt, 2)
        data["icmp_max_ms"] = round(host.max_rtt, 2)
        return {"status": "success", "data": data, "error": None}

    data["icmp_success"] = "no"
    return {
        "status": "failure",
        "data": data,
        "error": {
            "type": "NO_REPLY",
            "message": f"{host.packets_received} of {host.packets_sent} packets answered",
        },
    }


# Standalone testing
if __name__ == "__main__":
    import json

    ip = input("Enter IP address: ").strip()

    result = run("", ip, {})

    print(json.dumps(result, indent=4))