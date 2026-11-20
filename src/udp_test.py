"""
udp_test.py

Tests whether UDP traffic gets out of this network, using public services that
always answer UDP. Everything else in the tool uses TCP; video calls, games,
VPNs and HTTP/3 (QUIC) use UDP, which networks often treat differently.

Each probe sends one well-formed request and checks that a matching, valid
reply comes back. Because these services always answer, "no reply" here
really does mean something in between dropped the traffic.

    Service  What it stands for                                  Port
    DNS      asking an outside DNS server directly (8.8.8.8 ...)  53
    STUN     video/voice calls (Meet, WhatsApp, Discord ...)      3478 / 19302
    NTP      clock sync                                           123
    QUIC     fast web, HTTP/3 (YouTube, Google, Instagram ...)    443

Results per probe:
    OK         - a valid reply to our exact request came back.
    SUSPECT_PROXY - a valid reply came back in under 2 ms. No public service on
                 the internet is that close, so a device on the local network
                 probably answered instead (same idea as the TCP timing check).
    NO_REPLY   - nothing came back after every attempt: dropped on the way.
    REJECTED   - an "unreachable" error came back instead (something refused it).
    BAD_REPLY  - something answered, but not with a valid reply to our request
                 (could be a device in the middle).
    NO_DNS     - the service's name could not be resolved, so it wasn't tested.
    ERROR      - anything else.

What main.py calls (once per run, not per site):
    run_all(config) -> list of dicts, one per probe, keys = UDP_COLUMNS

Plain Python sockets, no admin/root rights needed; works the same on Windows,
macOS and Linux. Probes run in parallel, so the whole test takes a few seconds.

Standalone:  python udp_test.py
"""

import os
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor


# Settings

ATTEMPTS = 3          # UDP can lose packets, so try a few times
REPLY_TIMEOUT = 2.0   # seconds to wait for each reply
FAST_MS = 2.0         # a reply faster than this can't have come from the internet

PURPOSE = {
    "DNS": "Outside DNS servers (direct)",
    "STUN": "Video and voice calls",
    "NTP": "Clock sync",
    "QUIC": "Fast web (HTTP/3)",
}

# (service, host, port)
PROBES = [
    ("DNS", "8.8.8.8", 53),
    ("DNS", "1.1.1.1", 53),
    ("STUN", "stun.l.google.com", 19302),
    ("STUN", "stun.cloudflare.com", 3478),
    ("NTP", "time.google.com", 123),
    ("NTP", "time.cloudflare.com", 123),
    ("NTP", "pool.ntp.org", 123),
    ("QUIC", "www.google.com", 443),
    ("QUIC", "www.youtube.com", 443),
    ("QUIC", "cloudflare-quic.com", 443),
]

UDP_COLUMNS = ["service", "purpose", "host", "ip", "port", "result", "reply_ms", "attempts", "detail"]


# ---- DNS (RFC 1035): ask for the A record of example.com ----------------------

def dns_request():
    txid = os.urandom(2)
    header = txid + b"\x01\x00" + b"\x00\x01" + b"\x00\x00" * 3   # RD set, 1 question
    qname = b"".join(bytes([len(p)]) + p.encode() for p in "example.com".split(".")) + b"\x00"
    return header + qname + b"\x00\x01\x00\x01", txid


def dns_check(reply, txid):
    if len(reply) < 12 or reply[:2] != txid or not reply[2] & 0x80:
        return False, "not a DNS answer to our question"
    rcode = reply[3] & 0x0F
    answers = struct.unpack("!H", reply[6:8])[0]
    if rcode != 0 or answers == 0:
        # example.com always exists, so "not found" or an empty answer is wrong
        return False, (f"wrong answer for example.com (rcode {rcode}, {answers} answers): "
                       "a device in the middle may be answering or rewriting DNS")
    return True, f"{answers} answer(s)"


# ---- STUN (RFC 5389): Binding Request -----------------------------------------

STUN_COOKIE = 0x2112A442


def stun_request():
    txid = os.urandom(12)
    return struct.pack("!HHI", 0x0001, 0, STUN_COOKIE) + txid, txid


def stun_check(reply, txid):
    if len(reply) < 20:
        return False, "too short for STUN"
    msg_type, length, cookie = struct.unpack("!HHI", reply[:8])
    if cookie != STUN_COOKIE or reply[8:20] != txid:
        return False, "not a reply to our STUN request"
    if msg_type != 0x0101:
        return False, f"STUN error response (type 0x{msg_type:04x})"
    # Find the address the server saw us as (XOR-MAPPED-ADDRESS, or MAPPED-ADDRESS)
    pos, end = 20, min(len(reply), 20 + length)
    while pos + 4 <= end:
        attr, alen = struct.unpack("!HH", reply[pos:pos + 4])
        val = reply[pos + 4:pos + 4 + alen]
        if attr in (0x0020, 0x0001) and len(val) >= 8 and val[1] == 0x01:
            port = struct.unpack("!H", val[2:4])[0]
            addr = struct.unpack("!I", val[4:8])[0]
            if attr == 0x0020:
                port ^= STUN_COOKIE >> 16
                addr ^= STUN_COOKIE
            return True, f"seen from outside as port {port}"
        pos += 4 + alen + (-alen % 4)
    return True, "binding success"


# ---- NTP (RFC 5905): client request ---------------------------------------------

def ntp_request():
    token = os.urandom(8)                       # goes in the Transmit Timestamp field
    return b"\x23" + b"\x00" * 39 + token, token  # LI 0, version 4, mode 3 (client)


def ntp_check(reply, token):
    if len(reply) < 48:
        return False, "too short for NTP"
    mode = reply[0] & 0x07
    if mode != 4:
        return False, f"not an NTP server reply (mode {mode})"
    if reply[24:32] != token:
        return False, "NTP reply does not match our request"
    return True, f"stratum {reply[1]}"


# ---- QUIC (RFC 9000): ask for Version Negotiation ---------------------------------
#
# We send a QUIC long-header packet with a reserved, unsupported version. Any
# QUIC server must answer with a Version Negotiation packet listing the versions
# it supports. This proves UDP/443 works without needing a full QUIC/TLS stack.

QUIC_PROBE_VERSION = 0x1A2A3A4A   # reserved "please negotiate" pattern (0x?a?a?a?a)
QUIC_MIN_SIZE = 1200              # servers ignore smaller initial packets


def quic_request():
    dcid, scid = os.urandom(8), os.urandom(8)
    pkt = (bytes([0xC0 | (os.urandom(1)[0] & 0x3F)])
           + struct.pack("!I", QUIC_PROBE_VERSION)
           + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid)
    return pkt + b"\x00" * (QUIC_MIN_SIZE - len(pkt)), (dcid, scid)


QUIC_NAMES = {0x00000001: "v1", 0x6B3343CF: "v2"}


def quic_check(reply, ids):
    dcid, scid = ids
    if len(reply) < 7 or not reply[0] & 0x80:
        return False, "not a QUIC long-header packet"
    if struct.unpack("!I", reply[1:5])[0] != 0:
        return False, "QUIC reply, but not version negotiation"
    pos = 5
    rd_len = reply[pos]; rd = reply[pos + 1:pos + 1 + rd_len]; pos += 1 + rd_len
    if pos >= len(reply):
        return False, "truncated QUIC reply"
    rs_len = reply[pos]; rs = reply[pos + 1:pos + 1 + rs_len]; pos += 1 + rs_len
    if rd != scid or rs != dcid:
        return False, "QUIC reply does not echo our connection IDs"
    versions = [struct.unpack("!I", reply[i:i + 4])[0] for i in range(pos, len(reply) - 3, 4)]
    named = sorted({QUIC_NAMES.get(v, "") for v in versions} - {""})
    return True, "supports QUIC " + (", ".join(named) if named else f"{len(versions)} version(s)")


BUILDERS = {
    "DNS": (dns_request, dns_check),
    "STUN": (stun_request, stun_check),
    "NTP": (ntp_request, ntp_check),
    "QUIC": (quic_request, quic_check),
}


# ---- one probe -------------------------------------------------------------------

def probe(service, host, port, attempts=ATTEMPTS, timeout=REPLY_TIMEOUT):
    row = {"service": service, "purpose": PURPOSE[service], "host": host, "ip": "",
           "port": port, "result": "", "reply_ms": "", "attempts": 0, "detail": ""}
    try:
        ip = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
    except OSError as exc:
        row.update(result="NO_DNS", detail=f"could not resolve {host}: {exc}")
        return row
    row["ip"] = ip

    build, check = BUILDERS[service]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # connect() makes the OS report "port unreachable" errors back to us and
        # ignore datagrams from any other address
        sock.connect((ip, port))
        sock.settimeout(timeout)
        bad = None
        for attempt in range(1, attempts + 1):
            row["attempts"] = attempt
            request, token = build()
            start = time.perf_counter()
            try:
                sock.send(request)
                while True:
                    reply = sock.recv(4096)
                    ok, detail = check(reply, token)
                    if ok:
                        ms = round((time.perf_counter() - start) * 1000, 2)
                        if ms < FAST_MS:
                            row.update(result="SUSPECT_PROXY", reply_ms=ms,
                                       detail=f"valid reply in {ms} ms, too fast for the internet: "
                                              f"probably answered locally ({detail})")
                        else:
                            row.update(result="OK", detail=detail, reply_ms=ms)
                        return row
                    bad = detail       # keep waiting: the real answer may still come
            except socket.timeout:
                continue
            except (ConnectionRefusedError, ConnectionResetError):
                # Linux/macOS: ConnectionRefusedError; Windows: ConnectionResetError (10054)
                row.update(result="REJECTED", detail="an 'unreachable' error came back")
                return row
        if bad:
            row.update(result="BAD_REPLY", detail=bad)
        else:
            row.update(result="NO_REPLY", detail=f"no reply after {attempts} tries")
        return row
    except OSError as exc:
        row.update(result="ERROR", detail=f"{type(exc).__name__}: {exc}")
        return row
    finally:
        sock.close()


def run_all(config=None, probes=PROBES):
    """Run every probe in parallel; returns one dict per probe, in PROBES order."""
    with ThreadPoolExecutor(max_workers=len(probes)) as pool:
        return list(pool.map(lambda p: probe(*p), probes))


if __name__ == "__main__":
    for r in run_all():
        ms = f"{r['reply_ms']} ms" if r["reply_ms"] != "" else ""
        print(f"{r['service']:<5} {r['host']:<22} {r['port']:<6} {r['result']:<10} {ms:<10} {r['detail']}")
