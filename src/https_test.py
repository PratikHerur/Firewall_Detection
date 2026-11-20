"""
https_test.py

Tests HTTPS access to a domain stage by stage:

    1. TCP connect   (port 443, to the IP chosen by the DNS test)
    2. TLS handshake (SNI = the domain; certificate checked against the system store)
    3. HTTP request  (GET /, first response bytes read)

Why stage by stage: on some networks a TCP connect succeeds even when the
destination is not really reachable (a middlebox can answer the handshake),
so a bare TCP success proves nothing. The first stage that fails tells you
where the restriction is applied.

Classifications:
    OK            - TCP, TLS (trusted certificate) and HTTP all worked; status < 400.
    HTTP_ERROR    - Everything worked but the site answered 4xx/5xx
                    (a 403 is often the site's own bot protection, not the network).
    INTERCEPTED   - The certificate chain is not trusted (e.g. a firewall presenting
                    its own certificate). The page is still fetched with verification
                    off so any block page can be recorded.
    CERT_ERROR    - Certificate rejected for another reason (expired, wrong name...).
    TCP_TIMEOUT / TCP_REFUSED / TCP_FAIL
    TLS_RESET     - Connection closed or reset during the handshake.
    TLS_TIMEOUT / TLS_FAIL
    NO_RESPONSE   - TLS worked, but no HTTP data came back (reset, timeout or empty).
    LOCAL_NO_CA   - This computer's Python has no trusted certificates at all, so
                    nothing can be verified (a local setup problem, not the network).
                    Fix: pip install certifi.
    NO_IP         - No IP to test (none in config and system DNS failed).
    INVALID_INPUT - Empty domain.

What main.py calls (same shape as icmp_test.run: the IP comes from the DNS test):
    run(domain, ip, config) -> {"status": "success" | "failure",
                                "ip":     the IP tested | None,
                                "data":   {...flat, one CSV row's worth...},
                                "error":  None | {"type": ..., "message": ...}}

    success: classification is OK (a 3xx redirect counts as OK).
    failure: anything else; error["type"] is the classification.
    data: always has every key in HTTPS_COLUMNS (all prefixed "https_" so they
          never clash with the DNS or ICMP columns).

    config is main.py's SimpleNamespace (a plain dict also works). Used if present:
        timeout               seconds for the TCP connect (default 6)
        https_connect_timeout overrides timeout for the TCP connect
        https_read_timeout    seconds for TLS and HTTP reads (default 8)

Optional dependency: `cryptography` (pip install cryptography) lets the module
read the issuer/subject of certificates that fail verification. Without it,
issuer/subject are only filled for trusted certificates.
"""

import os
import re
import socket
import ssl
import sys
import time

try:
    from cryptography import x509
except ImportError:  # soft dependency
    x509 = None


# Configuration

HTTPS_PORT = 443
CONNECT_TIMEOUT = 6.0
READ_TIMEOUT = 8.0
MAX_RESPONSE_BYTES = 65536

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)

# Words that suggest a firewall block page (only used when the certificate
# was intercepted, so a site's own "access denied" page is not mistaken for one).
BLOCK_KEYWORDS = (
    "blocked", "access denied", "restricted", "web filter",
    "not allowed", "policy", "sophos",
)

# Python's wording when the chain does not lead to a trusted root
UNTRUSTED_HINTS = (
    "unable to get local issuer",
    "unable to get issuer",
    "self-signed",
    "self signed",
)


# Trusted certificates (CA store), the same on every OS
#
# Python checks certificates against the computer's own list of trusted
# authorities, which isn't complete everywhere:
#   - Windows only downloads some trusted root certificates the first time a
#     browser needs them, and Python can't trigger that. A perfectly normal site
#     (e.g. example.com) can then fail the check.
#   - The python.org installer on macOS starts with no list at all.
# Either way, normal sites would look INTERCEPTED. So the tool trusts the
# system list PLUS the certifi package (the standard public list, the same
# one Firefox uses). A firewall's own certificate is in neither, so real
# interception is still caught. If neither list exists, results say
# LOCAL_NO_CA instead of blaming the network.

def _system_has_cas():
    if sys.platform == "win32":
        return True                      # Python loads the Windows store itself
    paths = ssl.get_default_verify_paths()
    if paths.cafile and os.path.isfile(paths.cafile):
        return True
    if paths.capath and os.path.isdir(paths.capath):
        try:
            return any(os.scandir(paths.capath))
        except OSError:
            return False
    return False


def _find_ca_source():
    try:
        import certifi
        certifi_file = certifi.where()
    except ImportError:
        certifi_file = None
    system = _system_has_cas()
    if system and certifi_file:
        return "system+certifi", certifi_file
    if system:
        return "system", None
    if certifi_file:
        return "certifi", certifi_file
    return "missing", None


CA_SOURCE, _CA_FILE = _find_ca_source()


def ca_store_status():
    """'system+certifi', 'system', 'certifi' or 'missing'. main.py warns when it's missing."""
    return CA_SOURCE


def _new_context():
    context = ssl.create_default_context()        # the system's list
    if _CA_FILE:
        context.load_verify_locations(cafile=_CA_FILE)   # plus certifi's
    return context


# Helpers

def _ms(start):
    return round((time.perf_counter() - start) * 1000, 2)


def _flat_name(name):
    """Flatten the (( ('commonName', 'x'), ), ...) form from getpeercert()."""
    return ",".join("=".join(pair) for rdn in name for pair in rdn)


def _describe_cert(der, peercert):
    """Return (issuer, subject) as strings, or (None, None) if unreadable."""
    if der and x509 is not None:
        try:
            cert = x509.load_der_x509_certificate(der)
            return cert.issuer.rfc4514_string(), cert.subject.rfc4514_string()
        except Exception:
            pass

    if peercert:
        return (
            _flat_name(peercert.get("issuer", ())),
            _flat_name(peercert.get("subject", ())),
        )

    return None, None


def _parse_http(raw):
    """Pull status, redirect target and page title out of a raw HTTP reply."""
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", errors="replace").split("\r\n")

    status = None
    match = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0])
    if match:
        status = int(match.group(1))

    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()

    text = body.decode("utf-8", errors="replace")
    title = None
    title_match = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
    if title_match:
        title = " ".join(title_match.group(1).split())[:120]

    return status, headers.get("location"), title, text


# One full attempt (TCP -> TLS -> HTTP)

def _attempt(domain, ip, verify, connect_timeout, read_timeout):
    """
    Run the three stages once. verify=False accepts any certificate (used only
    to look at what a middlebox presents).

    Returns a dict; error_kind is None when every stage worked.
    """

    r = {
        "error_kind": None, "error_message": None, "stage_failed": None,
        "tcp_ms": None, "tls_ms": None, "http_ms": None,
        "tls_version": None, "cert_issuer": None, "cert_subject": None,
        "http_status": None, "redirect": None, "page_title": None,
        "_text": "",
    }

    def fail(stage, kind, message):
        r["stage_failed"] = stage
        r["error_kind"] = kind
        r["error_message"] = message
        return r

    sock = None
    tls = None

    try:
        # Stage 1: TCP
        start = time.perf_counter()
        try:
            sock = socket.create_connection((ip, HTTPS_PORT), timeout=connect_timeout)
        except socket.timeout:
            return fail("tcp", "TCP_TIMEOUT", f"No answer from {ip}:{HTTPS_PORT}")
        except ConnectionRefusedError:
            return fail("tcp", "TCP_REFUSED", f"{ip}:{HTTPS_PORT} refused the connection")
        except OSError as exc:
            return fail("tcp", "TCP_FAIL", f"{type(exc).__name__}: {exc}")
        r["tcp_ms"] = _ms(start)

        # Stage 2: TLS
        context = _new_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

        sock.settimeout(read_timeout)
        start = time.perf_counter()
        try:
            tls = context.wrap_socket(sock, server_hostname=domain)
        except ssl.SSLCertVerificationError as exc:
            return fail("tls", "CERT_VERIFY", exc.verify_message or str(exc))
        except (ConnectionResetError, ConnectionAbortedError, ssl.SSLEOFError):
            return fail("tls", "TLS_RESET", "Connection closed or reset during the TLS handshake")
        except socket.timeout:
            return fail("tls", "TLS_TIMEOUT", "TLS handshake timed out")
        except (ssl.SSLError, OSError) as exc:
            return fail("tls", "TLS_FAIL", f"{type(exc).__name__}: {exc}")
        r["tls_ms"] = _ms(start)
        r["tls_version"] = tls.version()

        r["cert_issuer"], r["cert_subject"] = _describe_cert(
            tls.getpeercert(binary_form=True),
            tls.getpeercert() if verify else {},
        )

        # Stage 3: HTTP
        request = (
            f"GET / HTTP/1.1\r\nHost: {domain}\r\n"
            f"User-Agent: {USER_AGENT}\r\nAccept: */*\r\n"
            "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ).encode()

        start = time.perf_counter()
        chunks = []
        total = 0
        try:
            tls.sendall(request)
            while total < MAX_RESPONSE_BYTES:
                data = tls.recv(8192)
                if not data:
                    break
                if not chunks:
                    r["http_ms"] = _ms(start)  # time to first byte
                chunks.append(data)
                total += len(data)
        except socket.timeout:
            if not chunks:
                return fail("http", "NO_RESPONSE", "No HTTP data before the read timeout")
        except (ConnectionResetError, ConnectionAbortedError, ssl.SSLError, OSError) as exc:
            if not chunks:
                return fail("http", "NO_RESPONSE", f"Connection dropped after TLS: {type(exc).__name__}")

        raw = b"".join(chunks)
        if not raw:
            return fail("http", "NO_RESPONSE", "Server closed the connection with no data")

        status, redirect, title, text = _parse_http(raw)
        r["http_status"] = status
        r["redirect"] = redirect
        r["page_title"] = title
        r["_text"] = text
        return r

    finally:
        for s in (tls, sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


# Public function: the one main.py calls

def run_https_test(domain, ip, connect_timeout=CONNECT_TIMEOUT, read_timeout=READ_TIMEOUT):
    """
    Run the HTTPS test and return the detailed result dictionary
    (classification, per-stage timings, certificate and page details).
    """

    first = _attempt(domain, ip, True, connect_timeout, read_timeout)
    attempt = first
    cert_verified = None
    verify_error = None
    block_keyword = None

    if first["error_kind"] is None:
        cert_verified = True

    elif first["error_kind"] == "CERT_VERIFY":
        cert_verified = False
        verify_error = first["error_message"]
        # Look at what is actually being presented, without trusting it.
        attempt = _attempt(domain, ip, False, connect_timeout, read_timeout)

    # An untrusted certificate is the more important finding, even if the HTTP
    # request afterwards got no answer (a middlebox may complete TLS and then go quiet).
    cert_then_silence = cert_verified is False and attempt["stage_failed"] == "http"

    if attempt["error_kind"] is not None and not cert_then_silence:
        classification = attempt["error_kind"]
        if classification == "CERT_VERIFY":  # cannot normally happen with verify off
            classification = "CERT_ERROR"
        message = attempt["error_message"]

    elif cert_verified is False and CA_SOURCE == "missing":
        classification = "LOCAL_NO_CA"
        message = ("This computer has no trusted certificates for Python, so no site can be "
                   "verified. Run: pip install certifi")

    elif cert_verified is False:
        untrusted = any(h in (verify_error or "").lower() for h in UNTRUSTED_HINTS)
        classification = "INTERCEPTED" if untrusted else "CERT_ERROR"
        haystack = ((attempt["page_title"] or "") + " " + attempt["_text"][:3000]).lower()
        block_keyword = next((k for k in BLOCK_KEYWORDS if k in haystack), None)
        message = f"Certificate rejected: {verify_error}"
        if attempt["page_title"]:
            message += f"; page title: {attempt['page_title']!r}"

    elif attempt["http_status"] is not None and attempt["http_status"] >= 400:
        classification = "HTTP_ERROR"
        message = f"HTTP {attempt['http_status']}"

    else:
        classification = "OK"
        message = None

    timings = [attempt[k] for k in ("tcp_ms", "tls_ms", "http_ms")]
    latency = round(sum(timings), 2) if all(t is not None for t in timings) else None

    return {
        "classification": classification,
        "message": message,
        "stage_failed": (
            "tls" if classification in ("INTERCEPTED", "CERT_ERROR", "LOCAL_NO_CA")
            else "http" if classification == "HTTP_ERROR"
            else attempt["stage_failed"]
        ),
        "cert_verified": cert_verified,
        "verify_error": verify_error,
        "block_keyword": block_keyword,
        "latency_ms": latency,
        "attempt": attempt,
    }


HTTPS_COLUMNS = [
    "https_classification", "https_stage_failed", "https_latency_ms",
    "https_tcp_ms", "https_tls_ms", "https_http_ms", "https_tls_version",
    "https_cert_verified", "https_verify_error",
    "https_cert_issuer", "https_cert_subject",
    "https_http_status", "https_redirect", "https_page_title",
    "https_block_keyword",
]


def _cfg(config, name, default):
    """Read a setting from a SimpleNamespace, a dict, or None."""
    if config is None:
        return default
    if isinstance(config, dict):
        return config.get(name, default)
    return getattr(config, name, default)


def run(domain, ip, config):
    """
    Run the HTTPS test against the IP the DNS test found and report back as:

        {"status": "success" | "failure",
         "ip":     the IP tested, or None,
         "data":   flat dict with the HTTPS_COLUMNS keys,
         "error":  None, or {"type": ..., "message": ...}}
    """

    domain = (domain or "").strip().rstrip(".")
    data = {column: None for column in HTTPS_COLUMNS}

    def failure(kind, message):
        data["https_classification"] = kind
        return {"status": "failure", "ip": ip, "data": data,
                "error": {"type": kind, "message": message}}

    if not domain:
        return failure("INVALID_INPUT", "Domain cannot be empty")

    if not ip:
        return failure("NO_IP", "The DNS test found no usable IP, so there is nothing to connect to")

    result = run_https_test(
        domain, ip,
        connect_timeout=_cfg(config, "https_connect_timeout", _cfg(config, "timeout", CONNECT_TIMEOUT)),
        read_timeout=_cfg(config, "https_read_timeout", READ_TIMEOUT),
    )
    attempt = result["attempt"]

    data.update({
        "https_classification": result["classification"],
        "https_stage_failed": result["stage_failed"],
        "https_latency_ms": result["latency_ms"],
        "https_tcp_ms": attempt["tcp_ms"],
        "https_tls_ms": attempt["tls_ms"],
        "https_http_ms": attempt["http_ms"],
        "https_tls_version": attempt["tls_version"],
        "https_cert_verified": result["cert_verified"],
        "https_verify_error": result["verify_error"],
        "https_cert_issuer": attempt["cert_issuer"],
        "https_cert_subject": attempt["cert_subject"],
        "https_http_status": attempt["http_status"],
        "https_redirect": attempt["redirect"],
        "https_page_title": attempt["page_title"],
        "https_block_keyword": result["block_keyword"],
    })

    if result["classification"] == "OK":
        return {"status": "success", "ip": ip, "data": data, "error": None}

    return {
        "status": "failure",
        "ip": ip,
        "data": data,
        "error": {"type": result["classification"], "message": result["message"]},
    }


# Standalone testing:  python https_test.py github.com [ip]

if __name__ == "__main__":
    import json
    import sys

    domain = sys.argv[1] if len(sys.argv) > 1 else input("Enter domain: ").strip()
    ip = sys.argv[2] if len(sys.argv) > 2 else None

    if ip is None:
        try:
            ip = socket.gethostbyname(domain)
        except OSError as exc:
            print(f"System DNS failed: {exc}")

    print(json.dumps(run(domain, ip, None), indent=4))