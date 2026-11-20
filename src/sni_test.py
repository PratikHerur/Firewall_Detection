"""
sni_test.py

When the HTTPS test fails for a site, this test works out WHY: is the network
blocking the site's ADDRESS (IP), its NAME, or did the network's DNS hand out
an address that doesn't work?

Background: at the start of every HTTPS connection the browser says the site's
name out loud, unencrypted (the "SNI", Server Name Indication). A firewall can
read it and block by name, whatever the address is. So we swap the name and
the address independently, using a neutral public server (example.com, or a
fallback) that the network allows:

    probe                          address        name sent      tells us
    ---------------------------------------------------------------------------
    site (the HTTPS test itself)   site's IP      site's name    it failed
    real IP, neutral name          site's IP      neutral name   is the ADDRESS ok?
    neutral IP, real name          neutral IP     site's name    is the NAME ok?
    public-DNS IP                  IP from Google site's name    was the network
                                   or Cloudflare                 DNS's address bad?
    control (once per run)         neutral IP     neutral name   does the test work
                                                                 on this network?

A probe "gets through" if the server answers the TLS handshake: either the
handshake finishes (any certificate; we don't verify, the server may not host
that name) or the server sends a TLS alert (e.g. "I don't know that name").
It is "blocked" on a timeout, a reset, a silent close, or a non-TLS answer.
If the handshake finishes with the SAME certificate the failed site connection
got, a device that reacts to the name is answering (interception by name).

Verdicts (column sni_verdict):
    BY_NAME          blocked because of the site's name (SNI filtering)
    BY_IP            blocked because of the site's address
    BY_NAME_AND_IP   both the name and the address are blocked
    NETWORK_DNS_IP   the address from the network's DNS fails, but the address
                     Google/Cloudflare DNS gives for the same name works
    UNCLEAR          both swaps got through; the problem is probably the site
                     itself, or depends on name AND address together
    CONTROL_FAILED   even the neutral server failed, so this network can't be
                     tested this way
    (blank)          not needed: the HTTPS test worked, or there was no IP

What main.py calls, after https_test for each site:
    run(domain, ip, https_result, dns_data, config) -> {"data": {SNI_COLUMNS}}

Standalone:  python sni_test.py <domain> [ip]
"""

import hashlib
import socket
import ssl

# Neutral servers, tried in order until one works on this network
NEUTRAL_HOSTS = ["example.com", "www.wikipedia.org", "www.iana.org"]

PORT = 443
CONNECT_TIMEOUT = 5.0
HANDSHAKE_TIMEOUT = 6.0

# HTTPS results where the network may be the cause, so it's worth finding out why
NEEDS_SNI_TEST = {
    "INTERCEPTED", "CERT_ERROR", "TLS_RESET", "TLS_TIMEOUT", "TLS_FAIL",
    "TCP_TIMEOUT", "TCP_REFUSED", "TCP_FAIL", "NO_RESPONSE",
}

GETS_THROUGH = {"handshake", "alert"}

SNI_COLUMNS = [
    "sni_verdict",
    "sni_real_ip_neutral_name",
    "sni_neutral_ip_real_name",
    "sni_public_dns_ip",
    "sni_neutral_server",
]


# ---- one TLS handshake ------------------------------------------------------------

def handshake(ip, server_name, verify=False):
    """
    Open TCP to ip:443 and do a TLS handshake sending server_name.
    Returns (outcome, cert_sha256 or "").
    outcome: handshake | alert | reset | closed | timeout | tcp_fail | not_tls | tls_error
             (with verify=True, a certificate that doesn't check out gives "bad_cert")
    """
    try:
        sock = socket.create_connection((ip, PORT), timeout=CONNECT_TIMEOUT)
    except (socket.timeout, OSError):
        return "tcp_fail", ""

    context = ssl.create_default_context()
    if verify:
        try:
            import https_test                   # same trusted certificates as the HTTPS test
            context = https_test._new_context()
        except ImportError:
            pass
    else:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    sock.settimeout(HANDSHAKE_TIMEOUT)
    try:
        tls = context.wrap_socket(sock, server_hostname=server_name)
        der = tls.getpeercert(binary_form=True) or b""
        tls.close()
        return "handshake", hashlib.sha256(der).hexdigest() if der else ""
    except ssl.SSLCertVerificationError:
        return "bad_cert", ""
    except (ConnectionResetError, ConnectionAbortedError):
        return "reset", ""
    except ssl.SSLEOFError:
        return "closed", ""
    except socket.timeout:
        return "timeout", ""
    except ssl.SSLError as exc:
        reason = (getattr(exc, "reason", "") or str(exc)).upper()
        if "ALERT" in reason:
            return "alert", ""
        if "WRONG_VERSION_NUMBER" in reason or "RECORD_LAYER" in reason or "PACKET_LENGTH" in reason:
            return "not_tls", ""            # something answered, but not with TLS
        return "tls_error", ""
    except OSError:
        return "reset", ""
    finally:
        try:
            sock.close()
        except OSError:
            pass


# ---- the neutral server (found once per run) ------------------------------------------

_neutral = None


def neutral_server():
    """(name, ip) of the first neutral server that fully works here, or (None, None)."""
    global _neutral
    if _neutral is None:
        _neutral = (None, None)
        for name in NEUTRAL_HOSTS:
            try:
                ip = socket.getaddrinfo(name, PORT, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
            except OSError:
                continue
            outcome, _ = handshake(ip, name, verify=True)
            if outcome == "handshake":
                _neutral = (name, ip)
                break
    return _neutral


# ---- the test for one site ----------------------------------------------------------

def _public_dns_ip(ip, dns_data):
    """An address Google/Cloudflare DNS gave for the site, if the tested IP isn't among them."""
    public = []
    for key in ("google_ips", "cloudflare_ips"):
        public += [x for x in (dns_data.get(key) or "").split(";") if x]
    if not public or ip in public:
        return None
    return public[0]


def run(domain, ip, https_result, dns_data, config=None):
    data = {c: "" for c in SNI_COLUMNS}
    classification = (https_result.get("data") or {}).get("https_classification") or ""
    if not ip or classification not in NEEDS_SNI_TEST:
        return {"data": data}

    name, nip = neutral_server()
    if not name:
        data["sni_verdict"] = "CONTROL_FAILED"
        return {"data": data}
    data["sni_neutral_server"] = name
    if nip == ip:
        data["sni_verdict"] = "UNCLEAR"
        return {"data": data}

    # The certificate the failed site connection got (if any), to spot interception by name
    site_outcome, site_cert = handshake(ip, domain)

    p2, _ = handshake(ip, name)                    # real IP, neutral name
    p3, p3_cert = handshake(nip, domain)           # neutral IP, real name
    if p3 == "handshake" and site_cert and p3_cert == site_cert:
        p3 = "same_cert_as_site"                   # the name alone brings the same (fake) certificate
    data["sni_real_ip_neutral_name"] = p2
    data["sni_neutral_ip_real_name"] = p3

    alt = _public_dns_ip(ip, dns_data or {})
    if alt:
        p4, _ = handshake(alt, domain, verify=True)
        data["sni_public_dns_ip"] = f"{alt} {p4}"
        if p4 == "handshake":
            data["sni_verdict"] = "NETWORK_DNS_IP"
            return {"data": data}

    ip_ok = p2 in GETS_THROUGH
    name_ok = p3 in GETS_THROUGH
    if ip_ok and not name_ok:
        verdict = "BY_NAME"
    elif name_ok and not ip_ok:
        verdict = "BY_IP"
    elif not ip_ok and not name_ok:
        verdict = "BY_NAME_AND_IP"
    else:
        verdict = "UNCLEAR"
    data["sni_verdict"] = verdict
    return {"data": data}


if __name__ == "__main__":
    import json
    import sys

    domain = sys.argv[1] if len(sys.argv) > 1 else input("Domain: ").strip()
    ip = sys.argv[2] if len(sys.argv) > 2 else socket.gethostbyname(domain)
    # Standalone: run the probes even if HTTPS would have worked
    fake_https = {"data": {"https_classification": "TLS_FAIL"}}
    print(json.dumps(run(domain, ip, fake_https, {}), indent=4))
