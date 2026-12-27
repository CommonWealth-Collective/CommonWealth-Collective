#!/usr/bin/env python3
"""Read-only public edge observation; never print session tickets or PSK bytes.

Run on a direct public network. An advertisement of h3 is not a QUIC handshake
and one missed OCSP staple is not evidence that managed stapling is disabled.
"""
import json
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.error
import urllib.request

HOSTS = ("commonwealthcollective.website",
         "www.commonwealthcollective.website",
         "preview.commonwealthcollective.website")


def run(args, data=b"", timeout=20):
    try:
        result = subprocess.run(args, input=data, capture_output=True,
                                timeout=timeout, check=False)
        return result.returncode, (result.stdout + result.stderr).decode(
            "utf-8", errors="replace")
    except subprocess.TimeoutExpired as error:
        # QUIC probes may complete TLS and then wait for an application request.
        # Keep partial output only for internal summary parsing; never print it.
        captured = (error.stdout or b"") + (error.stderr or b"")
        return None, captured.decode("utf-8", errors="replace")
    except OSError as error:
        return None, type(error).__name__


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http(url, method="HEAD"):
    opener = urllib.request.build_opener(NoRedirect())
    try:
        response = opener.open(urllib.request.Request(url, method=method), timeout=15)
    except urllib.error.HTTPError as error:
        response = error
    except (OSError, urllib.error.URLError) as error:
        return {"error": type(error).__name__}
    with response:
        return {"status": response.code, "location": response.headers.get("Location"),
                "hsts": response.headers.get("Strict-Transport-Security"),
                "alt_svc": response.headers.get("Alt-Svc"),
                "robots": response.headers.get("X-Robots-Tag")}


def tls(host, flag, session, resume=False, no_ticket=False):
    args = ["openssl", "s_client", "-connect", host + ":443", "-servername", host,
            "-verify_hostname", host, "-verify_return_error", flag, "-status",
            "-alpn", "http/1.1", "-ign_eof", "-sess_in" if resume else "-sess_out",
            str(session)]
    if no_ticket:
        if flag != "-tls1_2":
            raise ValueError("session-ID probe is TLS 1.2 only")
        args.append("-no_ticket")
    request = ("GET /healthz HTTP/1.1\r\nHost: " + host
               + "\r\nConnection: close\r\n\r\n").encode("ascii")
    rc, output = run(args, request)
    version = re.search(r"\b(New|Reused), (TLSv[\d.]+),", output)
    ocsp = ("successful staple" if "OCSP Response Status: successful" in output else
            "no staple observed" if "OCSP response: no response sent" in output else "not observed")
    return {"protocol": version.group(2) if version else None,
            "resumed": version.group(1) == "Reused" if version else None,
            "verified": "Verify return code: 0 (ok)" in output,
            "ocsp": ocsp, "exit_code": rc,
            "secure_renegotiation_signaled": ("Secure Renegotiation IS supported" in output
                                             if flag == "-tls1_2" else None),
            "http_status": (re.search(r"HTTP/1\.[01] (\d{3})", output).group(1)
                            if re.search(r"HTTP/1\.[01] (\d{3})", output) else None)}


def ticket_details(path):
    if not path.is_file():
        return {"ticket_observed": False, "max_early_data": None}
    rc, output = run(["openssl", "sess_id", "-in", str(path), "-text", "-noout"])
    early = re.search(r"Max Early Data:\s*(\d+)", output)
    # Session text includes secrets. Only return these two redacted fields.
    return {"ticket_observed": rc == 0 and ("TLS session ticket" in output or
                                              "TLS session ticket lifetime hint" in output),
            "max_early_data": int(early.group(1)) if early else None}


def legacy(host, flag):
    rc, output = run(["openssl", "s_client", "-connect", host + ":443",
                      "-servername", host, flag, "-cipher", "DEFAULT:@SECLEVEL=0",
                      "-brief"], timeout=12)
    if "CONNECTION ESTABLISHED" in output:
        return "accepted"
    if "alert protocol version" in output.lower():
        return "server rejected protocol"
    return "not negotiated (client/network failure possible)"


def absent_sni(host):
    # No request is sent. A handshake with CloudFront's default certificate
    # is not the same as successful custom-domain hostname authentication.
    rc, output = run(["openssl", "s_client", "-connect", host + ":443",
                      "-noservername", "-verify_hostname", host,
                      "-verify_return_error", "-tls1_3", "-brief"], timeout=12)
    if "hostname mismatch" in output.lower():
        return "no-SNI hostname mismatch"
    if "CONNECTION ESTABLISHED" in output and "Verification: OK" in output:
        return "verified connection without SNI"
    return "not verified"


def session_id_resumption(host, path):
    """Bounded TLS1.2 session-ID cache probe, with tickets explicitly disabled."""
    first = tls(host, "-tls1_2", path, no_ticket=True)
    if not path.is_file():
        return {"session_id_observed": False, "resumed": False,
                "verified": first["verified"], "reason": "no saved session"}
    rc, output = run(["openssl", "sess_id", "-in", str(path), "-text", "-noout"])
    session_id = re.search(r"^\s*Session-ID:\s*([0-9a-fA-F]+)\s*$", output, re.M)
    id_observed = rc == 0 and bool(session_id)
    ticket_seen = rc == 0 and ("TLS session ticket" in output or
                               "TLS session ticket lifetime hint" in output)
    # Never print the actual session ID, master secret or session file.
    if not id_observed or ticket_seen or not first["verified"]:
        return {"session_id_observed": id_observed, "ticket_observed": ticket_seen,
                "resumed": False, "verified": first["verified"],
                "reason": "session-ID-only proof unavailable"}
    resumed = tls(host, "-tls1_2", path, resume=True, no_ticket=True)
    return {"session_id_observed": True, "ticket_observed": False,
            "resumed": resumed["resumed"] is True and resumed["verified"],
            "verified": bool(first["verified"] and resumed["verified"]),
            "reason": "bounded reconnect with tickets disabled"}


def alpn_probe(host, protocols):
    """One verified TLS handshake, no application data, using ALPN."""
    rc, output = run(["openssl", "s_client", "-connect", host + ":443",
                      "-servername", host, "-verify_hostname", host,
                      "-verify_return_error", "-tls1_3", "-alpn", protocols], timeout=15)
    match = re.search(r"^ALPN protocol:\s*(\S+)", output, re.M)
    verified = "Verify return code: 0 (ok)" in output
    alpn = match.group(1) if match else None
    return {"observed": verified and alpn in protocols.split(","),
            "alpn": alpn, "verified": verified}


def npn_probe(host):
    """Optional legacy NPN extension on TLS1.2 only; never enable old TLS."""
    _, help_text = run(["openssl", "s_client", "-help"], timeout=5)
    if not re.search(r"\s-nextprotoneg\s", help_text):
        return {"observed": False, "reason": "client lacks NPN support"}
    rc, output = run(["openssl", "s_client", "-connect", host + ":443",
                      "-servername", host, "-verify_hostname", host,
                      "-verify_return_error", "-tls1_2",
                      "-nextprotoneg", "h2,http/1.1"], timeout=15)
    match = re.search(r"^Next protocol:\s*(?:\(\d+\)\s*)?(\S+)", output, re.M)
    protocol = match.group(1) if match else None
    verified = "Verify return code: 0 (ok)" in output
    return {"observed": verified and protocol in ("h2", "http/1.1"),
            "protocol": protocol, "verified": verified,
            "reason": "NPN sample; ALPN is the modern negotiation mechanism"}


def pq_hybrid(host):
    """Force the single hybrid group; require negotiated-group + hostname proof."""
    rc, supported = run(["openssl", "list", "-kem-algorithms"], timeout=5)
    if rc != 0 or "X25519MLKEM768" not in supported:
        return {"observed": False, "reason": "client lacks the hybrid KEM"}
    rc, output = run(["openssl", "s_client", "-connect", host + ":443",
                      "-servername", host, "-verify_hostname", host,
                      "-verify_return_error", "-tls1_3",
                      "-groups", "X25519MLKEM768", "-brief"], timeout=20)
    group = re.search(r"^Negotiated TLS1\.3 group:\s*(\S+)", output, re.M)
    verified = "Verification: OK" in output
    tls13 = "Protocol version: TLSv1.3" in output
    observed = rc == 0 and verified and tls13 and bool(group) and group.group(1) == "X25519MLKEM768"
    return {"observed": observed, "group": group.group(1) if group else None,
            "verified": verified, "reason": None if observed else "hybrid handshake inconclusive"}


def quic_handshake(host):
    """OpenSSL is a QUIC/TLS client here, not an HTTP/3 request client."""
    _, help_text = run(["openssl", "s_client", "-help"], timeout=5)
    if not re.search(r"\s-quic\s", help_text):
        return {"observed": False, "reason": "OpenSSL lacks QUIC client support"}
    rc, output = run(["openssl", "s_client", "-connect", host + ":443",
                      "-servername", host, "-verify_hostname", host,
                      "-verify_return_error", "-quic", "-alpn", "h3"], timeout=20)
    # The combined certificate and ALPN proof may be available before stdin
    # EOF or timeout. Do not treat elapsed time or attempted ALPN as evidence.
    alpn = re.search(r"^ALPN protocol:\s*(\S+)", output, re.M)
    verified = "Verify return code: 0 (ok)" in output
    observed = verified and bool(alpn) and alpn.group(1) == "h3"
    return {"observed": observed, "alpn": alpn.group(1) if alpn else None,
            "verified": verified,
            "reason": ("QUIC/TLS handshake only; HTTP/3 request not exercised"
                       if observed else "QUIC/TLS handshake inconclusive")}


def http3(host):
    rc, version = run(["curl", "-V"], timeout=5)
    if rc == 0 and re.search(r"^Features:.*\bHTTP3\b", version, re.M):
        rc, output = run(["curl", "--noproxy", "*", "--http3-only", "-sS",
                          "--max-time", "15", "-o", "/dev/null", "-w",
                          "%{http_code} %{http_version}",
                          "https://" + host + "/healthz"], timeout=18)
        match = re.fullmatch(r"(\d{3}) ([\d.]+)", output.strip())
        if rc == 0 and match and match.group(2) == "3":
            return {"observed": True, "http_code": match.group(1), "http_version": "3",
                    "quic_tls": {"observed": True, "alpn": "h3",
                                 "verified": True, "reason": "HTTP/3 request completed"}}
        reason = "curl HTTP/3 request inconclusive"
    else:
        reason = "installed curl lacks HTTP/3 support"
    # Preserve the explicit distinction: observed=false means no HTTP/3
    # application request was proven, even if the QUIC/TLS fallback succeeds.
    return {"observed": False, "reason": reason, "http_code": None,
            "http_version": None, "quic_tls": quic_handshake(host)}

def observe(host):
    result = {"host": host, "http": http("http://" + host + "/"),
              "https": http("https://" + host + "/"),
              "http_api": http("http://" + host + "/api/me", "GET"),
              "https_api": http("https://" + host + "/api/me", "GET")}
    with tempfile.TemporaryDirectory() as temp:
        for version, flag in (("1.2", "-tls1_2"), ("1.3", "-tls1_3")):
            session = Path(temp) / ("tls-" + version + ".pem")
            entry = tls(host, flag, session)
            entry.update(ticket_details(session))
            entry["resumption"] = tls(host, flag, session, resume=True) if session.is_file() else None
            result["tls" + version] = entry
        result["tls1.2_session_id"] = session_id_resumption(host, Path(temp) / "session-id.pem")
    result["alpn_h2"] = alpn_probe(host, "h2")
    result["alpn_http1.1"] = alpn_probe(host, "http/1.1")
    result["npn"] = npn_probe(host)
    result["legacy_tls1.0"] = legacy(host, "-tls1")
    result["legacy_tls1.1"] = legacy(host, "-tls1_1")
    result["absent_sni"] = absent_sni(host)
    result["pq_hybrid"] = pq_hybrid(host)
    result["http3"] = http3(host)
    return result


def requirements(result):
    host = result["host"]
    hsts = result["https"].get("hsts", "").lower().replace(" ", "") if result["https"].get("hsts") else ""
    return (result["http"].get("status") in (301, 308)
            and result["http"].get("location") == "https://" + host + "/"
            and result["https"].get("status") == 200
            and all(term in hsts.split(";") for term in ("max-age=31536000", "includesubdomains", "preload"))
            and result["http_api"].get("status") == 403
            and result["https_api"].get("status") == 401
            and result["tls1.2"]["verified"] and result["tls1.2"]["protocol"] == "TLSv1.2"
            and result["tls1.3"]["verified"] and result["tls1.3"]["protocol"] == "TLSv1.3"
            and result["legacy_tls1.0"] != "accepted" and result["legacy_tls1.1"] != "accepted"
            and "h3=" in (result["https"].get("alt_svc") or ""))


def main():
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(observe, HOSTS))
    for result in results:
        print(json.dumps(result, sort_keys=True))
    return 0 if all(requirements(result) for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
