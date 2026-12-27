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
    except (OSError, subprocess.TimeoutExpired) as error:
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


def tls(host, flag, session, resume=False):
    args = ["openssl", "s_client", "-connect", host + ":443", "-servername", host,
            "-verify_hostname", host, "-verify_return_error", flag, "-status",
            "-alpn", "http/1.1", "-ign_eof", "-sess_in" if resume else "-sess_out",
            str(session)]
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


def http3(host):
    rc, v = run(["curl", "-V"], timeout=5)
    if rc != 0 or not re.search(r"^Features:.*\bHTTP3\b", v, re.M):
        return {"observed": False, "reason": "installed curl lacks HTTP/3 support"}
    rc, output = run(["curl", "--http3-only", "-sS", "--max-time", "15",
                      "-o", "/dev/null", "-w", "%{http_code} %{http_version}",
                      "https://" + host + "/healthz"], timeout=18)
    match = re.fullmatch(r"(\d{3}) ([\d.]+)", output.strip())
    return {"observed": rc == 0 and bool(match) and match.group(2) == "3",
            "http_code": match.group(1) if match else None,
            "http_version": match.group(2) if match else None}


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
    result["legacy_tls1.0"] = legacy(host, "-tls1")
    result["legacy_tls1.1"] = legacy(host, "-tls1_1")
    result["absent_sni"] = absent_sni(host)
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
