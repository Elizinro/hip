#!/usr/bin/env python3
import socket, ssl, sys, json, datetime
import dns.resolver  # pip install dnspython
import requests      # pip install requests

domain = sys.argv[1] if len(sys.argv) > 1 else "example.com"
ts = datetime.datetime.utcnow().isoformat(timespec="seconds") + "Z"
out = {"domain": domain, "ts": ts, "dns": {}, "http": {}, "tls": {}}

# DNS
for rr in ["A","AAAA","NS","MX","TXT","SOA"]:
    try:
        out["dns"][rr] = [r.to_text() for r in dns.resolver.resolve(domain, rr)]
    except Exception as e:
        out["dns"][rr] = f"err: {e}"

# HTTP
try:
    r = requests.get("https://" + domain, timeout=15, allow_redirects=True)
    out["http"]["final_url"] = r.url
    out["http"]["status"] = r.status_code
    out["http"]["headers"] = dict(r.headers)
except Exception as e:
    out["http"]["error"] = str(e)

# TLS
try:
    ctx = ssl.create_default_context()
    with socket.create_connection((domain, 443), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
            cert = ssock.getpeercert()
            out["tls"]["subject"] = dict(x for (x,) in cert.get("subject", []))
            out["tls"]["issuer"] = dict(x for (x,) in cert.get("issuer", []))
            out["tls"]["notBefore"] = cert.get("notBefore")
            out["tls"]["notAfter"] = cert.get("notAfter")
            out["tls"]["subjectAltName"] = cert.get("subjectAltName")
except Exception as e:
    out["tls"]["error"] = str(e)

print(json.dumps(out, indent=2, ensure_ascii=False))
