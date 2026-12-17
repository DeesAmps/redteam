"""Virtual-host discovery: wildcard DNS detection, CT-log subdomains,
SNI-correct HTTPS probing, ghost-infrastructure classification.

A 502/503 vhost or a deactivated service is a pre-mapped door: the routing
config survives the app. Probe with correct SNI — Host-header-only tests
silently fail against strict TLS servers.
"""
import json
import socket
import ssl

import requests

from ..core.db import Store

DEFAULT_SUBS = ["www", "api", "app", "admin", "dev", "staging", "test", "git",
                "jenkins", "grafana", "kibana", "portal", "mail", "vpn", "blog"]
GHOST_CODES = {502, 503, 504}


def detect_wildcard(domain: str, resolver: tuple = ("8.8.8.8", 53)) -> dict:
    """If random.subdomain resolves to the same IP as the apex, DNS is wildcard."""
    import random
    rnd = f"rt-{random.randint(100000, 999999)}.{domain}"

    def resolve(name):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(5)
            parts = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00"
            pkt = __import__("struct").pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) \
                + parts + __import__("struct").pack("!HH", 1, 1)
            s.sendto(pkt, resolver)
            d, _ = s.recvfrom(512)
            an = int.from_bytes(d[6:8], "big")
            return an
        except Exception:
            return -1
    apex_an = resolve(domain)
    rnd_an = resolve(rnd)
    return {"wildcard": rnd_an > 0 and apex_an >= 0,
            "apex_answers": apex_an, "random_answers": rnd_an}


def ct_subdomains(domain: str, timeout=25) -> list[str]:
    """Certificate-transparency subdomain harvest via crt.sh (may be slow)."""
    try:
        r = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json",
                         timeout=timeout)
        names = set()
        for c in r.json():
            for n in c.get("name_value", "").split("\n"):
                n = n.strip().lstrip("*.")
                if n.endswith(domain) and n != domain:
                    names.add(n.split(".")[0])
        return sorted(names)
    except Exception:
        return []


def _https_probe(ip: str, host: str, timeout=8.0) -> dict:
    """HTTPS with correct SNI + Host (requests can't do --resolve style probes)."""
    try:
        raw = socket.create_connection((ip, 443), timeout=timeout)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(raw, server_hostname=host)
        s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        s.settimeout(timeout)
        data = b""
        while len(data) < 4096:
            chunk = s.recv(2048)
            if not chunk:
                break
            data += chunk
        s.close()
        head = data.decode("latin-1", "replace").split("\r\n\r\n")[0]
        status = int(head.split(" ")[1]) if " " in head else 0
        return {"status": status, "head": head[:300]}
    except (socket.timeout, ssl.SSLError, ConnectionResetError, OSError) as e:
        return {"status": 0, "head": f"conn-fail: {type(e).__name__}"}


def _http_probe(ip: str, host: str, timeout=8.0) -> dict:
    try:
        r = requests.get(f"http://{ip}/", headers={"Host": host}, timeout=timeout,
                         allow_redirects=False)
        body = r.text[:300]
        default = "Welcome to nginx" in r.text or "Apache2 Default Page" in r.text
        return {"status": r.status_code, "location": r.headers.get("Location", ""),
                "default_page": default}
    except requests.RequestException as e:
        return {"status": 0, "location": "", "default_page": False,
                "head": f"conn-fail: {type(e).__name__}"}


def vhost_scan(domain: str, store: Store, ip: str | None = None,
               subs: list[str] | None = None, use_ct: bool = False,
               timeout: float = 8.0) -> list[dict]:
    """Probe candidate vhosts with correct SNI; classify what answers."""
    ip = ip or socket.gethostbyname(domain)
    subs = list(dict.fromkeys((subs or []) + DEFAULT_SUBS +
                              (ct_subdomains(domain) if use_ct else [])))
    results = []
    for sub in subs:
        host = f"{sub}.{domain}"
        https = _https_probe(ip, host, timeout)
        http = _http_probe(ip, host, timeout)
        if https["status"] in GHOST_CODES:
            cls = "GHOST (routing alive, upstream dead)"
        elif https["status"] == 200:
            cls = "live"
        elif https["status"] == 0 and http["status"] == 0:
            cls = "dead"
        elif https["status"] == 404:
            cls = "https-404 (routed, no content)"
        elif http.get("default_page"):
            cls = "default-page (catch-all)"
        elif http["status"] in (301, 302) and http.get("location", "").startswith("https"):
            cls = "http-redirect-only"
        elif http["status"] == 200:
            cls = "live (http only)"
        else:
            cls = f"other ({https['status']}/{http['status']})"
        results.append({"host": host, "class": cls,
                        "https_status": https["status"], "http_status": http["status"],
                        "location": http.get("location", "")})
        if cls.startswith(("GHOST", "live")):
            store.add_finding(domain, "vhosts",
                              "high" if cls.startswith("GHOST") else "info",
                              f"vhost {host}: {cls}",
                              f"https={https['status']} http={http['status']} "
                              f"loc={http.get('location', '')[:120]}")
    return results
