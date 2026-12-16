"""Networking primitives: target resolution, port scanning, banners, HTTP, TLS."""
import ipaddress
import re
import socket
import ssl
import concurrent.futures as cf

import requests
import urllib3

urllib3.disable_warnings()

# Browser-like UA: some front proxies (openresty challenges) block obvious
# scanner UAs and serve a JS challenge page instead of real content.
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5000, 5432, 5601, 5900,
    6379, 7001, 8000, 8080, 8081, 8443, 8888, 9000, 9092, 9200, 9300,
    11211, 27017,
]

# service fingerprint signatures: (regex on banner, service name)
SIGNATURES = [
    (rb"^SSH-", "ssh"),
    (rb"220.*SMTP|ESMTP", "smtp"),
    (rb"\+OK.*POP3", "pop3"),
    (rb"^220.*FTP", "ftp"),
    (rb"HTTP/", "http"),
    (rb"\x12\x03\x11.{3,4}\x03\x00\x00[\x00-\x05]", "ms-sql"),
    (rb".*\x00.{2,}.\x02HT.", "smb"),
    (rb"Redis|LOADING", "redis"),
    (rb"\$redis", "redis"),
    (rb"MongoDB|mongo", "mongodb"),
    (rb"\x05\x02\x00\x02", "mysql-mariadb"),
]


def resolve(target: str) -> str:
    """Return a single IP for a hostname (or the target itself if already an IP)."""
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        return socket.gethostbyname(target)


def expand_targets(spec: str) -> list[str]:
    """Expand a target spec: host, CIDR, or comma-separated list."""
    out: list[str] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            net = ipaddress.ip_network(part, strict=False)
            if net.num_addresses > 4096:
                raise ValueError("CIDR too large (max /20); split it up")
            out.extend(str(h) for h in net.hosts() or [net.network_address])
        except ValueError:
            out.append(part)  # plain host
    # dedupe, preserve order
    seen, uniq = set(), []
    for t in out:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


def parse_ports(spec: str | None) -> list[int]:
    """Parse a port spec: '22,80,443', '1-1024', or None -> TOP_PORTS."""
    if not spec:
        return list(TOP_PORTS)
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p <= 65535)


def tcp_probe(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def port_scan(host: str, ports: list[int], timeout: float = 1.5,
              threads: int = 100, delay: float = 0.0) -> dict[int, bool]:
    """Scan ports. With delay > 0, probe in batches of `threads` ports and
    sleep `delay` seconds between batches (polite scanning)."""
    results: dict[int, bool] = {}
    batches = [ports[i:i + threads] for i in range(0, len(ports), threads)] \
        if delay > 0 else [ports]
    for n, batch in enumerate(batches):
        with cf.ThreadPoolExecutor(max_workers=threads) as ex:
            futs = {ex.submit(tcp_probe, host, p, timeout): p for p in batch}
            for f in cf.as_completed(futs):
                results[futs[f]] = f.result()
        if delay > 0 and n < len(batches) - 1:
            import time
            time.sleep(delay)
    return {p: True for p, up in results.items() if up}


def grab_banner(host: str, port: int, timeout: float = 3.0,
                send: bytes | None = None) -> bytes:
    """Connect and read a banner. Optionally send data first (e.g. newline)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if send:
                s.sendall(send)
            chunks = []
            try:
                while len(b"".join(chunks)) < 4096:
                    data = s.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
            except socket.timeout:
                pass
            return b"".join(chunks)
    except OSError:
        return b""


def identify_service(banner: bytes) -> str | None:
    for pat, name in SIGNATURES:
        if re.search(pat, banner):
            return name
    return None


def http_probe(host: str, port: int, timeout: float = 6.0,
               paths: list[str] | None = None) -> dict:
    """Fetch root + a set of paths over HTTP(S); return structured info."""
    paths = paths or ["/", "/admin", "/login", "/robots.txt", "/.git/HEAD",
                      "/.env", "/server-status", "/phpinfo.php", "/api",
                      "/favicon.ico", "/sitemap.xml"]
    out = {"port": port, "schemes": [], "root": None, "paths": []}
    for scheme in ("https", "http"):
        base = f"{scheme}://{host}:{port}"
        try:
            r = requests.get(base + "/", timeout=timeout, verify=False,
                             allow_redirects=True, headers={"User-Agent": UA})
        except requests.RequestException:
            continue
        out["schemes"].append(scheme)
        # WAF/challenge pages return 200 for every path — detect and flag so
        # downstream checks don't treat their 200s as real content
        _t = re.search(r"<title[^>]*>(.*?)</title>", r.text or "", re.I | re.S)
        if _t and "one moment" in _t.group(1).lower():
            out["challenged"] = True
        root = {
            "url": base,
            "status": r.status_code,
            "server": r.headers.get("Server", ""),
            "title": (re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S)
                      or [None, ""])[1].strip()[:120] if r.text else "",
            "headers": dict(list(r.headers.items())[:15]),
            "final_url": r.url,
        }
        if out["root"] is None:
            out["root"] = root
        for path in paths[1:]:
            try:
                rp = requests.get(base + path, timeout=timeout, verify=False,
                                  headers={"User-Agent": UA}, stream=True)
            except requests.RequestException:
                continue
            snippet = ""
            if rp.status_code < 400:
                try:
                    snippet = rp.raw.read(300, decode_content=True).decode(
                        "utf-8", "replace")
                except Exception:
                    pass
                rp.close()
            out["paths"].append({"path": path, "status": rp.status_code,
                                 "length": int(rp.headers.get("Content-Length", -1)),
                                 "snippet": snippet})
        break  # first working scheme is enough
    return out


def tls_info(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    """Return certificate + protocol info for a TLS service."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                der = ss.getpeercert(binary_form=True)
                ver = ss.version()
                cipher = ss.cipher()
    except OSError as e:
        return {"error": str(e)}
    info = {"protocol": ver, "cipher": list(cipher) if cipher else None}
    if not cert and der:  # CERT_NONE returns {} — parse the DER cert ourselves
        try:
            from cryptography import x509
            c = x509.load_der_x509_certificate(der)
            info["subject"] = c.subject.rfc4514_string()
            info["issuer"] = c.issuer.rfc4514_string()
            import datetime as _dt
            try:
                exp = c.not_valid_after_utc
            except AttributeError:  # cryptography < 42
                exp = c.not_valid_after.replace(tzinfo=_dt.timezone.utc)
            info["not_after"] = exp.isoformat()
            try:
                san = c.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName).value
                info["sans"] = [d.value for d in san][:20]
            except x509.ExtensionNotFound:
                pass
            info["days_to_expiry"] = (exp - _dt.datetime.now(_dt.UTC)).days
        except Exception:
            pass
    if cert:
        def _fmt(x):
            return ", ".join(v for _, v in x)
        info["subject"] = _fmt(cert.get("subject", ()))
        info["issuer"] = _fmt(cert.get("issuer", ()))
        info["not_after"] = cert.get("notAfter")
        sans = [v for k, v in cert.get("subjectAltName", ())]
        info["sans"] = sans[:20]
        try:
            import datetime as _dt
            exp = _dt.datetime.strptime(cert.get("notAfter", ""), "%b %d %H:%M:%S %Y %Z")
            info["days_to_expiry"] = (exp - _dt.datetime.utcnow()).days
        except Exception:
            pass
    return info
