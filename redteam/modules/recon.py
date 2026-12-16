"""Reconnaissance modules: port scanning, banners, HTTP fingerprinting, TLS."""
from ..core import net
from ..core.db import Store


def _finding(store: Store, target, module, severity, title, detail="", evidence=""):
    store.add_finding(target, module, severity, title, detail, evidence)


def portscan(host: str, store: Store, ports: list[int] | None = None,
             timeout: float = 1.5, threads: int = 100,
             delay: float = 0.0) -> dict:
    """Scan and record open ports; returns {ports, services, summary}."""
    open_ports = net.port_scan(host, ports or net.TOP_PORTS, timeout, threads,
                               delay)
    services = {}
    for port in sorted(open_ports):
        banner = net.grab_banner(host, port)
        svc = net.identify_service(banner)
        if svc:
            services[port] = svc
            _finding(store, host, "recon.portscan", "info",
                     f"Open port {port}/tcp ({svc})",
                     f"Banner: {banner[:120]!r}")
        else:
            _finding(store, host, "recon.portscan", "info",
                     f"Open port {port}/tcp",
                     f"Banner: {banner[:120]!r}" if banner else "No banner")
    summary = (f"Open ports: {sorted(open_ports)}\n"
               f"Identified services: {services}")
    return {"ports": sorted(open_ports), "services": services, "summary": summary}


def banner_check(host: str, port: int, store: Store) -> dict:
    banner = net.grab_banner(host, port, send=b"\r\n")
    if not banner:
        banner = net.grab_banner(host, port)
    svc = net.identify_service(banner)
    text = banner[:400].decode("utf-8", "replace")
    if svc:
        _finding(store, host, "recon.banner", "info",
                 f"Port {port}: {svc}", text)
    return {"port": port, "service": svc, "banner": text}


def http_check(host: str, port: int, store: Store) -> dict:
    info = net.http_probe(host, port)
    if not info["root"]:
        return {"port": port, "http": False, "summary": f"port {port}: no HTTP response"}
    root = info["root"]
    _finding(store, host, "recon.http", "info",
             f"HTTP {root['status']} on port {port}",
             f"Server: {root['server']}\nTitle: {root['title']}\n"
             f"Final URL: {root['final_url']}",
             str(root["headers"]))
    interesting = {
        "/.git/HEAD": ("medium", "Exposed .git directory"),
        "/.env": ("high", "Exposed .env file"),
        "/phpinfo.php": ("low", "phpinfo() exposed"),
        "/server-status": ("low", "Apache server-status exposed"),
    }
    # content validators: a 200 alone is not proof (challenge pages / soft 404s)
    def _verified(path: str, status: int, snippet: str) -> bool:
        if status != 200:
            return False
        if "One moment, please" in snippet or "challenge" in snippet.lower():
            return False
        if path == "/.git/HEAD":
            return "ref:" in snippet
        if path == "/.env":
            return bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", snippet))
        if path == "/phpinfo.php":
            return "phpinfo()" in snippet
        if path == "/server-status":
            return "Apache Status" in snippet or "Server MPM" in snippet
        return True
    for p in info["paths"]:
        if (info.get("challenged") is not True
                and p["path"] in interesting
                and _verified(p["path"], p["status"], p["snippet"])):
            sev, title = interesting[p["path"]]
            _finding(store, host, "recon.http", sev,
                     f"{title} ({p['path']} -> {p['status']})",
                     p["snippet"][:200])
        elif (info.get("challenged") is not True
              and p["status"] == 200
              and p["path"] in ("/admin", "/login", "/api")):
            _finding(store, host, "recon.http", "info",
                     f"Interesting endpoint {p['path']} ({p['status']})",
                     p["snippet"][:200])
    lines = [f"HTTP on {root['url']} -> {root['status']}",
             f"Server: {root['server']}", f"Title: {root['title']}"]
    for p in info["paths"]:
        if p["status"] < 400:
            lines.append(f"  {p['status']} {p['path']} (len={p['length']})")
    return {"port": port, "http": True, "info": info, "summary": "\n".join(lines)}


def tls_check(host: str, port: int, store: Store) -> dict:
    info = net.tls_info(host, port)
    if "error" in info:
        return {"port": port, "tls": False, "summary": f"TLS on {port}: {info['error']}"}
    if info.get("days_to_expiry") is not None and info["days_to_expiry"] < 14:
        _finding(store, host, "recon.tls", "medium",
                 f"TLS cert on {port} expires in {info['days_to_expiry']} days",
                 str(info))
    _finding(store, host, "recon.tls", "info",
             f"TLS {info.get('protocol')} on port {port}",
             f"subject={info.get('subject')} issuer={info.get('issuer')}",
             str(info.get("sans", [])))
    return {"port": port, "tls": True, "info": info,
            "summary": f"TLS {info.get('protocol')} cipher={info.get('cipher')} "
                       f"issuer={info.get('issuer')} expires={info.get('not_after')}"}
