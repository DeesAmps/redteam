"""Autonomous AI hunt loop.

The LLM is given the target + accumulated findings and must reply with a
single JSON action from a fixed whitelist. The framework executes it, records
the result as an observation, and loops until the LLM says `done` or the
budget is exhausted.

Full (default) mode exposes recon + enumeration + exploitation actions and
expects the agent to follow an exploit -> verify -> note chain for every
suspected vulnerability. Safe mode (--safe) restricts it to read-only recon.
"""
import json

from . import llm
from ..core import net
from ..core.db import Store
from ..modules import recon

SAFE_ACTIONS = {"portscan", "banner", "http", "tls", "jsrecon", "note", "done"}

SYSTEM = """You are an autonomous red-team agent performing authorized \
pentesting against a single target. You drive the engagement step by step.

Reply with ONLY a JSON object (no prose, no markdown) describing the next \
action. Available actions:

{"action": "portscan", "ports": "22,80,443 | 1-1024 | null for common ports"}
{"action": "jsrecon", "port": 443}              # mine client JS for API routes, internal hosts, cookies
{"action": "banner", "port": 22}
{"action": "http", "port": 80}
{"action": "tls", "port": 443}
{"action": "dirb", "port": 443}                     # directory busting
{"action": "webprobe", "port": 443, "checks": ["sqli","traversal","cmdi","xss"], "paths": ["/"]}
{"action": "wp_enum", "port": 443}                  # WordPress user + version enum
{"action": "wp_brute", "port": 443, "max_pwds": 50} # xmlrpc brute (enum users first)
{"action": "brute", "service": "ssh|ftp", "port": 22, "max_users": 10, "max_pwds": 40}
{"action": "ftp_anon", "port": 21}                  # anonymous FTP check
{"action": "redis", "port": 6379}                   # unauthenticated Redis check
{"action": "smtp", "port": 25}                      # VRFY + open relay test
{"action": "cve_hints", "port": 443}                # match local CVE hints to found versions
{"action": "poc", "cve": "CVE-YYYY-NNNN"}           # AI-generates a non-destructive PoC and runs it
{"action": "poc", "vuln": "description"}            # ... or from a description
{"action": "verify", "cve": "CVE-YYYY-NNNN"}        # re-run the PoC to confirm the verdict
{"action": "verify", "vuln": "description"}
{"action": "note", "text": "your analysis so far"}
{"action": "done", "summary": "final summary of the assessment"}

Strategy (be aggressive but verified):
1. Recon: portscan -> banner/http/tls on what you find.
2. Enumerate: dirb, wp_enum, webprobe, cve_hints on web ports; jsrecon on
   any JS-heavy app (client bundles leak API routes, internal hosts and
   cookie names); ftp_anon, redis, smtp, brute on the service ports you saw.
3. Exploit: when a likely vulnerability or weak service appears, attack it —
   wp_brute / brute for credentials, "poc" for a specific CVE or vuln class.
4. VERIFY: after every exploit or PoC that reports success, run "verify" to
   re-confirm the verdict non-destructively. Never report an unverified claim.
5. NOTE: record a short note summarizing each confirmed finding and its impact.
6. Finish with "done" once the target is characterized and claims verified."""


def _web_base(target: str, host: str, port: int, scheme: str | None = None) -> str:
    scheme = scheme or ("http" if port == 80 else "https")
    base = f"{scheme}://{target or host}"
    if port not in (80, 443):
        base += f":{port}"
    return base


def _execute(action: dict, host: str, store: Store, safe: bool = False,
             target: str | None = None) -> str:
    """Run one whitelisted action, return an observation string."""
    kind = action.get("action", "")
    if safe and kind not in SAFE_ACTIONS:
        return f"action {kind!r} not allowed in safe mode"
    try:
        # ---- recon -------------------------------------------------------
        if kind == "portscan":
            ports = net.parse_ports(action.get("ports"))
            res = recon.portscan(host, store, ports)
            return res["summary"]
        if kind == "banner":
            res = recon.banner_check(host, int(action["port"]), store)
            return f"port {res['port']} banner: service={res['service']}\n{res['banner'][:300]}"
        if kind == "http":
            res = recon.http_check(host, int(action.get("port", 80)), store)
            return res["summary"]
        if kind == "tls":
            res = recon.tls_check(host, int(action.get("port", 443)), store)
            return res["summary"]
        if kind == "jsrecon":
            from ..modules.jsrecon import jsrecon
            base = _web_base(target or host, host, int(action.get("port", 443)))
            out = jsrecon(target or host, store, base=base)
            if "error" in out:
                return f"jsrecon: {out['error']}"
            return (f"jsrecon: {len(out['chunks'])} chunks, "
                    f"api_routes={out['api_routes'][:10]}, "
                    f"internal_hosts={out['internal_hosts'][:5]}, "
                    f"cookies={out['cookie_names'][:5]}, secrets={out['secrets'][:3]}")
        if kind == "note":
            return f"NOTE: {action.get('text', '')}"

        # ---- enumeration ---------------------------------------------------
        if kind == "dirb":
            from ..modules import dirb as dirbmod
            port = int(action.get("port", 443))
            base = dirbmod.net_http_base(target or host, port,
                                         "https" if port != 80 else "http")
            hits = dirbmod.dirb(host, store, base=base, threads=8, delay=0.1,
                                port=port)
            lines = [f"{h['status']} /{h['path']} (len={h['length']})" for h in hits[:25]]
            return "dirb hits:\n" + ("\n".join(lines) or "(none)")
        if kind == "webprobe":
            from ..exploit import web as webmod
            base = _web_base(target or host, host, int(action.get("port", 443)))
            checks = action.get("checks") or ["sqli", "traversal", "cmdi", "xss"]
            paths = action.get("paths") or ["/"]
            return webmod.run_checks(base, checks=[str(c) for c in checks],
                                     paths=[str(p) for p in paths],
                                     store=store, target=host)
        if kind == "wp_enum":
            from ..exploit import wp as wpmod
            base = wpmod.base_url(target or host, int(action.get("port", 443)))
            users = wpmod.enum_users(base)
            versions = wpmod.enum_versions(base)
            vlines = [f"{c}: {i['version']}" for c, i in sorted(versions.items())]
            return ("WP users: " + ", ".join(u["slug"] or u["name"] for u in users)
                    + "\nVersions:\n" + ("\n".join(vlines) or "(none)"))
        if kind == "cve_hints":
            from ..exploit import wp as wpmod, cve as cvemod
            base = _web_base(target or host, host, int(action.get("port", 443)))
            versions = wpmod.enum_versions(base)
            if not versions:
                return "cve_hints: no versions discovered"
            hints = cvemod.match_local(versions)
            for h in hints:
                store.add_finding(host, "cve", h["severity"],
                                  f"CVE hint: {h['cve']} matches {h['component']} {h['version']}",
                                  h["note"])
            return "CVE hints:\n" + ("\n".join(
                f"{h['cve']} ({h['severity']}) {h['component']}: {h['note']}"
                for h in hints) or "(none)")

        # ---- exploitation ---------------------------------------------------
        if kind == "wp_brute":
            from ..exploit import wp as wpmod
            base = wpmod.base_url(target or host, int(action.get("port", 443)))
            users = [u["slug"] or u["name"] for u in wpmod.enum_users(base)
                     if u["slug"] or u["name"]][:5]
            pwds = _passwords(int(action.get("max_pwds", 50)))
            hits = wpmod.brute_xmlrpc(base, users, pwds, delay=0.4)
            for h in hits:
                store.add_finding(host, "wp.brute", "critical",
                                  f"WP login: {h['user']}:{h['password']} via xmlrpc")
            return "WP brute hits: " + \
                (", ".join(f"{h['user']}:{h['password']}" for h in hits) or "(none)")
        if kind == "brute":
            from ..exploit import services as svc
            service = str(action.get("service", "ssh"))
            if service not in ("ssh", "ftp"):
                return f"brute: unsupported service {service!r} (use ssh|ftp)"
            users = svc.wordlist("users")[:int(action.get("max_users", 10))]
            pwds = _passwords(int(action.get("max_pwds", 40)))
            hits = svc.brute(host, service, users, pwds,
                             port=action.get("port"), delay=0.3)
            for h in hits:
                store.add_finding(host, f"brute.{service}", "critical",
                                  f"{service} login: {h['user']}:{h['password']}")
            return f"{service} brute hits: " + \
                (", ".join(f"{h['user']}:{h['password']}" for h in hits) or "(none)")
        if kind == "ftp_anon":
            from ..exploit import services as svc
            res = svc.ftp_anonymous(host, int(action.get("port", 21)))
            if res.get("anon"):
                store.add_finding(host, "exploit.ftp_anon", "medium",
                                  "Anonymous FTP login allowed",
                                  f"listing: {res['files'][:5]}")
            return "ftp_anon: " + _short(res)
        if kind == "redis":
            from ..exploit import services as svc
            res = svc.redis_unauth(host, int(action.get("port", 6379)))
            if res.get("unauth"):
                store.add_finding(host, "exploit.redis", "high",
                                  "Unauthenticated Redis access",
                                  f"info: {dict(list(res['info'].items())[:5])}")
            return "redis: " + _short(res)
        if kind == "smtp":
            from ..exploit import services as svc
            res = svc.smtp_probe(host, int(action.get("port", 25)))
            if res.get("relay"):
                store.add_finding(host, "exploit.smtp", "medium",
                                  "SMTP open relay", str(res.get("vrfy")))
            if res.get("vrfy"):
                store.add_finding(host, "exploit.smtp", "low",
                                  "SMTP VRFY enumeration enabled",
                                  f"users: {list(res['vrfy'])}")
            return "smtp: " + _short(res)

        # ---- AI-generated PoCs: exploit -> verify -> note chain -------------
        if kind in ("poc", "verify"):
            return _run_poc(kind, action, host, store, target)
        return f"unknown action: {kind!r}"
    except Exception as e:  # keep the loop alive
        return f"error running {kind}: {e}"


def _run_poc(kind: str, action: dict, host: str, store: Store,
             target: str | None) -> str:
    """Generate (once) and run an AI PoC; verify re-runs the saved script."""
    from . import poc as pocmod
    cve, vuln = action.get("cve"), action.get("vuln")
    web_target = target or host
    saved = pocmod.find_saved(cve, vuln)
    if kind == "poc" or not saved:
        findings = store.findings(target=host)[-10:]
        script = pocmod.generate(cve=cve, vuln=vuln, target=web_target,
                                 findings=findings)
        store.add_finding(host, "gen.exploit", "info",
                          f"Generated PoC: {script.name}", (cve or vuln or "")[:200])
    else:
        script = saved
    res = pocmod.run(script, web_target)
    verdict = res["verdict"]
    label = cve or vuln or script.name
    if verdict == "VULN":
        prefix = "VERIFIED" if kind == "verify" or saved else "EXPLOIT"
        store.add_finding(host, "gen.exploit", "high",
                          f"{prefix}: {label} -> [VULN]",
                          res["stdout"].strip()[:500])
    elif kind == "verify":
        store.add_finding(host, "gen.exploit", "info",
                          f"Verify: {label} -> {verdict}", res["stdout"][:200])
    return (f"{kind} {label}: verdict={verdict}\n"
            + res["stdout"].strip()[:600]
            + (f"\nstderr: {res['stderr'][:200]}" if res["stderr"].strip() else ""))


def _passwords(n: int) -> list[str]:
    from ..exploit import services as svc
    return svc.wordlist("passwords")[:n]


def _short(res: dict) -> str:
    return json.dumps(res, default=str)[:400]


def hunt(target: str, store: Store, budget: int = 12, verbose: bool = True,
         on_event=None, safe: bool = False) -> str:
    """Run the agentic loop against `target`. Returns final summary."""
    host = net.resolve(target)
    run_id = store.start_run(target, "hunt-safe" if safe else "hunt")
    store.log_obs(target, "action", f"hunt started for {host}")

    transcript: list[str] = []
    summary = "budget exhausted"
    try:
        for step in range(1, budget + 1):
            findings = store.findings(target=host)
            fblock = "\n".join(
                f"- [{f['severity']}] {f['title']}" for f in findings[-30:]
            ) or "(none yet)"
            prompt = (
                f"Target: {target} ({host})\n"
                f"Step {step}/{budget}\n\n"
                f"Findings so far:\n{fblock}\n\n"
                f"Recent observations:\n" + "\n".join(transcript[-6:]) +
                "\n\nWhat is the next action? Reply with JSON only."
            )
            reply = llm.ask(prompt, system=SYSTEM)
            action = llm.extract_json(reply)
            if not isinstance(action, dict):
                store.log_obs(target, "ai", f"step {step}: unparseable reply: {reply[:200]}")
                transcript.append(f"step {step}: (unparseable LLM reply)")
                if verbose:
                    print(f"  [ai] unparseable reply, retrying: {reply[:100]}")
                continue

            if action.get("action") == "done":
                summary = action.get("summary", "done")
                store.log_obs(target, "ai", f"step {step}: done - {summary}")
                if verbose:
                    print(f"  [ai] done: {summary}")
                break

            if verbose:
                print(f"  [ai] step {step}: {json.dumps(action)}")
            store.log_obs(target, "action", json.dumps(action))
            obs = _execute(action, host, store, safe=safe, target=target)
            transcript.append(f"step {step} ({action.get('action')}): {obs[:400]}")
            store.log_obs(target, "result", obs[:2000])
            if on_event:
                on_event(step, action, obs)
        else:
            summary = f"budget of {budget} steps exhausted"
    finally:
        store.end_run(run_id, "completed", summary)
    return summary
