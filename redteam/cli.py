"""Command-line interface: rt <command> ..."""
import argparse
import json
import sys

from rich.console import Console
from rich.table import Table

from . import __version__
from .ai import agent, llm
from .core import net
from .core.db import Store, SEVERITIES
from .modules import recon
from .report import markdown as md_report, json_report

console = Console()


def _store(args) -> Store:
    return Store(getattr(args, "db", None))


# ---------------------------------------------------------------- commands

def cmd_scan(args):
    store = _store(args)
    targets = net.expand_targets(args.target)
    ports = net.parse_ports(args.ports)
    for host in targets:
        console.print(f"[bold]Scanning {host}[/bold] ({len(ports)} ports)")
        res = recon.portscan(host, store, ports, timeout=args.timeout,
                             threads=args.threads)
        console.print(f"  open: {res['ports']}")
        console.print(f"  services: {res['services']}")
        web_ports = {80, 443, 8000, 8080, 8081, 8443, 3000, 5000, 9000}
        for port in res["ports"]:
            svc = res["services"].get(port)
            if svc == "ssh":
                b = recon.banner_check(host, port, store)
                console.print(f"  port {port} banner: {b['banner'][:80]!r}")
            elif svc == "http" or (svc is None and port in web_ports):
                h = recon.http_check(host, port, store)
                if h.get("http"):
                    console.print(f"  [green]{h['summary']}[/green]")
            elif svc is None and port not in web_ports:
                b = recon.banner_check(host, port, store)
                if b["banner"]:
                    console.print(f"  port {port} banner: {b['banner'][:80]!r}")
        for tls_port in (p for p in res["ports"] if p in (443, 8443)):
            t = recon.tls_check(host, tls_port, store)
            console.print(f"  {t['summary']}")
    console.print("[dim]findings saved[/dim]")


def cmd_hunt(args):
    store = _store(args)
    console.print(f"[bold]AI hunt[/bold] target={args.target} budget={args.budget}")
    backend = llm.get_backend()
    console.print(f"[dim]LLM backend: {backend.name}[/dim]")
    summary = agent.hunt(args.target, store, budget=args.budget,
                         verbose=True)
    console.print(f"\n[bold green]Summary:[/bold green] {summary}")
    console.print(f"[dim]Findings: {len(store.findings(target=args.target))}[/dim]")


def cmd_ask(args):
    store = _store(args)
    context = ""
    if args.target:
        findings = store.findings(target=args.target)
        if findings:
            context = "\n\nKnown findings:\n" + "\n".join(
                f"- [{f['severity']}] {f['title']} ({f['target']})"
                for f in findings[-40:])
    prompt = args.question + context
    console.print("[dim]asking LLM...[/dim]")
    print(llm.ask(prompt))


def cmd_findings(args):
    store = _store(args)
    rows = store.findings(target=args.target, severity=args.severity)
    if not rows:
        console.print("[dim]no findings[/dim]")
        return
    table = Table(title="Findings")
    table.add_column("ID", style="dim")
    table.add_column("TS")
    table.add_column("Target")
    table.add_column("Sev")
    table.add_column("Title")
    from datetime import datetime, timezone
    for f in rows:
        ts = datetime.fromtimestamp(f["ts"], timezone.utc).strftime("%m-%d %H:%M")
        color = {"critical": "bright_red", "high": "red", "medium": "yellow",
                 "low": "blue", "info": "dim"}.get(f["severity"], "")
        table.add_row(str(f["id"]), ts, f["target"],
                      f"[{color}]{f['severity']}[/]", f["title"])
    console.print(table)


def cmd_report(args):
    store = _store(args)
    ai_summary = ""
    if args.ai:
        findings = store.findings(target=args.target)
        fblock = "\n".join(f"- [{f['severity']}] {f['title']}" for f in findings)
        console.print("[dim]generating AI assessment...[/dim]")
        ai_summary = llm.ask(
            "Write a concise executive + technical assessment of this "
            "engagement based on the findings below. Suggest priorities.\n\n"
            f"Findings:\n{fblock or '(none)'}")
    if args.format == "json":
        out = json_report(store, args.target)
    else:
        out = md_report(store, args.target, ai_summary)
    if args.output:
        with open(args.output, "w") as f:
            f.write(out)
        console.print(f"[green]wrote {args.output}[/green]")
    else:
        print(out)


def cmd_listen(args):
    from .exploit import listen_and_capture
    console.print(f"[bold]listening on 0.0.0.0:{args.port}[/bold] "
                  f"({args.timeout}s)")
    res = listen_and_capture(args.port, timeout=args.timeout, save_to=args.save)
    if res["connected"]:
        console.print(f"[green]connection from {res['from']}[/green]")
        print(res["data"][:2000])
        if res["saved"]:
            console.print(f"[dim]saved to {res['saved']}[/dim]")
    else:
        console.print("[yellow]timed out, no connection[/yellow]")


def cmd_runs(args):
    store = _store(args)
    from datetime import datetime, timezone
    table = Table(title="Runs")
    table.add_column("ID", style="dim")
    table.add_column("Time")
    table.add_column("Target")
    table.add_column("Mode")
    table.add_column("Status")
    table.add_column("Summary")
    for r in store.runs(args.limit):
        ts = datetime.fromtimestamp(r["ts"], timezone.utc).strftime("%m-%d %H:%M")
        table.add_row(str(r["id"]), ts, r["target"], r["mode"], r["status"],
                      (r["summary"] or "")[:60])
    console.print(table)


# ------------------------------------------------------------------- parser

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rt", description="AI-powered red team framework (authorized use only)")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--db", help="sqlite db path (default ~/.local/share/redteam/findings.db)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="manual recon: port scan + fingerprinting")
    s.add_argument("target", help="host, CIDR, or comma-separated list")
    s.add_argument("--ports", help='port spec, e.g. "22,80,443" or "1-1024"')
    s.add_argument("--timeout", type=float, default=1.5)
    s.add_argument("--threads", type=int, default=100)
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("hunt", help="autonomous AI-driven assessment loop")
    s.add_argument("target")
    s.add_argument("--budget", type=int, default=12, help="max AI steps")
    s.set_defaults(func=cmd_hunt)

    s = sub.add_parser("ask", help="one-shot question to the LLM")
    s.add_argument("question")
    s.add_argument("--target", help="include findings for this target as context")
    s.set_defaults(func=cmd_ask)

    s = sub.add_parser("findings", help="list stored findings")
    s.add_argument("--target")
    s.add_argument("--severity", choices=SEVERITIES)
    s.set_defaults(func=cmd_findings)

    s = sub.add_parser("report", help="generate report (markdown or json)")
    s.add_argument("--target")
    s.add_argument("--format", choices=["md", "json"], default="md")
    s.add_argument("--ai", action="store_true", help="include LLM-written assessment")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("listen", help="catch a reverse shell on a port")
    s.add_argument("port", type=int)
    s.add_argument("--timeout", type=float, default=120)
    s.add_argument("--save", help="save captured bytes to file")
    s.set_defaults(func=cmd_listen)

    s = sub.add_parser("runs", help="list scan/hunt runs")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(func=cmd_runs)

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except (llm.LLMError, KeyboardInterrupt) as e:
        console.print(f"[red]error:[/red] {e}")
        return 1
    return 0
