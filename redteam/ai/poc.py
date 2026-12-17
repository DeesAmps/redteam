"""AI-generated PoC exploits: generation + non-destructive verification runs.

Shared by `rt gen` (CLI) and the hunt agent's `poc`/`verify` actions so the
agent can chain exploit -> verify -> note with the same code path.
"""
import ast
import re
import subprocess
from pathlib import Path

from ..core import config

GEN_SYSTEM = """You are an expert exploit developer for authorized penetration
testing. Write a standalone Python 3 PoC script for the given vulnerability.

Requirements:
- Only stdlib + `requests`. No external exploit frameworks.
- argparse CLI: --target (host or URL), plus any --param/--payload options the
  vuln needs. Sensible defaults where possible.
- DEFAULT MODE must be non-destructive verification: detect the vulnerability
  via response inspection (reflection, error messages, version checks, timing)
  WITHOUT writing files, mutating state, or brute forcing. An optional --exploit
  flag may add the actual payload effect but must be explicit.
- Print a clear verdict line starting with [VULN] or [SAFE]; exit code 0 if
  vulnerable, 1 otherwise, 2 on error.
- Include brief comments explaining the check and any CVE references.
- Keep it under ~120 lines.

Reply with ONLY the Python source code, no markdown fences, no prose."""


def exploits_dir() -> Path:
    db = config.get("db_path")
    base = Path(db).parent if db else Path.home() / "work" / "engagements"
    d = base / "exploits"
    d.mkdir(parents=True, exist_ok=True)
    return d


def slug_for(cve: str | None, vuln: str | None) -> str:
    return (cve or re.sub(r"[^a-z0-9]+", "-", (vuln or "poc").lower())[:40]).strip("-")


def generate(cve: str | None = None, vuln: str | None = None,
             target: str | None = None, findings: list[dict] | None = None,
             ask=None) -> Path:
    """Ask the LLM for a PoC, validate syntax, save to the exploits dir.

    `ask` is an llm.ask-like callable (defaults to ..llm.ask, imported lazily
    to avoid heavy import at module load). Raises SyntaxError on bad output.
    """
    if ask is None:
        from . import llm
        ask = llm.ask
    context = []
    if cve:
        context.append(f"CVE: {cve}")
    if vuln:
        context.append(f"Vulnerability: {vuln}")
    if findings:
        context.append("Known findings on target:\n" + "\n".join(
            f"- [{f['severity']}] {f['title']}" for f in findings[-10:]))
    prompt = f"Target: {target or 'a web application'}\n\n" + "\n\n".join(context) + \
        "\n\nWrite the PoC exploit script."
    script = ask(prompt, system=GEN_SYSTEM)
    m = re.search(r"```(?:python)?\s*(.*?)```", script, re.S)
    if m:
        script = m.group(1)
    ast.parse(script)  # raises SyntaxError on bad output
    out = exploits_dir() / f"{slug_for(cve, vuln)}.py"
    out.write_text(script)
    return out


def run(script: Path, target: str, payload: str | None = None,
        timeout: float = 60.0) -> dict:
    """Run a PoC non-destructively. verdict in {'VULN','SAFE','ERROR','TIMEOUT'}."""
    cmd = ["python3", str(script), "--target", target]
    if payload:
        cmd += ["--payload", payload]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"verdict": "TIMEOUT", "stdout": "", "stderr": "timed out"}
    if "[VULN]" in r.stdout:
        verdict = "VULN"
    elif "[SAFE]" in r.stdout:
        verdict = "SAFE"
    else:
        verdict = "ERROR"
    return {"verdict": verdict, "stdout": r.stdout, "stderr": r.stderr}


def find_saved(cve: str | None = None, vuln: str | None = None) -> Path | None:
    """Locate a previously generated PoC for this CVE/vuln, if any."""
    if not (cve or vuln):
        return None
    p = exploits_dir() / f"{slug_for(cve, vuln)}.py"
    return p if p.exists() else None
