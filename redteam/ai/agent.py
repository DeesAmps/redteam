"""Autonomous AI hunt loop.

The LLM is given the target + accumulated findings and must reply with a
single JSON action from a fixed whitelist. The framework executes it, records
the result as an observation, and loops until the LLM says `done` or the
budget is exhausted.
"""
import json

from . import llm
from ..core import net
from ..core.db import Store
from ..modules import recon

SYSTEM = """You are an autonomous red-team agent performing authorized \
pentesting against a single target. You drive the engagement step by step.

Reply with ONLY a JSON object (no prose, no markdown) describing the next \
action. Available actions:

{"action": "portscan", "ports": "22,80,443 | 1-1024 | null for common ports"}
{"action": "banner", "port": 22}
{"action": "http", "port": 80}
{"action": "tls", "port": 443}
{"action": "note", "text": "your analysis so far"}
{"action": "done", "summary": "final summary of the assessment"}

Strategy: start with a port scan of common ports, fingerprint interesting \
services (banner/http/tls), then decide whether deeper probing is worthwhile. \
Keep observations factual. Finish with "done" once the target is well \
characterized or further probing is unlikely to help."""


def _execute(action: dict, host: str, store: Store) -> str:
    """Run one whitelisted action, return an observation string."""
    kind = action.get("action", "")
    try:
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
        if kind == "note":
            return f"NOTE: {action.get('text', '')}"
        return f"unknown action: {kind!r}"
    except Exception as e:  # keep the loop alive
        return f"error running {kind}: {e}"


def hunt(target: str, store: Store, budget: int = 12, verbose: bool = True,
         on_event=None) -> str:
    """Run the agentic loop against `target`. Returns final summary."""
    host = net.resolve(target)
    run_id = store.start_run(target, "hunt")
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
            obs = _execute(action, host, store)
            transcript.append(f"step {step} ({action.get('action')}): {obs[:400]}")
            store.log_obs(target, "result", obs[:2000])
            if on_event:
                on_event(step, action, obs)
        else:
            summary = f"budget of {budget} steps exhausted"
    finally:
        store.end_run(run_id, "completed", summary)
    return summary
