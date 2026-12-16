"""Report generation (markdown / json)."""
import json
from datetime import datetime, timezone

from .core.db import Store

_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _group(findings: list[dict]) -> dict[str, list[dict]]:
    groups: dict[str, list[dict]] = {}
    for f in findings:
        groups.setdefault(f["severity"], []).append(f)
    for sev in groups:
        groups[sev].sort(key=lambda f: f["ts"])
    return dict(sorted(groups.items(), key=lambda kv: _ORDER.get(kv[0], 9)))


def markdown(store: Store, target: str | None = None, ai_summary: str = "") -> str:
    findings = store.findings(target=target)
    lines = [
        "# Red Team Report",
        "",
        f"- **Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"- **Target filter:** {target or '(all)'}",
        f"- **Findings:** {len(findings)}",
        "",
    ]
    if ai_summary:
        lines += ["## AI Assessment", "", ai_summary, ""]
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    if counts:
        lines.append("## Severity summary")
        lines.append("")
        for sev in sorted(counts, key=lambda s: _ORDER.get(s, 9)):
            lines.append(f"- **{sev}**: {counts[sev]}")
        lines.append("")
    lines.append("## Findings")
    lines.append("")
    for sev, items in _group(findings).items():
        lines.append(f"### {sev.upper()}")
        lines.append("")
        for f in items:
            ts = datetime.fromtimestamp(f["ts"], timezone.utc).strftime("%H:%M:%S")
            lines.append(f"#### [{ts}] {f['title']}")
            lines.append(f"- target: `{f['target']}`  module: `{f['module']}`")
            if f["detail"]:
                lines.append(f"- {f['detail']}")
            if f["evidence"]:
                ev = f["evidence"][:600]
                lines.append("- evidence:")
                lines.append("```")
                lines.append(ev)
                lines.append("```")
            lines.append("")
    return "\n".join(lines)


def json_report(store: Store, target: str | None = None) -> str:
    return json.dumps(
        {"target_filter": target, "findings": store.findings(target=target),
         "runs": store.runs()},
        indent=2, default=str,
    )
