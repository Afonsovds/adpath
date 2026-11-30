"""Text, JSON and Markdown reports."""

from __future__ import annotations

import json

from .analysis import Analysis
from .edges import EDGES, remediation
from .models import Edge
from .pathfinding import Path


def _percent(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}%" if whole else "0.0%"


def _fix(edge: Edge) -> str:
    return remediation(edge.type, edge.source, edge.target)


def format_path(path: Path, verbose: bool = False) -> list[str]:
    lines = [f"{len(path.nodes)} nodes, {path.hops} hops, cost {path.cost}"]
    for number, edge in enumerate(path.edges, start=1):
        info = EDGES[edge.type]
        lines.append(f"  {number}. {edge.source} --[{edge.type}]--> {edge.target}")
        lines.append(f"       {info.summary}")
        if info.technique:
            lines.append(f"       ATT&CK: {info.technique}")
        if verbose:
            lines.append(f"       Detect: {info.detection}")
            lines.append(f"       Fix: {info.mitigation}")
    return lines


def _header(a: Analysis) -> list[str]:
    return [
        f"Domain: {a.domain}",
        f"Users analysed: {a.users_total} (enabled, not already privileged)",
        f"Exposed users: {len(a.exposed)} ({_percent(len(a.exposed), a.users_total)}) "
        "can reach a high-value target",
    ]


def to_text(a: Analysis, verbose: bool = False) -> str:
    lines = _header(a)
    if not a.exposed:
        return "\n".join(lines + ["", "No attack path to a high-value target was found."])
    lines += ["", "Attack paths from owned accounts:"]
    if a.owned_paths:
        for number, path in enumerate(a.owned_paths, start=1):
            lines.append(f"  [{number}] {path.nodes[0]} -> {path.nodes[-1]}")
            lines += [f"    {line}" for line in format_path(path, verbose)]
    else:
        lines.append("  (no owned account has a path; try: adpath paths FILE --from NAME)")
    lines += ["", "Choke points (edges that the most exposed users rely on):"]
    for number, cp in enumerate(a.choke_points, start=1):
        noun = "user" if cp.users == 1 else "users"
        lines.append(f"  {number}. [{cp.edge.type}] {cp.edge.source} -> {cp.edge.target}  ({cp.users} {noun})")
    lines += ["", "Fix plan (the smallest set of changes that closes every path):"]
    for number, step in enumerate(a.fix_plan, start=1):
        lines.append(f"  {number}. {_fix(step.edge)}")
        lines.append(f"     exposed users: {step.exposed_before} -> {step.exposed_after}")
    return "\n".join(lines)


def _path_dict(path: Path) -> dict:
    hops = []
    for edge in path.edges:
        info = EDGES[edge.type]
        hops.append({
            "source": edge.source, "target": edge.target, "type": edge.type, "summary": info.summary,
            "technique": info.technique, "detection": info.detection, "mitigation": info.mitigation,
        })
    return {"start": path.nodes[0], "end": path.nodes[-1], "cost": path.cost, "length": path.hops, "hops": hops}


def to_json(a: Analysis) -> str:
    payload = {
        "domain": a.domain,
        "summary": {
            "users_total": a.users_total,
            "exposed": len(a.exposed),
            "safe": a.users_total - len(a.exposed),
            "exposed_percent": round(100 * len(a.exposed) / a.users_total, 1) if a.users_total else 0.0,
        },
        "exposed_users": a.exposed,
        "owned_paths": [_path_dict(p) for p in a.owned_paths],
        "choke_points": [
            {"source": c.edge.source, "target": c.edge.target, "type": c.edge.type, "users": c.users}
            for c in a.choke_points
        ],
        "fix_plan": [
            {"step": i, "source": s.edge.source, "target": s.edge.target, "type": s.edge.type,
             "remediation": _fix(s.edge), "exposed_before": s.exposed_before, "exposed_after": s.exposed_after}
            for i, s in enumerate(a.fix_plan, start=1)
        ],
    }
    return json.dumps(payload, indent=2)


def to_markdown(a: Analysis) -> str:
    lines = [
        "# adpath report",
        "",
        f"- **Domain:** `{a.domain}`",
        f"- **Users analysed:** {a.users_total}",
        f"- **Exposed users:** {len(a.exposed)} ({_percent(len(a.exposed), a.users_total)})",
        "",
    ]
    if not a.exposed:
        return "\n".join(lines + ["No attack path to a high-value target was found."])
    lines += ["## Attack paths from owned accounts", ""]
    if not a.owned_paths:
        lines += ["No owned account has a path.", ""]
    for number, path in enumerate(a.owned_paths, start=1):
        lines += [f"### Path {number}: `{path.nodes[0]}` to `{path.nodes[-1]}`", "",
                  "| # | From | Edge | To | ATT&CK |", "|---|---|---|---|---|"]
        for hop, edge in enumerate(path.edges, start=1):
            technique = EDGES[edge.type].technique or "-"
            lines.append(f"| {hop} | `{edge.source}` | {edge.type} | `{edge.target}` | {technique} |")
        lines.append("")
        for kind in dict.fromkeys(edge.type for edge in path.edges):
            info = EDGES[kind]
            lines.append(f"- **{kind}**: {info.summary} *Detect:* {info.detection} *Fix:* {info.mitigation}")
        lines.append("")
    lines += ["## Choke points", "", "| Edge | From | To | Users |", "|---|---|---|---|"]
    for cp in a.choke_points:
        lines.append(f"| {cp.edge.type} | `{cp.edge.source}` | `{cp.edge.target}` | {cp.users} |")
    lines += ["", "## Fix plan", "", "| Step | Change | Exposed before | Exposed after |", "|---|---|---|---|"]
    for number, step in enumerate(a.fix_plan, start=1):
        lines.append(f"| {number} | {_fix(step.edge)} | {step.exposed_before} | {step.exposed_after} |")
    return "\n".join(lines)
