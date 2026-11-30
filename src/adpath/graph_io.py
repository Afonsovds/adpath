"""Reading and writing graphs as JSON (the format is described in docs/HOW_IT_WORKS.md)."""

from __future__ import annotations

import json
from pathlib import Path

from .models import Edge, Graph, Node


class GraphFormatError(ValueError):
    """The file is not a valid adpath graph."""


def to_dict(graph: Graph, meta: dict | None = None) -> dict:
    data: dict = {}
    if meta is not None:
        data["meta"] = meta
    data["nodes"] = [
        {"id": n.id, "type": n.type, "high_value": n.high_value, "owned": n.owned, "enabled": n.enabled}
        for n in sorted(graph.nodes.values(), key=lambda n: n.id)
    ]
    data["edges"] = [
        {"source": e.source, "target": e.target, "type": e.type}
        for e in sorted(graph.edges(), key=Edge.sort_key)
    ]
    return data


def from_dict(data: object) -> Graph:
    if not isinstance(data, dict) or "nodes" not in data or "edges" not in data:
        raise GraphFormatError("expected a JSON object with 'nodes' and 'edges'")
    graph = Graph()
    for index, raw in enumerate(data["nodes"]):
        try:
            node = Node(
                id=raw["id"],
                type=raw["type"],
                high_value=bool(raw.get("high_value", False)),
                owned=bool(raw.get("owned", False)),
                enabled=bool(raw.get("enabled", True)),
            )
        except (KeyError, TypeError, AttributeError):
            raise GraphFormatError(f"node #{index} needs 'id' and 'type'") from None
        try:
            graph.add_node(node)
        except ValueError as exc:
            raise GraphFormatError(str(exc)) from None
    for index, raw in enumerate(data["edges"]):
        try:
            edge = Edge(raw["source"], raw["target"], raw["type"])
        except (KeyError, TypeError):
            raise GraphFormatError(f"edge #{index} needs 'source', 'target' and 'type'") from None
        try:
            graph.add_edge(edge)
        except ValueError as exc:
            raise GraphFormatError(str(exc)) from None
    return graph


def load(path: str | Path) -> Graph:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise GraphFormatError(f"cannot read {path}: {exc.strerror or exc}") from None
    try:
        return from_dict(json.loads(text))
    except json.JSONDecodeError as exc:
        raise GraphFormatError(f"{path} is not valid JSON: {exc}") from None


def save(graph: Graph, path: str | Path, meta: dict | None = None) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(to_dict(graph, meta), indent=1) + "\n", encoding="utf-8")
