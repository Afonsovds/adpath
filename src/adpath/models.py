"""The graph: nodes (users, groups, computers, the domain) and typed edges."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Iterator

from .edges import EDGES

NODE_TYPES = ("User", "Group", "Computer", "Domain")


@dataclass(frozen=True)
class Node:
    id: str
    type: str
    high_value: bool = False
    owned: bool = False
    enabled: bool = True


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    type: str

    def sort_key(self) -> tuple[str, str, str]:
        return (self.source, self.target, self.type)


class Graph:
    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self._out: dict[str, list[Edge]] = {}
        self._in: dict[str, list[Edge]] = {}
        self._seen: set[Edge] = set()

    def add_node(self, node: Node) -> None:
        if node.type not in NODE_TYPES:
            raise ValueError(f"unknown node type {node.type!r} for {node.id!r} (use {', '.join(NODE_TYPES)})")
        if node.id in self.nodes:
            raise ValueError(f"duplicate node: {node.id}")
        self.nodes[node.id] = node
        self._out[node.id] = []
        self._in[node.id] = []

    def add_edge(self, edge: Edge) -> None:
        if edge.type not in EDGES:
            raise ValueError(f"unknown edge type {edge.type!r} (see: adpath edges)")
        for end in (edge.source, edge.target):
            if end not in self.nodes:
                raise ValueError(f"edge references unknown node: {end}")
        if edge in self._seen:
            return
        self._seen.add(edge)
        self._out[edge.source].append(edge)
        self._in[edge.target].append(edge)

    def mark_owned(self, node_id: str) -> None:
        self.nodes[node_id] = dataclasses.replace(self.nodes[node_id], owned=True)

    def out_edges(self, node_id: str) -> list[Edge]:
        return self._out[node_id]

    def in_edges(self, node_id: str) -> list[Edge]:
        return self._in[node_id]

    def edges(self) -> Iterator[Edge]:
        for outgoing in self._out.values():
            yield from outgoing

    def high_value(self) -> set[str]:
        return {n.id for n in self.nodes.values() if n.high_value}

    def owned(self) -> list[str]:
        return sorted(n.id for n in self.nodes.values() if n.owned)

    def find(self, name: str) -> str:
        """Resolve a name typed by a person: case-insensitive, domain suffix optional."""
        wanted = name.strip().upper()
        exact = [i for i in self.nodes if i.upper() == wanted]
        if len(exact) == 1:
            return exact[0]
        prefixed = [i for i in self.nodes if i.upper().startswith((wanted + "@", wanted + "."))]
        if len(prefixed) == 1 and not exact:
            return prefixed[0]
        candidates = sorted(set(exact + prefixed))
        if not candidates:
            raise LookupError(f"no node named {name!r}")
        raise LookupError(f"{name!r} is ambiguous: {', '.join(candidates[:5])}")
