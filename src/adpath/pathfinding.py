"""Shortest attack paths.

Every edge has a cost (see edges.py): group membership is free because nothing
has to be done, every other step is one action for the attacker. Paths are
ranked by cost first and by number of hops second. Disabled accounts cannot be
used as stepping stones.
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass

from .edges import EDGES
from .models import Edge, Graph


@dataclass(frozen=True)
class Path:
    nodes: tuple[str, ...]
    edges: tuple[Edge, ...]
    cost: int

    @property
    def hops(self) -> int:
        return len(self.edges)


@dataclass(frozen=True)
class Step:
    """Best way to a target from one node: total cost, hops and the next edge to take."""

    cost: int
    hops: int
    edge: Edge | None  # None when the node is itself a target


def distances_to_targets(graph: Graph, targets: set[str], skip: frozenset[Edge] = frozenset()) -> dict[str, Step]:
    """One reverse Dijkstra from all targets: the best route from every node that can reach one."""
    steps: dict[str, Step] = {}
    heap: list[tuple[int, int, str]] = []
    for target in sorted(targets):
        steps[target] = Step(0, 0, None)
        heapq.heappush(heap, (0, 0, target))
    done: set[str] = set()
    while heap:
        cost, hops, node = heapq.heappop(heap)
        if node in done:
            continue
        done.add(node)
        for edge in graph.in_edges(node):
            origin = edge.source
            if edge in skip or origin in done or not graph.nodes[origin].enabled:
                continue
            candidate = (cost + EDGES[edge.type].cost, hops + 1)
            current = steps.get(origin)
            if current is None or candidate < (current.cost, current.hops):
                steps[origin] = Step(candidate[0], candidate[1], edge)
                heapq.heappush(heap, (candidate[0], candidate[1], origin))
    return steps


def path_from(steps: dict[str, Step], start: str) -> Path | None:
    if start not in steps:
        return None
    nodes, edges, node = [start], [], start
    while steps[node].edge is not None:
        edge = steps[node].edge
        edges.append(edge)
        node = edge.target
        nodes.append(node)
    return Path(tuple(nodes), tuple(edges), steps[start].cost)


def shortest_path(graph: Graph, start: str, targets: set[str], skip: frozenset[Edge] = frozenset()) -> Path | None:
    return path_from(distances_to_targets(graph, targets, skip), start)
