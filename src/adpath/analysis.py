"""Exposure, choke points and a minimum-cut fix plan."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field

from .models import Edge, Graph
from .pathfinding import Path, Step, distances_to_targets, path_from


@dataclass(frozen=True)
class ChokePoint:
    edge: Edge
    users: int  # exposed users whose best path goes through this edge


@dataclass(frozen=True)
class FixStep:
    edge: Edge
    exposed_before: int
    exposed_after: int


@dataclass
class Analysis:
    domain: str
    users_total: int
    exposed: list[str]
    owned_paths: list[Path] = field(default_factory=list)
    choke_points: list[ChokePoint] = field(default_factory=list)
    fix_plan: list[FixStep] = field(default_factory=list)


def principal_users(graph: Graph) -> list[str]:
    """Enabled users that are not already privileged: the people an attacker can phish."""
    return sorted(n.id for n in graph.nodes.values() if n.type == "User" and n.enabled and not n.high_value)


def exposed_users(graph: Graph, steps: dict[str, Step]) -> list[str]:
    return [user for user in principal_users(graph) if user in steps]


def choke_points(graph: Graph, steps: dict[str, Step], users: list[str]) -> list[ChokePoint]:
    counts: Counter[Edge] = Counter()
    for user in users:
        node = user
        while steps[node].edge is not None:
            edge = steps[node].edge
            counts[edge] += 1
            node = edge.target
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0].sort_key()))
    return [ChokePoint(edge, count) for edge, count in ranked]


_INF = 10**9


class _FlowNetwork:
    """A small max-flow network (Edmonds-Karp). Real graph edges have capacity 1."""

    def __init__(self) -> None:
        self.to: list[str] = []
        self.cap: list[int] = []
        self.edge: dict[int, Edge] = {}
        self.adj: dict[str, list[int]] = defaultdict(list)

    def add(self, source: str, target: str, capacity: int, edge: Edge | None = None) -> None:
        index = len(self.to)
        self.to += [target, source]
        self.cap += [capacity, 0]
        self.adj[source].append(index)
        self.adj[target].append(index + 1)
        if edge is not None:
            self.edge[index] = edge

    def max_flow(self, source: str, sink: str) -> int:
        flow = 0
        while True:
            parent: dict[str, int] = {}
            queue = deque([source])
            seen = {source}
            while queue and sink not in seen:
                node = queue.popleft()
                for index in self.adj[node]:
                    nxt = self.to[index]
                    if self.cap[index] > 0 and nxt not in seen:
                        seen.add(nxt)
                        parent[nxt] = index
                        queue.append(nxt)
            if sink not in seen:
                return flow
            push, node = _INF, sink
            while node != source:
                index = parent[node]
                push = min(push, self.cap[index])
                node = self.to[index ^ 1]
            node = sink
            while node != source:
                index = parent[node]
                self.cap[index] -= push
                self.cap[index ^ 1] += push
                node = self.to[index ^ 1]
            flow += push

    def can_reach(self, sink: str) -> set[str]:
        """Nodes that can still reach the sink through residual capacity."""
        reached, queue = {sink}, deque([sink])
        while queue:
            node = queue.popleft()
            for index in self.adj[node]:
                origin = self.to[index]
                if origin not in reached and self.cap[index ^ 1] > 0:
                    reached.add(origin)
                    queue.append(origin)
        return reached


def minimum_cut(graph: Graph) -> list[Edge]:
    """The fewest edges whose removal leaves no user with a path to a high-value target.

    This is the classic max-flow / min-cut problem: every edge has capacity 1 and every
    user is a source. When several cuts are equally small, the one closest to the
    high-value targets is returned, because that removes the dangerous right itself
    rather than one person's access to it.
    """
    sources = principal_users(graph)
    network = _FlowNetwork()
    source, sink = "\0source", "\0sink"
    for user in sources:
        network.add(source, user, _INF)
    for target in sorted(graph.high_value()):
        network.add(target, sink, _INF)
    for edge in graph.edges():
        start, end = graph.nodes[edge.source], graph.nodes[edge.target]
        if start.high_value or not start.enabled or not (end.enabled or end.high_value):
            continue  # a path ends at the first target, and disabled accounts cannot be used
        network.add(edge.source, edge.target, 1, edge)
    if not sources or network.max_flow(source, sink) == 0:
        return []
    reaches_sink = network.can_reach(sink)
    return sorted(
        (edge for index, edge in network.edge.items()
         if network.to[index ^ 1] not in reaches_sink and network.to[index] in reaches_sink),
        key=Edge.sort_key,
    )


def fix_plan(graph: Graph, max_steps: int | None = None) -> list[FixStep]:
    """The smallest set of changes that closes every attack path, in a sensible order.

    Order matters only for reading: at each step the change that frees the most users
    comes first. Steps that free nobody on their own (redundant routes) show 'before'
    equal to 'after'; they are still needed together with the later ones.
    """
    targets = graph.high_value()
    remaining = minimum_cut(graph)
    removed: frozenset[Edge] = frozenset()
    before = len(exposed_users(graph, distances_to_targets(graph, targets)))
    plan: list[FixStep] = []
    while remaining:
        best_edge, best_left = None, None
        for edge in remaining:
            trial = distances_to_targets(graph, targets, removed | {edge})
            left = len(exposed_users(graph, trial))
            if best_left is None or left < best_left:
                best_edge, best_left = edge, left
        plan.append(FixStep(best_edge, before, best_left))
        removed |= {best_edge}
        remaining.remove(best_edge)
        before = best_left
    return plan if max_steps is None else plan[:max_steps]


def analyze(graph: Graph, top: int = 5, max_fixes: int | None = None) -> Analysis:
    steps = distances_to_targets(graph, graph.high_value())
    users = exposed_users(graph, steps)
    owned_paths = []
    for node_id in graph.owned():
        path = path_from(steps, node_id)
        if path is not None and path.hops > 0:
            owned_paths.append(path)
    domain = next((n.id for n in graph.nodes.values() if n.type == "Domain"), "")
    return Analysis(
        domain=domain,
        users_total=len(principal_users(graph)),
        exposed=users,
        owned_paths=owned_paths,
        choke_points=choke_points(graph, steps, users)[:top],
        fix_plan=fix_plan(graph, max_fixes),
    )
