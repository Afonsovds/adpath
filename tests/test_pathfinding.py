import unittest

from adpath.models import Edge, Graph, Node
from adpath.pathfinding import distances_to_targets, path_from, shortest_path


def build(nodes, edges, high=(), disabled=()):
    g = Graph()
    for node_id, kind in nodes.items():
        g.add_node(Node(node_id, kind, high_value=node_id in high, enabled=node_id not in disabled))
    for source, target, kind in edges:
        g.add_edge(Edge(source, target, kind))
    return g


class PathfindingTests(unittest.TestCase):
    def test_group_membership_is_free(self):
        g = build({"U": "User", "G": "Group", "T": "Group"},
                  [("U", "G", "MemberOf"), ("G", "T", "GenericAll")], high={"T"})
        path = shortest_path(g, "U", {"T"})
        self.assertEqual((path.nodes, path.cost, path.hops), (("U", "G", "T"), 1, 2))

    def test_equal_cost_prefers_fewer_hops(self):
        g = build({"U": "User", "G": "Group", "H": "Group", "T": "Group"},
                  [("U", "T", "GenericAll"), ("U", "G", "MemberOf"), ("G", "H", "MemberOf"),
                   ("H", "T", "WriteDacl")], high={"T"})
        self.assertEqual(shortest_path(g, "U", {"T"}).nodes, ("U", "T"))

    def test_lower_cost_beats_fewer_hops(self):
        g = build({"U": "User", "G1": "Group", "G2": "Group", "T": "Group"},
                  [("U", "T", "GenericAll"), ("U", "G1", "MemberOf"), ("G1", "G2", "MemberOf"),
                   ("G2", "T", "MemberOf")], high={"T"})
        path = shortest_path(g, "U", {"T"})
        self.assertEqual((path.nodes, path.cost), (("U", "G1", "G2", "T"), 0))

    def test_no_path_returns_none(self):
        g = build({"U": "User", "T": "Group"}, [], high={"T"})
        self.assertIsNone(shortest_path(g, "U", {"T"}))

    def test_disabled_accounts_cannot_be_used_as_stepping_stones(self):
        nodes = {"U": "User", "D": "User", "T": "Group"}
        edges = [("U", "D", "ForceChangePassword"), ("D", "T", "MemberOf")]
        self.assertIsNone(shortest_path(build(nodes, edges, high={"T"}, disabled={"D"}), "U", {"T"}))
        self.assertIsNotNone(shortest_path(build(nodes, edges, high={"T"}), "U", {"T"}))

    def test_skipped_edges_force_another_route(self):
        g = build({"U": "User", "C": "Computer", "T": "Group"},
                  [("U", "T", "GenericAll"), ("U", "C", "AdminTo"), ("C", "T", "WriteDacl")], high={"T"})
        direct = Edge("U", "T", "GenericAll")
        self.assertEqual(shortest_path(g, "U", {"T"}).nodes, ("U", "T"))
        self.assertEqual(shortest_path(g, "U", {"T"}, skip=frozenset({direct})).nodes, ("U", "C", "T"))

    def test_start_inside_targets_is_a_zero_hop_path(self):
        g = build({"T": "Group"}, [], high={"T"})
        path = shortest_path(g, "T", {"T"})
        self.assertEqual((path.nodes, path.hops, path.cost), (("T",), 0, 0))

    def test_distances_point_at_the_next_edge(self):
        g = build({"U": "User", "G": "Group", "T": "Group"},
                  [("U", "G", "MemberOf"), ("G", "T", "GenericAll")], high={"T"})
        steps = distances_to_targets(g, {"T"})
        self.assertEqual(steps["U"].edge, Edge("U", "G", "MemberOf"))
        self.assertIsNone(steps["T"].edge)
        self.assertEqual(path_from(steps, "U").nodes, ("U", "G", "T"))
        self.assertIsNone(path_from(steps, "nobody"))


if __name__ == "__main__":
    unittest.main()
