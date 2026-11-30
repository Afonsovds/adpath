import unittest

from adpath.analysis import analyze, choke_points, exposed_users, fix_plan, minimum_cut, principal_users
from adpath.models import Edge, Graph, Node
from adpath.pathfinding import distances_to_targets


def build(nodes, edges, high=(), owned=(), disabled=()):
    g = Graph()
    for node_id, kind in nodes.items():
        g.add_node(Node(node_id, kind, high_value=node_id in high, owned=node_id in owned,
                        enabled=node_id not in disabled))
    for source, target, kind in edges:
        g.add_edge(Edge(source, target, kind))
    return g


NODES = {"U1": "User", "U2": "User", "U3": "User", "U4": "User", "G": "Group", "T": "Group"}
EDGES = [("U1", "G", "MemberOf"), ("U2", "G", "MemberOf"), ("G", "T", "GenericAll"),
         ("U3", "T", "GenericAll")]


def graph(**kwargs):
    return build(NODES, EDGES, high={"T"}, **kwargs)


class ExposureTests(unittest.TestCase):
    def test_exposed_users_can_reach_a_high_value_target(self):
        g = graph()
        steps = distances_to_targets(g, g.high_value())
        self.assertEqual(exposed_users(g, steps), ["U1", "U2", "U3"])
        self.assertEqual(principal_users(g), ["U1", "U2", "U3", "U4"])

    def test_disabled_and_privileged_users_are_not_counted(self):
        g = build({"U1": "User", "OLD": "User", "ADM": "User", "T": "Group"},
                  [("ADM", "T", "MemberOf")], high={"T", "ADM"}, disabled={"OLD"})
        self.assertEqual(principal_users(g), ["U1"])

    def test_shared_edge_is_the_top_choke_point(self):
        g = graph()
        steps = distances_to_targets(g, g.high_value())
        top = choke_points(g, steps, exposed_users(g, steps))[0]
        self.assertEqual((top.edge, top.users), (Edge("G", "T", "GenericAll"), 2))


class FixPlanTests(unittest.TestCase):
    def test_plan_removes_the_edges_that_cut_most_users_first(self):
        plan = fix_plan(graph())
        self.assertEqual([s.edge for s in plan], [Edge("G", "T", "GenericAll"), Edge("U3", "T", "GenericAll")])
        self.assertEqual([(s.exposed_before, s.exposed_after) for s in plan], [(3, 1), (1, 0)])

    def test_plan_continues_through_redundant_routes(self):
        g = build({"U": "User", "G": "Group", "T": "Group"},
                  [("U", "T", "GenericAll"), ("U", "G", "MemberOf"), ("G", "T", "WriteDacl")], high={"T"})
        plan = fix_plan(g)
        self.assertEqual(len(plan), 2)
        self.assertEqual((plan[0].exposed_before, plan[0].exposed_after), (1, 1))
        self.assertEqual(plan[-1].exposed_after, 0)

    def test_plan_finds_the_smallest_set_of_changes(self):
        # Four users reach T through G, and G has two redundant rights over T. Removing one
        # right frees nobody, so a step-by-step greedy plan would evict users one at a time.
        g = build({"U1": "User", "U2": "User", "U3": "User", "U4": "User", "G": "Group", "T": "Group"},
                  [("U1", "G", "MemberOf"), ("U2", "G", "MemberOf"), ("U3", "G", "MemberOf"),
                   ("U4", "G", "MemberOf"), ("G", "T", "GenericAll"), ("G", "T", "WriteDacl")], high={"T"})
        plan = fix_plan(g)
        self.assertEqual({s.edge for s in plan}, {Edge("G", "T", "GenericAll"), Edge("G", "T", "WriteDacl")})
        self.assertEqual((plan[0].exposed_before, plan[0].exposed_after), (4, 4))
        self.assertEqual(plan[-1].exposed_after, 0)

    def test_minimum_cut_prefers_the_privileged_side_on_ties(self):
        g = build({"U": "User", "G": "Group", "T": "Group"},
                  [("U", "G", "MemberOf"), ("G", "T", "GenericAll")], high={"T"})
        self.assertEqual(minimum_cut(g), [Edge("G", "T", "GenericAll")])

    def test_minimum_cut_ignores_disabled_accounts(self):
        g = build({"U": "User", "D": "User", "T": "Group"},
                  [("U", "D", "ForceChangePassword"), ("D", "T", "MemberOf")], high={"T"}, disabled={"D"})
        self.assertEqual(minimum_cut(g), [])

    def test_removing_the_cut_really_disconnects_everyone(self):
        g = graph()
        cut = frozenset(minimum_cut(g))
        steps = distances_to_targets(g, g.high_value(), cut)
        self.assertEqual(exposed_users(g, steps), [])

    def test_secure_graph_needs_no_fixes(self):
        g = build({"U": "User", "T": "Group"}, [], high={"T"})
        self.assertEqual(fix_plan(g), [])

    def test_plan_respects_max_steps(self):
        self.assertEqual(len(fix_plan(graph(), max_steps=1)), 1)


class AnalyzeTests(unittest.TestCase):
    def test_summary_numbers(self):
        result = analyze(graph(), top=1)
        self.assertEqual((result.users_total, len(result.exposed)), (4, 3))
        self.assertEqual(len(result.choke_points), 1)
        self.assertEqual(result.fix_plan[-1].exposed_after, 0)

    def test_owned_accounts_get_their_attack_path(self):
        result = analyze(graph(owned={"U1", "U4"}))
        self.assertEqual([p.nodes for p in result.owned_paths], [("U1", "G", "T")])

    def test_domain_name_comes_from_the_domain_node(self):
        g = build({"U": "User", "CORP.LOCAL": "Domain"}, [], high={"CORP.LOCAL"})
        self.assertEqual(analyze(g).domain, "CORP.LOCAL")


if __name__ == "__main__":
    unittest.main()
