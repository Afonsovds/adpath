import unittest

from adpath.edges import EDGES
from adpath.models import Edge, Graph, Node


def small():
    g = Graph()
    g.add_node(Node("ALICE@CORP.LOCAL", "User"))
    g.add_node(Node("HELPDESK@CORP.LOCAL", "Group"))
    g.add_node(Node("WS001.CORP.LOCAL", "Computer"))
    g.add_node(Node("CORP.LOCAL", "Domain", high_value=True))
    return g


class GraphTests(unittest.TestCase):
    def test_unknown_node_type_is_rejected(self):
        with self.assertRaises(ValueError):
            Graph().add_node(Node("X", "Printer"))

    def test_duplicate_node_is_rejected(self):
        g = small()
        with self.assertRaises(ValueError):
            g.add_node(Node("ALICE@CORP.LOCAL", "User"))

    def test_edge_with_unknown_type_is_rejected(self):
        with self.assertRaises(ValueError):
            small().add_edge(Edge("ALICE@CORP.LOCAL", "HELPDESK@CORP.LOCAL", "Befriends"))

    def test_edge_with_unknown_endpoint_is_rejected(self):
        with self.assertRaises(ValueError):
            small().add_edge(Edge("ALICE@CORP.LOCAL", "NOBODY@CORP.LOCAL", "MemberOf"))

    def test_duplicate_edges_are_stored_once(self):
        g = small()
        edge = Edge("ALICE@CORP.LOCAL", "HELPDESK@CORP.LOCAL", "MemberOf")
        g.add_edge(edge)
        g.add_edge(edge)
        self.assertEqual(list(g.edges()), [edge])

    def test_in_and_out_edges(self):
        g = small()
        edge = Edge("HELPDESK@CORP.LOCAL", "WS001.CORP.LOCAL", "AdminTo")
        g.add_edge(edge)
        self.assertEqual(g.out_edges("HELPDESK@CORP.LOCAL"), [edge])
        self.assertEqual(g.in_edges("WS001.CORP.LOCAL"), [edge])
        self.assertEqual(g.in_edges("ALICE@CORP.LOCAL"), [])

    def test_high_value_and_owned_helpers(self):
        g = small()
        g.mark_owned("ALICE@CORP.LOCAL")
        self.assertEqual(g.high_value(), {"CORP.LOCAL"})
        self.assertEqual(g.owned(), ["ALICE@CORP.LOCAL"])

    def test_find_accepts_short_names_case_insensitively(self):
        g = small()
        self.assertEqual(g.find("alice"), "ALICE@CORP.LOCAL")
        self.assertEqual(g.find("ws001"), "WS001.CORP.LOCAL")
        self.assertEqual(g.find("corp.local"), "CORP.LOCAL")

    def test_find_unknown_name_raises(self):
        with self.assertRaises(LookupError):
            small().find("bob")

    def test_find_ambiguous_name_raises(self):
        g = small()
        g.add_node(Node("ALICE@OTHER.LOCAL", "User"))
        with self.assertRaises(LookupError) as ctx:
            g.find("alice")
        self.assertIn("ambiguous", str(ctx.exception))


class CatalogueTests(unittest.TestCase):
    def test_every_edge_type_is_fully_documented(self):
        for name, info in EDGES.items():
            self.assertEqual(info.type, name)
            for field in ("summary", "abuse", "detection", "mitigation", "remediation"):
                self.assertTrue(getattr(info, field).strip(), f"{name}.{field} is empty")

    def test_only_membership_is_free(self):
        free = {name for name, info in EDGES.items() if info.cost == 0}
        self.assertEqual(free, {"MemberOf"})


if __name__ == "__main__":
    unittest.main()
