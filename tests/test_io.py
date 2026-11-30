import json
import tempfile
import unittest
from pathlib import Path

from adpath.graph_io import GraphFormatError, from_dict, load, save, to_dict
from adpath.models import Edge, Graph, Node


def sample():
    g = Graph()
    g.add_node(Node("ALICE@CORP.LOCAL", "User", owned=True))
    g.add_node(Node("DOMAIN ADMINS@CORP.LOCAL", "Group", high_value=True))
    g.add_node(Node("OLD@CORP.LOCAL", "User", enabled=False))
    g.add_edge(Edge("ALICE@CORP.LOCAL", "DOMAIN ADMINS@CORP.LOCAL", "MemberOf"))
    return g


class IoTests(unittest.TestCase):
    def test_round_trip_preserves_everything(self):
        original = sample()
        copy = from_dict(to_dict(original))
        self.assertEqual(to_dict(copy), to_dict(original))
        self.assertEqual(copy.owned(), ["ALICE@CORP.LOCAL"])
        self.assertFalse(copy.nodes["OLD@CORP.LOCAL"].enabled)

    def test_save_and_load_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "domain.json"
            save(sample(), path, meta={"seed": 7})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["meta"]["seed"], 7)
            self.assertEqual(to_dict(load(path)), to_dict(sample()))

    def test_flags_default_when_missing(self):
        g = from_dict({"nodes": [{"id": "A", "type": "User"}], "edges": []})
        node = g.nodes["A"]
        self.assertTrue(node.enabled)
        self.assertFalse(node.high_value or node.owned)

    def test_rejects_non_object_and_missing_sections(self):
        for bad in ([], {"nodes": []}, {"edges": []}, "text"):
            with self.assertRaises(GraphFormatError):
                from_dict(bad)

    def test_rejects_malformed_nodes_and_edges(self):
        cases = [
            {"nodes": [{"type": "User"}], "edges": []},
            {"nodes": ["A"], "edges": []},
            {"nodes": [{"id": "A", "type": "Printer"}], "edges": []},
            {"nodes": [{"id": "A", "type": "User"}], "edges": [{"source": "A", "target": "A"}]},
            {"nodes": [{"id": "A", "type": "User"}], "edges": [{"source": "A", "target": "A", "type": "Nope"}]},
            {"nodes": [{"id": "A", "type": "User"}], "edges": [{"source": "A", "target": "B", "type": "MemberOf"}]},
        ]
        for bad in cases:
            with self.assertRaises(GraphFormatError, msg=str(bad)):
                from_dict(bad)

    def test_load_reports_missing_and_invalid_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(GraphFormatError):
                load(Path(tmp) / "missing.json")
            broken = Path(tmp) / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            with self.assertRaises(GraphFormatError) as ctx:
                load(broken)
            self.assertIn("not valid JSON", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
