import json
import unittest

from adpath.analysis import analyze
from adpath.generator import generate
from adpath.reporters import format_path, to_json, to_markdown, to_text


def report():
    return analyze(generate("small", 1))


class ReporterTests(unittest.TestCase):
    def test_text_report_has_the_main_sections(self):
        text = to_text(report())
        for heading in ("Exposed users", "Attack paths from owned accounts", "Choke points", "Fix plan"):
            self.assertIn(heading, text)

    def test_text_explains_hops_with_attack_techniques(self):
        text = to_text(report())
        self.assertIn("T1003.001", text)
        self.assertNotIn("Detect:", text)

    def test_counts_use_the_right_plural(self):
        text = to_text(report())
        self.assertNotIn("(1 users)", text)
        self.assertIn("(1 user)", text)

    def test_verbose_adds_detection_and_fix_advice(self):
        text = to_text(report(), verbose=True)
        self.assertIn("Detect:", text)
        self.assertIn("Fix:", text)

    def test_json_report_is_machine_readable(self):
        data = json.loads(to_json(report()))
        self.assertEqual(data["domain"], "CORP.LOCAL")
        self.assertGreater(data["summary"]["exposed"], 0)
        self.assertEqual(data["summary"]["users_total"], data["summary"]["exposed"] + data["summary"]["safe"])
        self.assertTrue(data["fix_plan"][0]["remediation"])
        self.assertIn("technique", data["owned_paths"][0]["hops"][0])

    def test_markdown_report_has_a_fix_table(self):
        text = to_markdown(report())
        self.assertIn("# adpath report", text)
        self.assertIn("| Step |", text)

    def test_clean_domain_report_says_so(self):
        clean = analyze(generate("small", 1, misconfigs=0))
        self.assertIn("No attack path", to_text(clean))
        self.assertIn("No attack path", to_markdown(clean))
        self.assertEqual(json.loads(to_json(clean))["summary"]["exposed"], 0)

    def test_format_path_lists_every_hop(self):
        path = report().owned_paths[0]
        lines = format_path(path)
        self.assertIn(f"{path.hops} hops", lines[0])
        self.assertEqual(sum(1 for line in lines if "--[" in line), path.hops)


if __name__ == "__main__":
    unittest.main()
