import unittest

from adpath.analysis import analyze
from adpath.generator import DOMAIN, MAX_MISCONFIGS, generate
from adpath.graph_io import to_dict


def exposed(size="small", seed=1, misconfigs=None):
    return len(analyze(generate(size, seed, misconfigs)).exposed)


class GeneratorTests(unittest.TestCase):
    def test_same_seed_gives_the_same_domain(self):
        self.assertEqual(to_dict(generate("small", 5)), to_dict(generate("small", 5)))

    def test_different_seeds_give_different_domains(self):
        self.assertNotEqual(to_dict(generate("small", 1)), to_dict(generate("small", 2)))

    def test_domains_grow_with_size(self):
        counts = [len(generate(size, 1).nodes) for size in ("small", "medium", "large")]
        self.assertEqual(counts, sorted(counts))
        self.assertLess(counts[0], counts[1])
        self.assertLess(counts[1], counts[2])

    def test_privileged_objects_are_marked_high_value(self):
        g = generate("small", 1)
        for name in (f"DOMAIN ADMINS@{DOMAIN}", f"ENTERPRISE ADMINS@{DOMAIN}", f"ADMINISTRATORS@{DOMAIN}",
                     f"DC01.{DOMAIN}", DOMAIN):
            self.assertTrue(g.nodes[name].high_value, name)

    def test_names_follow_active_directory_style(self):
        g = generate("medium", 3)
        self.assertTrue(all(node_id == node_id.upper() for node_id in g.nodes))
        self.assertTrue(all(node_id.endswith(DOMAIN) for node_id in g.nodes))

    def test_a_clean_domain_has_no_attack_path(self):
        for size in ("small", "medium", "large"):
            self.assertEqual(exposed(size, misconfigs=0), 0, size)

    def test_disabled_decoy_is_present_but_harmless(self):
        g = generate("small", 1, misconfigs=0)
        decoy = g.nodes[f"OLD-ADMIN@{DOMAIN}"]
        self.assertFalse(decoy.enabled)
        self.assertTrue(g.out_edges(decoy.id))

    def test_default_domains_contain_attack_paths_from_owned_accounts(self):
        for size in ("small", "medium", "large"):
            g = generate(size, 1)
            result = analyze(g)
            self.assertTrue(g.owned(), size)
            self.assertTrue(result.exposed, size)
            self.assertTrue(result.owned_paths, size)

    def test_each_extra_misconfiguration_never_reduces_exposure(self):
        counts = [exposed("medium", 4, k) for k in range(MAX_MISCONFIGS + 1)]
        self.assertEqual(counts, sorted(counts))
        self.assertEqual(counts[0], 0)
        self.assertGreater(counts[1], 0)

    def test_fix_plan_always_closes_every_path(self):
        for size in ("small", "medium", "large"):
            plan = analyze(generate(size, 2)).fix_plan
            self.assertTrue(plan, size)
            self.assertEqual(plan[-1].exposed_after, 0, size)
            self.assertLessEqual(len(plan), MAX_MISCONFIGS * 2, size)  # a handful of changes, not hundreds

    def test_invalid_arguments_are_rejected(self):
        with self.assertRaises(ValueError):
            generate("huge", 1)
        with self.assertRaises(ValueError):
            generate("small", 1, misconfigs=-1)
        with self.assertRaises(ValueError):
            generate("small", 1, misconfigs=MAX_MISCONFIGS + 1)


if __name__ == "__main__":
    unittest.main()
