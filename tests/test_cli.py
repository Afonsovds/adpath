import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from adpath.cli import main

ROOT = Path(__file__).resolve().parent.parent


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def domain(self, *extra, name="domain.json"):
        path = self.dir / name
        code, _, _ = run_cli("generate", "-o", str(path), "--size", "small", "--seed", "1", *extra)
        self.assertEqual(code, 0)
        return str(path)

    def test_generate_writes_a_loadable_file_and_says_what_it_made(self):
        path = self.dir / "out" / "d.json"
        code, out, _ = run_cli("generate", "-o", str(path), "--size", "small", "--seed", "3")
        self.assertEqual(code, 0)
        self.assertIn("CORP.LOCAL", out)
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["meta"]["seed"], 3)

    def test_analyze_prints_a_report(self):
        code, out, _ = run_cli("analyze", self.domain())
        self.assertEqual(code, 0)
        self.assertIn("Fix plan", out)

    def test_analyze_json_to_file(self):
        target = self.dir / "report.json"
        code, _, _ = run_cli("analyze", self.domain(), "-f", "json", "-o", str(target))
        self.assertEqual(code, 0)
        self.assertGreater(json.loads(target.read_text(encoding="utf-8"))["summary"]["exposed"], 0)

    def test_fail_on_exposed_follows_the_domain_state(self):
        self.assertEqual(run_cli("analyze", self.domain(), "--fail-on-exposed")[0], 1)
        clean = self.domain("--misconfigs", "0", name="clean.json")
        self.assertEqual(run_cli("analyze", clean, "--fail-on-exposed")[0], 0)

    def test_paths_default_to_owned_accounts(self):
        code, out, _ = run_cli("paths", self.domain())
        self.assertEqual(code, 0)
        self.assertIn("--[", out)

    def test_paths_from_a_named_account_accepts_short_names(self):
        path = self.domain()
        owned = json.loads(Path(path).read_text(encoding="utf-8"))
        name = next(n["id"] for n in owned["nodes"] if n["owned"]).split("@")[0]
        code, out, _ = run_cli("paths", path, "--from", name.lower())
        self.assertEqual(code, 0)
        self.assertIn(name, out)

    def test_paths_reports_when_there_is_no_route(self):
        code, out, _ = run_cli("paths", self.domain(), "--from", "svc-backup")
        self.assertEqual(code, 0)
        self.assertIn("No attack path", out)

    def test_unknown_account_exits_two(self):
        code, _, err = run_cli("paths", self.domain(), "--from", "nobody")
        self.assertEqual(code, 2)
        self.assertIn("no node named", err)

    def test_paths_without_owned_accounts_asks_for_a_start(self):
        code, _, err = run_cli("paths", self.domain("--misconfigs", "0"))
        self.assertEqual(code, 2)
        self.assertIn("--from", err)

    def test_missing_and_invalid_files_exit_two(self):
        self.assertEqual(run_cli("analyze", str(self.dir / "nope.json"))[0], 2)
        bad = self.dir / "bad.json"
        bad.write_text("{", encoding="utf-8")
        self.assertEqual(run_cli("analyze", str(bad))[0], 2)

    def test_edges_lists_every_edge_type(self):
        code, out, _ = run_cli("edges")
        self.assertEqual(code, 0)
        for name in ("MemberOf", "GenericAll", "HasSession", "DCSync"):
            self.assertIn(name, out)

    def test_edges_explains_one_type_in_detail(self):
        code, out, _ = run_cli("edges", "genericall")
        self.assertEqual(code, 0)
        self.assertIn("T1098", out)
        self.assertIn("Detect", out)

    def test_unknown_edge_type_exits_two(self):
        self.assertEqual(run_cli("edges", "Befriends")[0], 2)


class PipeTests(unittest.TestCase):
    def test_closed_stdout_pipe_does_not_print_a_traceback(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        proc = subprocess.Popen([sys.executable, "-m", "adpath", "edges"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True)
        proc.stdout.close()
        stderr = proc.stderr.read()
        proc.wait()
        proc.stderr.close()
        self.assertNotIn("Traceback", stderr)


if __name__ == "__main__":
    unittest.main()
