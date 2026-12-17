"""Offline Action checks. Run python3 -IBS tests/test_summary.py."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import check
import run


class Summary(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.workspace = root / "work"
        self.workspace.mkdir()
        self.runner = root / "runner"
        self.runner.mkdir()
        self.path = root / "summary"
        self.output = root / "outputs"
        fields = dict(GITHUB_ACTIONS="true", GITHUB_WORKSPACE=str(self.workspace),
                      RUNNER_TEMP=str(self.runner), GITHUB_EVENT_NAME="push",
                      GITHUB_STEP_SUMMARY=str(self.path), GITHUB_OUTPUT=str(self.output),
                      GITHUB_REPOSITORY="testing/scans", GITHUB_RUN_ID="11",
                      GITHUB_RUN_ATTEMPT="1")
        for cm in (patch.dict(os.environ, fields, clear=True),
                   contextlib.chdir(self.workspace),
                   patch("socket.socket", side_effect=AssertionError("Unexpected socket"))):
            cm.__enter__()
            self.addCleanup(cm.__exit__, None, None, None)

    def evaluate(self, blocked=False, **env):
        result = check.example(blocked)
        self.path.write_text("Earlier step\n", encoding="utf-8")
        self.output.write_text("", encoding="utf-8")

        def read_inputs(*_):
            self.assertNotIn("OPENAUDIT_LICENSE_KEY", os.environ)
            self.assertNotIn("POLAR_LICENSE_KEY", os.environ)
            return result

        log = io.StringIO()
        with patch.dict(os.environ, env), patch("oa_cra.public_snapshot.hosted_scan", side_effect=read_inputs), \
                contextlib.redirect_stdout(log):
            run.scan()
        values = dict(line.split("=", 1) for line in self.output.read_text().splitlines())
        self.assertEqual(values["gate"], "fail" if blocked else "pass")
        self.assertEqual(int(values["blocking"]), result.blocked())
        self.assertEqual(Path(values["sarif"]).read_bytes(), result.sarif())
        summary = self.path.read_text(encoding="utf-8")
        self.assertTrue(summary.startswith("Earlier step\n" + result.markdown(licensed=True)))
        for text in (summary, self.output.read_text(), Path(values["sarif"]).read_text(),
                     (self.runner / values["result_dir"] / "section.json").read_text(), log.getvalue()):
            self.assertNotIn("synthetic-value", text)
            self.assertNotIn("PRIVATE_EXAMPLE", text)
        return values, summary

    def test_free_success_and_block(self):
        for blocked in (False, True):
            values, summary = self.evaluate(blocked)
            self.assertEqual(values["suppress"], "false")
            self.assertEqual(summary.splitlines()[-1], run.OFFER)
            self.assertEqual(summary.count("PROCUREMENT.md"), 1)
            self.assertNotIn("POLAR_LICENSE_KEY", summary)
            self.assertNotIn("/mo", summary)
            self.assertNotIn("?", run.OFFER)
            self.assertNotIn("\n", run.OFFER)
            self.assertIn("github.com/jmbailey-bio/openaudit-cra/blob/main/PROCUREMENT.md", run.OFFER)

    def test_suppress_without_mutating_findings(self):
        for blocked in (False, True):
            normal, full = self.evaluate(blocked)
            for flags in (
                {"OPENAUDIT_QUIET": "true"},
                {"OA_QUIET": "true"},
                {"OPENAUDIT_QUIET": " TRUE ", "OA_QUIET": "false"},
                {"OA_QUIET": "true", "OPENAUDIT_QUIET": "false"},
                {"OA_PAID_CONTEXT": "true"},
                {"OPENAUDIT_LICENSE_KEY": "synthetic-value"},
                {"POLAR_LICENSE_KEY": "synthetic-value"},
                {"OPENAUDIT_LICENSE_KEY": "synthetic-value", "POLAR_LICENSE_KEY": "synthetic-value"},
            ):
                with self.subTest(flags=tuple(flags), blocked=blocked):
                    values, summary = self.evaluate(blocked, **flags)
                    self.assertEqual(values["suppress"], "true")
                    self.assertEqual(summary, full.removesuffix("\n" + run.OFFER + "\n"))
                    for key in ("grade", "findings", "blocking", "gate", "eligible"):
                        self.assertEqual(values[key], normal[key])

    def test_empty_keys_and_false_are_free(self):
        settings = {"OPENAUDIT_LICENSE_KEY": "", "POLAR_LICENSE_KEY": "",
                    "OA_QUIET": "false", "OPENAUDIT_QUIET": "false"}
        _, summary = self.evaluate(**settings)
        self.assertEqual(summary.count(run.OFFER), 1)

    def test_no_summary_requested(self):
        del os.environ["GITHUB_STEP_SUMMARY"]
        run.append_summary("Findings", False)
        self.assertFalse(self.path.exists())

    def test_no_room_for_offer(self):
        self.path.write_bytes(b" " * ((1 << 20) - 3))
        run.append_summary("Ok", False)
        data = self.path.read_bytes()
        self.assertEqual(len(data), 1 << 20)
        self.assertTrue(data.endswith(b"Ok\n"))

    def test_unavailable_summary(self):
        self.path.mkdir()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            run.append_summary("Findings", False)
        self.assertIn("::warning::", out.getvalue())
        self.assertNotIn(str(self.path), out.getvalue())

    def test_no_link_writes(self):
        self.output.write_bytes(b"before")
        self.path.symlink_to(self.output)
        with contextlib.redirect_stdout(io.StringIO()):
            run.append_summary("Findings", False)
        self.assertEqual(self.output.read_bytes(), b"before")

    def test_incomplete(self):
        with patch.object(sys, "argv", ["run.py", "scan"]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run.main(), 2)
        self.assertFalse(self.path.exists())
        self.assertFalse(self.output.exists())

    def test_inventory_is_local_and_quiet_works(self):
        name = "inventory.json"
        sample = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "components": [{"name": "example", "type": "library", "version": "1"}]}
        (self.workspace / name).write_text(json.dumps(sample))
        for flag in ("false", "true"):
            self.path.write_text("")
            self.output.write_text("")
            with patch.dict(os.environ, OA_SBOM_FILE=name, OA_QUIET=flag):
                run.scan()
            result = dict(line.split("=", 1) for line in self.output.read_text().splitlines())
            self.assertEqual(result["gate"], "fail")
            self.assertEqual(result["eligible"], "false")
            text = self.path.read_text()
            self.assertIn("Inventory gap profile", text)
            self.assertEqual(text.count(run.OFFER), int(flag == "false"))


if __name__ == "__main__":
    unittest.main()
