import asyncio
import json
import logging
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_ROOT = os.path.join(REPO_ROOT, "src")
if SRC_ROOT not in sys.path:
    sys.path.insert(0, SRC_ROOT)

from agent_backends.claude_backend import ClaudeBackend
from claude_path_guard import denied_reason
from data_types import IterationResult
from data_types import VulnAnalysisTask
from ql_agent import QLAgentIterative
from query_subagents_evaluation import (
    EvaluationCalculator,
    EvaluationResult,
    ParallelQueryExecutor,
    QueryResult,
)


SECRET_METHOD = (
    "module/src/main/java/example/HiddenTarget.java:HiddenTarget:secretGroundTruthMethod"
)
SECRET_FILE = "module/src/main/java/example/HiddenTarget.java"


def evaluation_result(*, recall_method=False, tp_methods=0, results=0):
    return EvaluationResult(
        recall_method=recall_method,
        num_tp_methods=tp_methods,
        total_fixed_methods=1,
        num_results=results,
        num_paths=results,
        fixed_methods=[SECRET_METHOD],
        hit_methods=[],
        missed_methods=[SECRET_METHOD],
        recall_file=False,
        num_tp_files=0,
        total_fixed_files=1,
        fixed_files=[SECRET_FILE],
        hit_files=[],
        missed_files=[SECRET_FILE],
        full_result={"fixed_methods": [SECRET_METHOD]},
    )


class GroundTruthIsolationTests(unittest.TestCase):
    def test_failed_fixed_execution_cannot_pass(self):
        agent = object.__new__(QLAgentIterative)
        agent.logger = logging.getLogger("test")
        candidate = IterationResult(
            iteration_number=1, compilation_successful=True, vuln_tp_methods=1,
            fixed_recall_method=False, success=False,
        )
        self.assertFalse(agent._is_iteration_successful(candidate))
        candidate.success = True
        self.assertTrue(agent._is_iteration_successful(candidate))

    def test_only_current_cve_directory_is_exposed(self):
        with tempfile.TemporaryDirectory() as working_dir:
            cves_root = os.path.join(working_dir, "cves")
            cve_dir = os.path.join(cves_root, "CVE-TEST")
            vulnerable_db = os.path.join(cve_dir, "CVE-TEST-vul")
            fixed_db = os.path.join(cve_dir, "CVE-TEST-fix")
            os.makedirs(vulnerable_db)
            os.makedirs(fixed_db)

            task = VulnAnalysisTask(
                vuln_db_path=vulnerable_db,
                fixed_db_path=fixed_db,
                fix_commit_diff="",
                cve_id="CVE-TEST",
            )
            agent = object.__new__(QLAgentIterative)
            agent.working_dir = working_dir
            agent.logger = logging.getLogger("test")

            with patch("ql_agent.CVES_PATH", cves_root):
                exposed = agent._resolve_agent_cve_workspace(task)

            self.assertEqual(exposed, os.path.realpath(cve_dir))
            self.assertNotEqual(exposed, os.path.realpath(cves_root))

    def test_evaluation_json_is_written_only_to_private_directory(self):
        class FakeQueryEvaluator:
            def __init__(self, final_output_json_path, **kwargs):
                self.final_output_json_path = final_output_json_path
                self.fixed_locations = {
                    "files": {SECRET_FILE},
                    "methods": {SECRET_METHOD},
                }

            def evaluate_sarif_result(self, sarif_path, query_path, database_path):
                with open(self.final_output_json_path, "w") as output_file:
                    output_file.write('{"private": true}')
                return {
                    "recall_method": False,
                    "recall_file": False,
                    "num_tp_results_method": 0,
                    "num_tp_results_file": 0,
                    "num_results": 0,
                    "num_paths": 0,
                    "fixed_methods": [SECRET_METHOD],
                    "fixed_files": [SECRET_FILE],
                }

            def _iter_code_flows(self, sarif_data):
                return []

        with tempfile.TemporaryDirectory() as public_dir, tempfile.TemporaryDirectory() as private_dir:
            sarif_path = os.path.join(public_dir, "candidate.sarif")
            with open(sarif_path, "w") as sarif_file:
                sarif_file.write('{"runs": []}')

            with patch("src.evaluation.QueryEvaluator", FakeQueryEvaluator):
                EvaluationCalculator(
                    "CVE-TEST", logging.getLogger("test"), private_dir
                ).evaluate_sarif_result(sarif_path, "database")

            self.assertFalse(os.path.exists(os.path.join(public_dir, "candidate_eval.json")))
            self.assertTrue(os.path.exists(os.path.join(private_dir, "candidate_eval.json")))

    def test_public_execution_summary_contains_no_target_identity(self):
        executor = ParallelQueryExecutor("CVE-TEST", logging.getLogger("test"))
        vulnerable = QueryResult(
            "query.ql", "vul-db", "vulnerable", "v.bqrs", "v.csv", "v.sarif", True,
            num_results=1,
        )
        fixed = QueryResult(
            "query.ql", "fix-db", "fixed", "f.bqrs", "f.csv", "f.sarif", True,
            num_results=0,
        )

        summary = executor._generate_evaluation_summary(
            vulnerable,
            fixed,
            evaluation_result(results=1),
            evaluation_result(),
            1,
        )

        self.assertIn("Hidden evaluator verdict: FAIL", summary)
        self.assertNotIn("HiddenTarget", summary)
        self.assertNotIn("secretGroundTruthMethod", summary)
        self.assertNotIn("Missed target", summary)
        self.assertNotIn("Coverage", summary)

    def test_refinement_feedback_contains_no_target_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            query_path = os.path.join(directory, "query.ql")
            with open(query_path, "w") as query_file:
                query_file.write("import java\n")

            iteration = IterationResult(
                iteration_number=1,
                query_path=query_path,
                compilation_summary="COMPILATION SUCCESS: Query syntax is valid",
                execution_summary=(
                    "Results: Vulnerable=1, Fixed=0\nHidden evaluator verdict: FAIL"
                ),
                compilation_successful=True,
                vuln_num_results=1,
                fixed_num_results=0,
                vuln_tp_methods=0,
                fixed_recall_method=False,
                vuln_eval_result=evaluation_result(results=1),
                fixed_eval_result=evaluation_result(),
            )

            agent = object.__new__(QLAgentIterative)
            agent.logger = logging.getLogger("test")
            feedback = agent._generate_feedback(iteration, task=None)

        self.assertIn("hidden evaluator rejected", feedback)
        self.assertNotIn("HiddenTarget", feedback)
        self.assertNotIn("secretGroundTruthMethod", feedback)
        self.assertNotIn("Missed target", feedback)
        self.assertNotIn("Method Recall", feedback)

    def test_claude_backend_excludes_unsafe_codeql_and_shell_tools(self):
        backend = ClaudeBackend("sonnet-4", logging.getLogger("test"))
        allowed, disallowed = backend._get_tool_flags()

        self.assertTrue(backend.isolates_workspace_reads)
        self.assertNotIn("codeql_open_file", allowed)
        self.assertNotIn("codeql_set_workspace", allowed)
        self.assertIn("codeql_diagnostics", allowed)
        self.assertIn("codeql_open_file", disallowed)
        self.assertIn("codeql_set_workspace", disallowed)
        self.assertIn("Bash", disallowed)

    def test_claude_backend_uses_implicit_scoped_permissions_without_add_dir(self):
        class FakeStdin:
            def __init__(self):
                self.data = b""

            def write(self, data):
                self.data += data

            def close(self):
                pass

        class FakeProcess:
            def __init__(self):
                self.stdin = FakeStdin()
                self.returncode = 0
                self.stdout = asyncio.StreamReader()
                self.stdout.feed_data(b'{"type":"result","result":"ok"}')
                self.stdout.feed_eof()
                self.stderr = asyncio.StreamReader()
                self.stderr.feed_eof()

            async def wait(self):
                return self.returncode

        backend = ClaudeBackend("sonnet-4", logging.getLogger("test"))
        backend._cve_workspace_path = "/safe/cves/CVE-TEST"
        fake_process = FakeProcess()

        with tempfile.TemporaryDirectory() as results_dir, patch(
            "agent_backends.claude_backend.asyncio.create_subprocess_exec", return_value=fake_process
        ) as create_process:
            result = asyncio.run(
                backend.execute_prompt(
                    "inspect the implementation",
                    {},
                    results_dir,
                    "phase1",
                )
            )
            self.assertEqual(result["returncode"], 0)
            self.assertEqual(json.loads(result["stdout"])[0]["type"], "result")
            self.assertTrue(Path(results_dir, "phase1_events.jsonl").is_file())

        command = create_process.call_args.args
        self.assertEqual(command[command.index("--output-format") + 1], "stream-json")
        self.assertNotIn("--restricted", command)
        self.assertNotIn("--add-dir", command)
        self.assertEqual(command[command.index("--permission-mode") + 1], "dontAsk")
        allowed = command[command.index("--allowedTools") + 1]
        self.assertIn("Read(//safe/cves/CVE-TEST/**)", allowed)
        self.assertIn(f"Read(/{results_dir}/**)", allowed)
        self.assertIn(f"Edit(/{results_dir}/**)", allowed)
        self.assertNotIn("Edit(//safe/cves/CVE-TEST/**)", allowed)
        self.assertNotIn("/root/qlcoder-baseline", command)
        disallowed = command[command.index("--disallowedTools") + 1]
        self.assertIn("Bash", disallowed)
        self.assertNotIn(b"/safe/cves/CVE-TEST", fake_process.stdin.data)

    def test_path_guard_allows_only_results_and_current_cve(self):
        results = "/safe/results"
        cve = "/safe/cves/CVE-TEST"

        self.assertIsNone(denied_reason(
            {"tool_name": "Read", "tool_input": {"file_path": f"{cve}/repo/Main.java"}},
            results,
            cve,
        ))
        self.assertIsNone(denied_reason(
            {"tool_name": "Write", "tool_input": {"file_path": f"{results}/query.ql"}},
            results,
            cve,
        ))
        self.assertIsNotNone(denied_reason(
            {"tool_name": "Read", "tool_input": {"file_path": "/safe/data/fix_info.csv"}},
            results,
            cve,
        ))
        self.assertIsNotNone(denied_reason(
            {"tool_name": "Glob", "tool_input": {"pattern": "/safe/data/**"}},
            results,
            cve,
        ))
        self.assertIsNotNone(denied_reason(
            {"tool_name": "Glob", "tool_input": {"pattern": "../../data/**"}},
            results,
            cve,
        ))
        self.assertIsNotNone(denied_reason(
            {"tool_name": "Write", "tool_input": {"file_path": f"{cve}/repo/Main.java"}},
            results,
            cve,
        ))
        self.assertIsNotNone(denied_reason(
            {"tool_name": "Bash", "tool_input": {"command": "cat /safe/data/fix_info.csv"}},
            results,
            cve,
        ))
        self.assertIsNotNone(denied_reason(
            {
                "tool_name": "mcp__codeql__codeql_format",
                "tool_input": {"file_uri": f"file://{cve}/repo/Main.java"},
            },
            results,
            cve,
        ))


if __name__ == "__main__":
    unittest.main()
