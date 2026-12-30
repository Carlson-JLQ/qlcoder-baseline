import json
from pathlib import Path
import tempfile
import unittest

from scripts.run_cves import finalize_task, run_with_batch_lock
from src.run_capture import read_events, record, summarize, write_summary


class CaptureTests(unittest.TestCase):
    def test_verify_then_interrupt_retains_query_and_recovers_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            capture = root / "capture"
            capture.mkdir()
            results = root / "results"
            results.mkdir()
            task = {"cve_id": "CVE-TEST", "run_id": "run1", "wall_timeout_sec": None}
            waiting = {"cve_id": "CVE-NEXT", "run_id": "run2", "wall_timeout_sec": None}
            write_summary(root / "batch_manifest.json", [task, waiting])
            events = capture / "run1.jsonl"
            query = results / "CVE-TEST-query-iter-1.ql"
            query.write_text("select 1", encoding="utf-8")
            record(events, "batch_launch")
            record(events, "start", results_dir=str(results))
            record(events, "phase_started", name="phase3")
            record(events, "iteration_started", iteration=1)
            record(events, "compilation", iteration=1, query_path=str(query), success=True)
            record(events, "validation", iteration=1, query_path=str(query), verified=True)

            for _ in range(2):
                self.assertEqual(run_with_batch_lock(root), 0)
            rows = [json.loads(line) for line in
                    (root / "baseline_summary.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual([row["final_status"] for row in rows], ["verified", "not_started"])
            self.assertEqual(rows[0]["process_status"], "interrupted")
            self.assertEqual(rows[0]["final_ql_path"], str(query))
            self.assertFalse(rows[0]["timing"]["total_wall_time_complete"])
            self.assertFalse(rows[0]["phase_outcomes"]["phase3"]["duration_complete"])
            self.assertGreaterEqual(rows[0]["timing"]["first_verified_wall_time_sec"], 0)
            manifest = json.loads(Path(rows[0]["artifact_manifest"]).read_text(encoding="utf-8"))
            self.assertTrue(Path(manifest["reports"]["iterative_metadata.json"]["path"]).is_file())

    def test_unverified_run_keeps_complete_calls_and_last_compilable_query(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            capture = root / "capture" / "run1.jsonl"
            capture.parent.mkdir()
            record(capture, "batch_launch")
            record(capture, "start", model="deepseek-v4.1-flash-261214-ark")
            record(capture, "session", name="phase3_iter_1", agent_turns=2, duration_api_ms=500,
                   raw_usage={"input_tokens": 100, "output_tokens": 20})
            record(capture, "iteration_started", iteration=1)
            record(capture, "compilation", iteration=1, query_path="candidate.ql", success=True)
            record(capture, "iteration", iteration=1, verified=False)
            record(capture, "finish", final_status="unverified", stop_reason="max_iteration_reached")
            record(capture, "batch_end", status="failed", duration_seconds=3, exit_code=1, reason="")
            row = finalize_task(root, {"cve_id": "CVE-TEST", "run_id": "run1", "wall_timeout_sec": None})
        self.assertEqual(row["final_status"], "unverified")
        self.assertIsNone(row["final_ql_path"])
        self.assertEqual(row["last_compilable_ql_path"], "candidate.ql")
        self.assertEqual(row["usage"]["total"]["known_total_tokens"], 120)
        self.assertEqual(row["measurement_coverage"]["cost_cny"], "complete")

    def test_timeout_recovers_completed_cli_result_without_inventing_request_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            events = root / "events.jsonl"
            trace = root / "phase1_output.txt"
            model = "deepseek-v4.1-flash-261214-ark"
            record(events, "start", model=model)
            record(events, "session_started", name="phase1", output_path=str(trace))
            trace.write_text(json.dumps([{
                "type": "result",
                "duration_api_ms": 500,
                "modelUsage": {model: {}},
                "num_turns": 2,
                "usage": {"input_tokens": 100, "cache_read_input_tokens": 200,
                          "cache_creation_input_tokens": 10, "output_tokens": 20},
            }]), encoding="utf-8")
            with events.open("a", encoding="utf-8") as stream:
                stream.write('{"event":')
            row = summarize(read_events(events), cve_id="CVE-TEST", run_id="test",
                            wall_time=1, process_status="timeout", exit_code=-15)
        self.assertEqual(row["final_status"], "timeout")
        total = row["usage"]["total"]
        self.assertEqual(total["llm_calls"], 2)
        self.assertEqual(total["known_reasoning_tokens"], 0)
        self.assertEqual(total["known_input_tokens"], 310)
        self.assertEqual(total["known_total_tokens"], 330)
        self.assertAlmostEqual(total["cost_cny"], 0.000388)
        self.assertEqual(row["timing"]["llm_time_sec"], 0.5)
        self.assertEqual(row["usage"]["by_phase"]["phase1"], total)

    def test_preflight_crash_preserves_requested_configuration(self):
        config = {"event": "startup", "model": "test-model", "dataset_source": "existing"}
        row = summarize([config], cve_id="CVE-TEST", run_id="test",
                        wall_time=1, process_status="failed", exit_code=1)
        self.assertEqual(row["final_status"], "crash")
        self.assertEqual(row["dataset_source"], "existing")
        self.assertEqual(row["usage"]["total"]["cost_cny"], 0.0)

    def test_partial_jsonl_deduplicates_assistant_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "trace.jsonl"
            trace.write_text("\n".join(
                json.dumps({"type": "assistant", "message": {"id": msg_id}})
                for msg_id in ("msg_1", "msg_1", "msg_2")
            ) + '\n{"type":"assistant"', encoding="utf-8")
            events = [
                {"event": "session_started", "name": "phase3_iter_1",
                 "stream_path": str(trace), "output_path": str(trace.with_suffix(".txt"))},
                {"event": "iteration_started", "iteration": 1},
            ]
            row = summarize(events, cve_id="CVE-TEST", run_id="test",
                            wall_time=5, process_status="timeout", exit_code=-15)
        self.assertEqual(row["rule_iterations"], 1)
        self.assertEqual(row["usage"]["by_phase"]["phase3"]["llm_calls"], 2)
        self.assertEqual(row["usage"]["total"]["known_total_tokens"], 0)
        self.assertEqual(row["capture_diagnostics"]["incomplete_sessions"], [
            {"name": "phase3_iter_1", "llm_calls_fallback": 2,
             "usage_missing": True, "cost_incomplete": False},
        ])
