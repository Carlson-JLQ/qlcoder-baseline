"""Incremental, controller-side measurements for a single CVE run."""

import hashlib
import json
import os
import re
import shutil
import time
from pathlib import Path

try:
    from .pricing import compute_cost, get_pricing
except ImportError:
    from pricing import compute_cost, get_pricing


def record(path, event, **fields):
    line = json.dumps({
        "event": event, "monotonic_sec": time.monotonic(),
        "timestamp_sec": time.time(), **fields,
    }, ensure_ascii=False).encode("utf-8")
    with Path(path).open("a+b") as stream:
        stream.seek(0, os.SEEK_END)
        if stream.tell():
            stream.seek(-1, os.SEEK_END)
            if stream.read(1) != b"\n":
                line = b"\n" + line
        stream.write(line + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def read_events(path):
    if not Path(path).is_file():
        return []
    events = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            item = json.loads(line)
            if isinstance(item, dict) and "event" in item:
                events.append(item)
        except json.JSONDecodeError:
            # A killed child may leave an incomplete final record.
            continue
    return events


def parse_cli_trace(content):
    """Read a legacy JSON trace or the complete events in a JSONL stream."""
    if content.lstrip().startswith("["):
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            # Legacy Claude output can be cut off before the closing bracket.
            data = []
            decoder = json.JSONDecoder()
            offset = content.index("[") + 1
            while offset < len(content):
                while offset < len(content) and content[offset] in " \t\r\n,":
                    offset += 1
                try:
                    item, offset = decoder.raw_decode(content, offset)
                except json.JSONDecodeError:
                    break
                data.append(item)
        return [item for item in data if isinstance(item, dict)]

    try:
        item = json.loads(content)
    except json.JSONDecodeError:
        pass
    else:
        return [item] if isinstance(item, dict) else []
    events = []
    for line in content.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            events.append(item)
    return events


def count_assistant_messages(events):
    return len({
        message["id"] for event in events if event.get("type") == "assistant"
        if (message := event.get("message") or {}).get("id")
    })


def recover_finished_sessions(events):
    """Recover terminal stats or count observed responses for interrupted sessions."""
    sessions = {e["name"]: dict(e) for e in events if e["event"] == "session"}
    for event in (e for e in events if e["event"] == "session_started"):
        session = sessions.get(event["name"], {})
        if "parsing_errors" not in session:
            metrics_path = Path(event["output_path"]).with_name(f'{event["name"]}_metrics.json')
            try:
                metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
                session["parsing_errors"] = metrics.get("api_usage", {}).get("parsing_errors", [])
            except (OSError, ValueError):
                pass
        if session.get("agent_turns") is not None and session.get("raw_usage") is not None:
            sessions[event["name"]] = session
            continue
        trace = []
        for path in (event.get("stream_path"), event.get("output_path")):
            if not path:
                continue
            try:
                trace = parse_cli_trace(Path(path).read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            if trace:
                break
        terminal = next((e for e in reversed(trace) if e.get("type") == "result"), None)
        if terminal is None:
            sessions[event["name"]] = {
                **session, "name": event["name"], "llm_calls_fallback": count_assistant_messages(trace),
                "usage_incomplete": True,
            }
            continue
        models = terminal.get("modelUsage") or {}
        model = next(iter(models), None) if len(models) == 1 else None
        usage = terminal.get("usage")
        reasoning = (usage or {}).get("output_tokens_details") or {}
        sessions[event["name"]] = {
            **session, "name": event["name"], "raw_usage": usage,
            "raw_model_usage": models,
            "actual_model": (models[model].get("canonicalModel") or model) if model else None,
            "agent_turns": terminal.get("num_turns"),
            "llm_calls_fallback": count_assistant_messages(trace)
            if terminal.get("num_turns") is None else None,
            "duration_api_ms": terminal.get("duration_api_ms"),
            "reasoning_tokens": reasoning.get("thinking_tokens"),
            "cli_reported_cost_usd": terminal.get("total_cost_usd"),
            "recovered_from_trace": True,
        }
    return list(sessions.values())


def phase_usage(sessions, requested_model):
    totals = dict(llm_calls=0, known_input_tokens=0, known_cached_tokens=0,
                  known_output_tokens=0, known_reasoning_tokens=0,
                  known_total_tokens=0, cost_cny=0.0)
    for session in sessions:
        turns = session.get("agent_turns")
        totals["llm_calls"] += turns if turns is not None else session.get("llm_calls_fallback", 0)
        raw = session.get("raw_usage")
        if raw is None:
            continue
        uncached, read, written, output = (raw.get(key, 0) or 0 for key in (
            "input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens", "output_tokens"
        ))
        totals["known_input_tokens"] += uncached + read + written
        totals["known_cached_tokens"] += read
        totals["known_output_tokens"] += output
        totals["known_reasoning_tokens"] += session.get("reasoning_tokens") or 0
        totals["known_total_tokens"] += uncached + read + written + output
        cost = (compute_cost(session.get("actual_model") or requested_model, uncached, read, written, output)
                if len(session.get("raw_model_usage") or {}) <= 1 else None)
        totals["cost_cny"] += cost or 0.0
        if cost is None:
            session["cost_incomplete"] = True
    return totals


def write_summary(path, summary):
    write_text(path, json.dumps(summary, ensure_ascii=False, indent=2) + "\n")


def write_text(path, content):
    path = Path(path)
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def phase_outcomes(events, stop_monotonic):
    outcomes = {}
    for event in events:
        if event["event"] == "phase_started":
            outcomes[event["name"]] = {
                "state": "incomplete",
                "duration_seconds": (
                    max(0, stop_monotonic - event["monotonic_sec"])
                    if stop_monotonic is not None and "monotonic_sec" in event else None
                ),
                "duration_complete": False,
            }
        elif event["event"] == "phase":
            outcomes[event["name"]] = {
                **{k: v for k, v in event.items() if k not in {"name", "event"}},
                "state": "skipped" if event.get("skipped") else (
                    "failed" if event.get("success") is False else "completed"
                ),
                "duration_complete": True,
            }
    return {
        phase: outcomes.get(phase, {"state": "not_started", "duration_seconds": None})
        for phase in ("phase1", "phase2", "phase3")
    }


def coverage(sessions, counts):
    if not sessions:
        return "not_applicable"
    if counts == len(sessions):
        return "complete"
    return "partial" if counts else "missing"


def summarize(events, *, cve_id, run_id, wall_time, exit_code=None, process_status=None,
              log_path=None, stop_monotonic=None, wall_time_complete=True):
    launch = next((e for e in events if e["event"] == "batch_launch"), {})
    startup = next((e for e in events if e["event"] == "startup"), {})
    workspace = next((e for e in events if e["event"] == "workspace"), {})
    start = {**startup, **workspace, **next((e for e in events if e["event"] == "start"), {})}
    finish = next((e for e in reversed(events) if e["event"] == "finish"), {})
    phases = phase_outcomes(events, stop_monotonic)
    sessions = recover_finished_sessions(events)
    iterations = [e for e in events if e["event"] == "iteration"]
    started = [e for e in events if e["event"] == "iteration_started"]
    compiled = [e for e in events if e["event"] == "compilation" and e["success"]]
    latest_compilable = compiled[-1] if compiled else {}
    verified = next((e for e in events if e["event"] in {"validation", "iteration"}
                     and e.get("verified")), {})
    verified_iter = finish.get("verified_iter") or verified.get("iteration")
    final_compilation = next((e for e in compiled if e["iteration"] == verified_iter), {})
    phase_names = ("phase1", "phase2", "phase3")
    by_phase = {
        phase: phase_usage([e for e in sessions if e["name"].split("_", 1)[0] == phase],
                           start.get("model"))
        for phase in phase_names
    }
    total = {key: sum(phase[key] for phase in by_phase.values()) for key in by_phase["phase1"]}
    api_times = [e["duration_api_ms"] / 1000 for e in sessions if e.get("duration_api_ms") is not None]
    status = finish.get("final_status", "crash")
    reason = finish.get("stop_reason", "controller_exited_without_final_record")
    if verified_iter is not None:
        status, reason = "verified", "passed_both_dbs"
    elif process_status == "not_started":
        status, reason = "not_started", "batch_stopped_before_launch"
    elif process_status in {"timeout", "interrupted", "terminated"} and not finish:
        status = "interrupted" if process_status == "terminated" else process_status
        reason = f"batch_{process_status}"
    missing_usage = sum(e.get("raw_usage") is None for e in sessions)
    missing_cost = sum(e.get("raw_usage") is None or bool(e.get("cost_incomplete")) for e in sessions)
    fallback_sessions = sum(e.get("agent_turns") is None for e in sessions)
    call_coverage = coverage(sessions, len(sessions) - fallback_sessions)
    if fallback_sessions and any(e.get("llm_calls_fallback") for e in sessions):
        call_coverage = "partial"
    analysis_starts = {(e["name"], e.get("iteration")) for e in events
                       if e["event"] == "analysis_started"}
    analysis_timings = {(e["name"], e.get("iteration")): e["duration_seconds"] for e in events
                        if e["event"] == "analysis_timing"}
    verification_time = verified.get("monotonic_sec")
    launch_time = launch.get("monotonic_sec")
    return {
        **{k: v for k, v in start.items() if k != "event"},
        "schema_version": 2, "run_id": run_id, "cve_id": cve_id, "tool": "qlcoder",
        "final_status": status, "stop_reason": reason, "exit_code": exit_code,
        "process_status": process_status, "batch_log": log_path,
        "last_started_iteration": started[-1]["iteration"] if started else None,
        "phase_outcomes": phases,
        "iterations": iterations,
        "controller_errors": [e for e in events if e["event"] == "controller_error"],
        "agent_cli_versions": sorted({e["cli_version"] for e in sessions if e.get("cli_version")}),
        "actual_models": sorted({e["actual_model"] for e in sessions if e.get("actual_model")}),
        "model_price_table_cny_per_million": {
            model: get_pricing(model) for model in sorted({
                model for model in [start.get("model"), *(e.get("actual_model") for e in sessions)]
                if model and get_pricing(model) is not None
            })
        },
        "rule_iterations": len(started),
        "completed_iterations": len(iterations),
        "verified_iter": verified_iter if status == "verified" else None,
        "final_ql_path": (finish.get("final_ql_path") or verified.get("query_path"))
                         if status == "verified" else None,
        "final_ql_sha256": final_compilation.get("sha256") if status == "verified" else None,
        "last_compilable_ql_path": latest_compilable.get("query_path"),
        "timing": {
            "total_wall_time_sec": wall_time,
            "total_wall_time_complete": wall_time_complete,
            "by_phase_sec": {phase: phases.get(phase, {}).get("duration_seconds") for phase in phase_names},
            "llm_time_sec": sum(api_times) if api_times else None,
            "api_timed_sessions": len(api_times),
            "analysis_build_time_sec": sum(analysis_timings.values()),
            "analysis_build_time_complete": analysis_starts <= analysis_timings.keys(),
            "first_verified_wall_time_sec": (
                max(0, verification_time - launch_time)
                if verification_time is not None and launch_time is not None else None
            ),
        },
        "usage": {"by_phase": by_phase, "total": total},
        "measurement_coverage": {
            "llm_calls": call_coverage,
            "tokens": coverage(sessions, len(sessions) - missing_usage),
            "cost_cny": coverage(sessions, len(sessions) - missing_cost),
            "llm_time_sec": coverage(sessions, len(api_times)),
        },
        "capture_diagnostics": {
            "agent_sessions_started": sum(e["event"] == "session_started" for e in events),
            "sessions_recovered_from_trace": sum(bool(e.get("recovered_from_trace")) for e in sessions),
            "sessions_with_usage": sum(e.get("raw_usage") is not None for e in sessions),
            "incomplete_sessions": [
                {"name": e["name"], "llm_calls_fallback": e.get("llm_calls_fallback"),
                 "usage_missing": e.get("raw_usage") is None,
                 "cost_incomplete": bool(e.get("cost_incomplete"))}
                for e in sessions if e.get("agent_turns") is None or e.get("raw_usage") is None
                or e.get("cost_incomplete")
            ],
            "parsing_errors": {e["name"]: e["parsing_errors"] for e in sessions if e.get("parsing_errors")},
            "cli_reported_cost_usd": sum(e.get("cli_reported_cost_usd") or 0 for e in sessions),
        },
    }


def archive_tool_results(directory, workspace, trace_path):
    """Retain external Claude tool results referenced by this workspace's trace."""
    if not trace_path or not trace_path.is_file():
        return {}
    claude_home = Path(os.environ.get("CLAUDE_CONFIG_DIR", str(Path.home() / ".claude")))
    projects = claude_home.resolve() / "projects"
    project = projects / re.sub(r"[^a-zA-Z0-9-]", "-", str(workspace.resolve()))
    reference = re.compile(re.escape(str(project)) +
                           r"/([0-9a-f-]{36})/tool-results/([a-zA-Z0-9_-]+\.[a-zA-Z0-9]+)")
    sources = set()
    with trace_path.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            sources.update(match.group() for match in reference.finditer(line))
    archived = {}
    for source in sorted(sources):
        path = Path(source)
        destination = directory / "tool-results" / path.parent.parent.name / path.name
        archived[source] = str(destination) if destination.is_file() else None
        if not path.is_file() or path.resolve() != path:
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_suffix(".tmp")
        try:
            shutil.copyfile(path, temporary)
        except FileNotFoundError:
            continue
        os.replace(temporary, destination)
        archived[source] = str(destination)
    return archived


def archive_run(directory, row, events):
    """Index original artifacts and rebuild missing reports from observed evidence."""
    directory.mkdir(mode=0o700, exist_ok=True)
    results = Path(row["results_dir"]) if row.get("results_dir") else None
    private = Path(row["private_evaluation_dir"]) if row.get("private_evaluation_dir") else None
    artifacts = {}
    for name, root in (("results", results), ("private_evaluation", private)):
        artifacts[name] = sorted(
            str(path) for path in root.rglob("*") if path.is_file() and not path.is_symlink()
        ) if root else []

    candidates = {Path(e["query_path"]) for e in events if e["event"] == "candidate"}
    if results:
        candidates.update(results.glob("CVE-*-query-iter-*.ql"))
    artifacts["candidates"] = [
        {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        for path in sorted(candidates) if path.is_file()
    ]
    reports = {}
    for name in ("iterative_metadata.json", "token_usage_summary.txt"):
        original = results / name if results else None
        if original and original.is_file() and original.stat().st_size:
            if name.endswith(".json"):
                try:
                    json.loads(original.read_text(encoding="utf-8"))
                except (UnicodeError, ValueError):
                    original = None
            if original:
                reports[name] = {"path": str(original), "recovered": False}
                continue
        report = directory / name
        reports[name] = {"path": str(report), "recovered": True}
        if name.endswith(".json"):
            write_summary(report, row)
        else:
            write_text(report, json.dumps({
                "usage": row["usage"], "coverage": row["measurement_coverage"],
            }, ensure_ascii=False, indent=2) + "\n")

    sessions = {e["name"]: e for e in recover_finished_sessions(events)}
    session_artifacts = {}
    for event in (e for e in events if e["event"] == "session_started"):
        name = event["name"]
        output = Path(event["output_path"])
        stream = Path(event["stream_path"]) if event.get("stream_path") else None
        metrics = output.with_name(f"{name}_metrics.json")
        try:
            json.loads(metrics.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            metrics = directory / metrics.name
            write_summary(metrics, {**sessions[name], "recovered": True})
        recovered_output = None
        if (not output.is_file() or not output.stat().st_size) and stream and stream.is_file():
            trace = parse_cli_trace(stream.read_text(encoding="utf-8", errors="replace"))
            if trace:
                recovered_output = directory / output.name
                write_summary(recovered_output, trace)
        session_artifacts[name] = {
            "metrics": str(metrics),
            "output": str(recovered_output or output)
            if recovered_output or (output.is_file() and output.stat().st_size) else None,
            "output_recovered": recovered_output is not None,
            "events": str(stream) if stream and stream.is_file() else None,
            "external_tool_results": archive_tool_results(
                directory, output.parent, stream if stream and stream.is_file() else output
            ),
        }
    phase2 = row["phase_outcomes"]["phase2"]
    if phase2["state"] != "not_started":
        metrics = results / "phase2_metrics.json" if results else None
        if not metrics or not metrics.is_file():
            metrics = directory / "phase2_metrics.json"
            write_summary(metrics, {**phase2, "recovered": True})
        reports["phase2_metrics.json"] = {"path": str(metrics)}
    artifacts["reports"] = reports
    artifacts["sessions"] = session_artifacts
    manifest = directory / "artifacts.json"
    write_summary(manifest, artifacts)
    return str(manifest)
