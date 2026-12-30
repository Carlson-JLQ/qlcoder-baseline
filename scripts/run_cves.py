#!/usr/bin/env python3
"""Run QLCoder for one or more CVEs in isolated child processes.

Examples:
    python3 scripts/run_cves.py --cve CVE-2025-31720
    python3 scripts/run_cves.py --cves CVE-2025-31720,CVE-2025-31721 --model gpt-5 --agent codex
    python3 scripts/run_cves.py --cve-file data/cve.txt --max-iteration 10
    python3 scripts/run_cves.py --cve-file data/cve_bak.txt --exclude-cves CVE-2022-1274,CVE-2025-27522
    python3 scripts/run_cves.py --cve-file data/cve_bak.txt --exclude-existing-output

Arguments not consumed by this wrapper are forwarded directly to
``src/ql_agent.py``. A failure, crash, timeout, or Ctrl-C stops only the
current CVE; the next CVE is then started.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable, List, Sequence
from uuid import uuid4


ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))
from src.run_capture import archive_run, read_events, record, summarize, write_summary, write_text

QL_AGENT = ROOT_DIR / "src" / "ql_agent.py"
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
OUTPUT_DIR_PATTERN = re.compile(r"^ql_agent_(CVE-\d{4}-\d{4,})_", re.IGNORECASE)


@dataclass
class RunResult:
    cve_id: str
    status: str
    exit_code: int | None
    duration_seconds: float | None
    log_file: str | None
    reason: str = ""
    cutoff_monotonic: float | None = None


class BatchTerminated(KeyboardInterrupt):
    pass


def handle_batch_sigterm(_signum, _frame):
    raise BatchTerminated


def parse_cve_file(path: Path) -> List[str]:
    """Read CVE IDs separated by newlines, commas, or whitespace."""
    if not path.is_file():
        raise ValueError(f"CVE file not found: {path}")

    values: List[str] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if line:
            values.extend(part for part in re.split(r"[,\s]+", line) if part)
    return values


def normalize_cves(values: Iterable[str]) -> List[str]:
    """Validate CVE IDs and remove duplicates while preserving order."""
    result: List[str] = []
    seen = set()
    invalid = []

    for value in values:
        cve_id = value.strip().upper()
        if not CVE_PATTERN.fullmatch(cve_id):
            invalid.append(value)
        elif cve_id not in seen:
            seen.add(cve_id)
            result.append(cve_id)

    if invalid:
        raise ValueError("Invalid CVE ID(s): " + ", ".join(invalid))
    if not result:
        raise ValueError("No CVE IDs were provided")
    return result


def find_cves_with_output(output_dir: Path) -> List[str]:
    """Return CVE IDs represented by QLCoder run directories in output_dir."""
    if not output_dir.exists():
        return []
    if not output_dir.is_dir():
        raise ValueError(f"Output path is not a directory: {output_dir}")

    cves: List[str] = []
    for path in sorted(output_dir.iterdir()):
        if not path.is_dir():
            continue
        match = OUTPUT_DIR_PATTERN.match(path.name)
        if match:
            cves.append(match.group(1).upper())
    return cves


def terminate_process_group(process: subprocess.Popen[str], grace_seconds: float = 10.0) -> None:
    """Terminate the current CVE process and all descendants."""
    if process.poll() is not None:
        return

    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return

    try:
        process.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        pass

    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def stream_output(process: subprocess.Popen[str], log_file, cve_id: str) -> None:
    """Copy combined child output to the terminal and the per-CVE log."""
    assert process.stdout is not None
    for line in process.stdout:
        log_file.write(line)
        log_file.flush()
        sys.stdout.write(f"[{cve_id}] {line}")
        sys.stdout.flush()


def build_qlcoder_command(cve_id: str, forwarded_args: Sequence[str]) -> List[str]:
    """Build a direct ql_agent.py command for one CVE."""
    cve_dir = ROOT_DIR / "cves" / cve_id
    return [
        sys.executable,
        str(QL_AGENT),
        "--cve-id",
        cve_id,
        "--vuln-db",
        str(cve_dir / f"{cve_id}-vul"),
        "--fixed-db",
        str(cve_dir / f"{cve_id}-fix"),
        "--diff",
        str(cve_dir / f"{cve_id}.diff"),
        *forwarded_args,
    ]


def build_child_environment() -> dict[str, str]:
    """Return an environment in which both ``src`` import styles work."""
    env = os.environ.copy()
    root_path = str(ROOT_DIR)
    existing_paths = [
        path for path in env.get("PYTHONPATH", "").split(os.pathsep) if path
    ]
    env["PYTHONPATH"] = os.pathsep.join(
        [root_path, *(path for path in existing_paths if path != root_path)]
    )
    return env


def run_one_cve(
    cve_id: str,
    forwarded_args: Sequence[str],
    timeout_seconds: float,
    log_path: Path,
    capture_path: Path | None = None,
    lock_fd: int | None = None,
) -> RunResult:
    command = build_qlcoder_command(cve_id, forwarded_args)
    started = time.monotonic()

    with log_path.open("w", encoding="utf-8") as log_file:
        log_file.write(f"Command: {shlex.join(command)}\n")
        log_file.flush()

        env = build_child_environment()
        if capture_path is not None:
            env["QLCODER_CAPTURE_PATH"] = str(capture_path.resolve())
        try:
            process = subprocess.Popen(
                command,
                cwd=ROOT_DIR,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                start_new_session=True,
                pass_fds=(lock_fd,) if lock_fd is not None else (),
            )
        except Exception as exc:
            duration = time.monotonic() - started
            log_file.write(f"Failed to start: {exc}\n")
            return RunResult(cve_id, "failed", None, duration, str(log_path), str(exc))

        output_thread = threading.Thread(
            target=stream_output,
            args=(process, log_file, cve_id),
            daemon=True,
        )
        output_thread.start()

        try:
            if timeout_seconds > 0:
                exit_code = process.wait(timeout=timeout_seconds)
            else:
                exit_code = process.wait()
            output_thread.join(timeout=5)
        except subprocess.TimeoutExpired:
            cutoff = time.monotonic()
            terminate_process_group(process)
            output_thread.join(timeout=5)
            duration = time.monotonic() - started
            reason = f"Exceeded timeout of {timeout_seconds:g} seconds"
            log_file.write(f"\n{reason}\n")
            return RunResult(cve_id, "timeout", process.returncode, duration, str(log_path), reason, cutoff)
        except KeyboardInterrupt as exc:
            # The requested batch behavior is to cancel only this CVE and then
            # continue. The child has its own process group, so ql_agent.py and
            # all of its descendants are stopped together.
            cutoff = time.monotonic()
            terminate_process_group(process)
            output_thread.join(timeout=5)
            duration = time.monotonic() - started
            terminating_batch = isinstance(exc, BatchTerminated)
            reason = ("Batch received SIGTERM" if terminating_batch
                      else "Interrupted by user; current CVE terminated")
            log_file.write(f"\n{reason}\n")
            print(f"\n[{cve_id}] {reason}")
            return RunResult(cve_id, "terminated" if terminating_batch else "interrupted",
                             process.returncode, duration, str(log_path), reason, cutoff)

    duration = time.monotonic() - started
    if exit_code == 0:
        return RunResult(cve_id, "success", exit_code, duration, str(log_path))
    return RunResult(
        cve_id,
        "failed",
        exit_code,
        duration,
        str(log_path),
        f"QLCoder exited with status {exit_code}",
    )


def validate_forwarded_args(args: Sequence[str]) -> None:
    reserved = {"--cve-id", "--vuln-db", "--fixed-db", "--diff"}
    conflicts = [arg for arg in args if arg.split("=", 1)[0] in reserved]
    if conflicts:
        raise ValueError(
            "These arguments are managed per CVE and cannot be forwarded: "
            + ", ".join(conflicts)
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run QLCoder sequentially for one or more CVEs; failures affect only the current CVE.",
        epilog="Unknown arguments are forwarded to src/ql_agent.py, for example --model and --max-iteration.",
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--cve", help="Process one CVE")
    source.add_argument("--cves", help="Process comma-separated CVE IDs")
    source.add_argument("--cve-file", type=Path, help="Read CVE IDs from a text file")
    source.add_argument("--recover", type=Path, metavar="BATCH_LOG_DIR",
                        help="Rebuild archived summaries from a stopped batch without running any CVE")
    parser.add_argument(
        "--exclude-cve",
        action="append",
        default=[],
        metavar="CVE",
        help="Exclude one CVE; may be specified more than once",
    )
    parser.add_argument(
        "--exclude-cves",
        action="append",
        default=[],
        metavar="CVE1,CVE2",
        help="Exclude comma-separated CVE IDs; may be specified more than once",
    )
    parser.add_argument(
        "--exclude-cve-file",
        action="append",
        default=[],
        type=Path,
        metavar="FILE",
        help="Exclude CVE IDs listed in a file; may be specified more than once",
    )
    parser.add_argument(
        "--exclude-existing-output",
        action="store_true",
        help="Exclude CVEs that already have a run directory under output/",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0,
        metavar="SECONDS",
        help="Optional maximum runtime per CVE in seconds (default: 0, disabled)",
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        help="Batch log directory (default: logs/qlcoder_batch_<timestamp>)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print commands without executing them")
    return parser


def main() -> int:
    parser = build_parser()
    args, forwarded_args = parser.parse_known_args()
    if forwarded_args[:1] == ["--"]:
        forwarded_args = forwarded_args[1:]
    if args.recover:
        return run_with_batch_lock(args.recover.expanduser().resolve())

    try:
        if args.cve:
            requested_cves = normalize_cves([args.cve])
        elif args.cves:
            requested_cves = normalize_cves(args.cves.split(","))
        else:
            requested_cves = normalize_cves(parse_cve_file(args.cve_file))

        exclusion_values: List[str] = list(args.exclude_cve)
        for value in args.exclude_cves:
            exclusion_values.extend(part for part in value.split(",") if part.strip())
        for path in args.exclude_cve_file:
            exclusion_values.extend(parse_cve_file(path))
        if args.exclude_existing_output:
            exclusion_values.extend(find_cves_with_output(ROOT_DIR / "output"))

        excluded_set = set(normalize_cves(exclusion_values)) if exclusion_values else set()
        excluded_cves = [cve_id for cve_id in requested_cves if cve_id in excluded_set]
        cves = [cve_id for cve_id in requested_cves if cve_id not in excluded_set]
        validate_forwarded_args(forwarded_args)
    except ValueError as exc:
        parser.error(str(exc))

    if args.timeout < 0:
        parser.error("--timeout cannot be negative")

    if not QL_AGENT.is_file():
        parser.error(f"QLCoder entry point not found: {QL_AGENT}")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_dir = (args.log_dir or ROOT_DIR / "logs" / f"qlcoder_batch_{timestamp}").expanduser().resolve()

    print(f"CVEs requested: {len(requested_cves)}")
    print(f"CVEs excluded: {len(excluded_cves)}")
    if excluded_cves:
        print(f"Excluded CVE IDs: {', '.join(excluded_cves)}")
    print(f"CVEs to process: {len(cves)}")
    print(f"Python: {sys.executable}")
    print(f"QLCoder entry point: {QL_AGENT}")
    print(f"Forwarded QLCoder arguments: {list(forwarded_args)}")

    if not cves:
        print("No CVEs remain after applying exclusions.")
        return 0

    if args.dry_run:
        for cve_id in cves:
            print("DRY RUN:", shlex.join(build_qlcoder_command(cve_id, forwarded_args)))
        return 0

    log_dir.mkdir(parents=True, exist_ok=True)
    return run_with_batch_lock(log_dir, cves, forwarded_args, args.timeout)


def run_with_batch_lock(log_dir, cves=None, forwarded_args=(), timeout=0):
    if not log_dir.is_dir():
        print(f"Batch directory does not exist: {log_dir}", file=sys.stderr)
        return 2
    with (log_dir / ".batch.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"Batch or its current child is still running: {log_dir}", file=sys.stderr)
            return 2
        manifest_path = log_dir / "batch_manifest.json"
        if cves is None:
            if not manifest_path.is_file():
                print(f"Missing batch manifest: {manifest_path}", file=sys.stderr)
                return 2
            tasks = json.loads(manifest_path.read_text(encoding="utf-8"))
            rows = [finalize_task(log_dir, task) for task in tasks]
            publish_summaries(log_dir, rows)
            print(f"Recovered {len(rows)} CVE records: {log_dir}")
            return 0
        if manifest_path.exists() or (log_dir / "baseline_summary.jsonl").exists():
            print(f"Choose a fresh batch directory: {log_dir}", file=sys.stderr)
            return 2
        tasks = [{"cve_id": cve, "run_id": uuid4().hex, "wall_timeout_sec": timeout or None}
                 for cve in cves]
        write_summary(manifest_path, tasks)
        old_handler = signal.signal(signal.SIGTERM, handle_batch_sigterm)
        try:
            return execute_batch(log_dir, tasks, forwarded_args, timeout, lock.fileno())
        except BatchTerminated:
            return 143
        finally:
            signal.signal(signal.SIGTERM, old_handler)


def finalize_task(log_dir, task):
    run_id, cve_id = task["run_id"], task["cve_id"]
    capture_path = log_dir / "capture" / f"{run_id}.jsonl"
    events = read_events(capture_path)
    launched = next((e for e in events if e["event"] == "batch_launch"), None)
    ended = next((e for e in reversed(events) if e["event"] == "batch_end"), None)
    if ended:
        duration = ended["duration_seconds"]
        process_status = ended["status"]
        stop_time = ended.get("cutoff_monotonic") or ended["monotonic_sec"]
        reason = ended["reason"]
    elif launched:
        # After losing the supervisor, the last event bounds the observed runtime.
        stop_time = events[-1]["monotonic_sec"]
        duration = max(0, stop_time - launched["monotonic_sec"])
        process_status = "interrupted"
        reason = "Batch supervisor exited without recording the process outcome"
    else:
        duration, stop_time, process_status, reason = None, None, "not_started", ""
    log_path = log_dir / f"{cve_id}_{run_id}.log"
    row = summarize(events, cve_id=cve_id, run_id=run_id, wall_time=duration,
                    exit_code=ended["exit_code"] if ended else None,
                    process_status=process_status, log_path=str(log_path) if log_path.exists() else None,
                    stop_monotonic=stop_time, wall_time_complete=bool(ended))
    row.update(wall_timeout_sec=task["wall_timeout_sec"],
               capture_path=str(capture_path) if launched else None,
               process_reason=reason)
    if launched:
        row["artifact_manifest"] = archive_run(capture_path.with_suffix(""), row, events)
        write_summary(capture_path.with_suffix(".summary.json"), row)
    return row


def publish_summaries(log_dir, rows):
    write_text(log_dir / "baseline_summary.jsonl",
               "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows))
    write_summary(log_dir / "summary.json", [
        asdict(RunResult(row["cve_id"], row["process_status"], row["exit_code"],
                         row["timing"]["total_wall_time_sec"], row["batch_log"], row["process_reason"]))
        for row in rows
    ])


def execute_batch(log_dir, tasks, forwarded_args, timeout, lock_fd):
    results: List[RunResult] = []
    rows = []
    capture_dir = log_dir / "capture"
    capture_dir.mkdir(mode=0o700, exist_ok=True)

    for index, task in enumerate(tasks, start=1):
        cve_id, run_id = task["cve_id"], task["run_id"]
        print(f"\n{'=' * 72}")
        print(f"[{index}/{len(tasks)}] Starting {cve_id}")
        print(f"{'=' * 72}")
        capture_path = capture_dir / f"{run_id}.jsonl"
        record(capture_path, "batch_launch")
        result = run_one_cve(
            cve_id,
            forwarded_args,
            timeout,
            log_dir / f"{cve_id}_{run_id}.log",
            capture_path,
            lock_fd,
        )
        results.append(result)
        record(capture_path, "batch_end", **asdict(result))
        row = finalize_task(log_dir, task)
        rows.append(row)
        publish_summaries(log_dir, rows)
        diagnostics = row["capture_diagnostics"]
        if diagnostics["incomplete_sessions"] or diagnostics["parsing_errors"]:
            print(f"[{cve_id}] Incomplete usage capture. See {capture_dir / (run_id + '.summary.json')}",
                  file=sys.stderr)
        print(
            f"[{cve_id}] {result.status.upper()} "
            f"({result.duration_seconds:.1f}s)"
            + (f": {result.reason}" if result.reason else "")
        )
        if result.status == "terminated":
            rows.extend(finalize_task(log_dir, pending) for pending in tasks[index:])
            publish_summaries(log_dir, rows)
            return 143

    successful = sum(result.status == "success" for result in results)
    print(f"\n{'=' * 72}")
    print(f"Batch complete: total={len(results)}, successful={successful}, failed={len(results) - successful}")
    for result in results:
        if result.status != "success":
            print(f"  - {result.cve_id}: {result.status} ({result.reason})")
    print(f"Logs and summary: {log_dir}")

    return 0 if successful == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
