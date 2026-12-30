#!/usr/bin/env python3

import asyncio
import json
import subprocess
import sys
import os
import tempfile
import re
import logging
import time
import shutil
import csv
import hashlib
from typing import Dict, List, Optional, Union, Any
from dataclasses import asdict, dataclass
from pathlib import Path

from query_subagents_evaluation import EvaluationCalculator
from run_capture import record, read_events, summarize, write_summary
import argparse
from datetime import datetime 
os.environ["ANONYMIZED_TELEMETRY"] = "false"
try:
    from .utils import save_output_to_chroma, extract_phase1_sections
    from .data_types import VulnAnalysisTask
    from config import AST_CACHE, NVD_CACHE, CODEQL_LSP_MCP_PATH, QL_CODER_ROOT_DIR, CVES_PATH, CVE_DESCRIPTIONS_FILE
    from .agent_backends import create_backend
except ImportError:
    from utils import save_output_to_chroma, extract_phase1_sections
    from data_types import VulnAnalysisTask, IterationResult
    from ast_extraction import run_phase2
    from agent_backends import create_backend
    from config import AST_CACHE, NVD_CACHE, CHROMA_DB_PATH, CODEQL_LSP_MCP_PATH, QL_CODER_ROOT_DIR, CVES_PATH, CVE_DESCRIPTIONS_FILE
    from query_subagents_evaluation import run_query_with_evaluation_results, compile_query_once

class QLAgentIterative:

    def __init__(self, working_dir: str = None, agent_type: str = "claude",
                 model: str = "deepseek-v4.1-flash-itkk",
                 ablation_mode: str = "full"):
        if working_dir:
            self.working_dir = working_dir
        else:
            script_dir = os.path.dirname(os.path.abspath(__file__))
            self.working_dir = os.path.dirname(script_dir)

        self.temp_dir = None
        self.chroma_db_path = CHROMA_DB_PATH
        self.logger = logging.getLogger(__name__)
        self.backend = create_backend(agent_type, model, self.logger, ablation_mode=ablation_mode)
        self.iteration_results = []
        self.agent_type = agent_type

    def _capture(self, event, **fields):
        if getattr(self, "capture_path", None):
            record(self.capture_path, event, **fields)

    def setup_logging(self, private_output_dir: str):
        """Set up controller/evaluator logs outside the agent workspace."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        log_file = os.path.join(private_output_dir, f"iterative_vuln_analysis_{timestamp}.log")

        logging.basicConfig(
            level=logging.DEBUG,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler(sys.stdout)
            ],
            force=True,
        )
        self.logger = logging.getLogger(__name__)
        self.logger.info(f"Log file: {log_file}")
    
    def setup_chroma_db(self):
        """Setup ChromaDB using existing shared database path"""
        self.chroma_db_path = CHROMA_DB_PATH 
        self.logger.info(f"Using ChromaDB: {self.chroma_db_path}")
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.run_id = f"{os.getpid()}_{timestamp}"
        self.created_collections = []
        
        return self.chroma_db_path

    async def cleanup_mcp_servers(self):
        """Kill all MCP language servers"""
        try:
            self.logger.info("Cleaning up MCP servers...")
            
            # Kill chroma-mcp processes
            chroma_cmd = "pkill -f 'chroma-mcp'"
            chroma_result = await asyncio.create_subprocess_shell(
                chroma_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await chroma_result.communicate()
            
            # Kill codeql-mcp processes
            codeql_mcp_cmd = f"pkill -f '{CODEQL_LSP_MCP_PATH}/dist/index.js'"
            codeql_mcp_result = await asyncio.create_subprocess_shell(
                codeql_mcp_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await codeql_mcp_result.communicate()
            
            # Kill CodeQL language server processes
            codeql_ls_cmd = "pkill -f 'codeql.*language-server'"
            codeql_ls_result = await asyncio.create_subprocess_shell(
                codeql_ls_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await codeql_ls_result.communicate()
            
            self.logger.info("MCP servers cleanup completed")
            
        except Exception as e:
            self.logger.error(f"Error during MCP server cleanup: {e}") 

    async def run_iterative_analysis(self, task: VulnAnalysisTask, use_cache: bool = True) -> Dict:
        """Run iterative analysis with context windows and automated testing"""
        
        start_time = datetime.now()
        started = time.monotonic()
        self.setup_chroma_db()
        
        # Setup output directory
        output_base = os.path.join(self.working_dir, task.output_dir)
        os.makedirs(output_base, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        dir_name = f"ql_agent_{task.cve_id or 'unknown'}_{timestamp}_{task.max_iteration}-iterations_{task.model}_{self.backend.ablation_mode}"
        if os.environ.get("QLCODER_CAPTURE_PATH"):
            dir_name += f"_{Path(os.environ['QLCODER_CAPTURE_PATH']).stem}"
        self.temp_dir = os.path.join(output_base, dir_name)
        os.makedirs(self.temp_dir, exist_ok=True)

        # Keep hidden labels and detailed evaluator evidence outside output/.
        # The query-generation agent is rooted in results/ and must not be able
        # to inspect this controller-only directory.
        private_root = os.environ.get(
            "QLCODER_PRIVATE_EVAL_ROOT",
            os.path.join(self.working_dir, ".qlcoder_private_evaluation"),
        )
        self.private_eval_dir = os.path.join(private_root, dir_name)
        os.makedirs(self.private_eval_dir, mode=0o700, exist_ok=True)
        os.chmod(self.private_eval_dir, 0o700)
        self.capture_path = Path(os.environ.get(
            "QLCODER_CAPTURE_PATH", str(Path(self.private_eval_dir) / "events.jsonl")
        ))
        self.capture_path.parent.mkdir(parents=True, exist_ok=True)
        self._capture("workspace", results_dir=str(Path(self.temp_dir, "results").resolve()),
                      private_evaluation_dir=str(Path(self.private_eval_dir).resolve()))
        from config import FIX_INFO, PROJECT_INFO, CODEQL_PATH
        try:
            version = subprocess.run([CODEQL_PATH, "version", "--format=json"],
                                     capture_output=True, text=True, check=True, timeout=5)
            codeql_version = json.loads(version.stdout).get("version")
        except (OSError, subprocess.SubprocessError, ValueError):
            codeql_version = None
        project = {}
        with open(PROJECT_INFO, encoding="utf-8", newline="") as source:
            project = next((row for row in csv.DictReader(source) if row["cve_id"] == task.cve_id), {})
        inputs = {}
        for side, db in (("vulnerable", task.vuln_db_path), ("fixed", task.fixed_db_path)):
            metadata = Path(db) / "codeql-database.yml"
            text = metadata.read_text(encoding="utf-8") if metadata.is_file() else ""
            sha = re.search(r"(?m)^\s+sha:\s*(\S+)", text)
            inputs[side] = {"database_path": str(Path(db).resolve()), "sha": sha[1] if sha else None}
        self._capture(
            "start", cwe_id=project.get("cwe_id"), dataset_source=getattr(task, "dataset_source", None),
            model=task.model, agent_backend=self.agent_type, ablation_mode=self.backend.ablation_mode,
            max_iteration=task.max_iteration, max_turns=50 if self.agent_type == "claude" else None,
            agent_session_timeout_sec=getattr(self.backend, "session_timeout_sec", None),
            compile_timeout_sec=180, query_timeout_sec=300, codeql_path=CODEQL_PATH,
            codeql_version=codeql_version,
            results_dir=str(Path(self.temp_dir, "results").resolve()),
            private_evaluation_dir=str(Path(self.private_eval_dir).resolve()),
            databases=inputs, diff_path=task.diff_path,
            diff_sha256=(hashlib.sha256(Path(task.diff_path).read_bytes()).hexdigest()
                         if task.diff_path else None),
            qlpack_sha256=hashlib.sha256(Path(QL_CODER_ROOT_DIR, "qlpack.yml").read_bytes()).hexdigest(),
            build_report_path=(str(Path(task.vuln_db_path).resolve().parent / "build-report.json")
                               if (Path(task.vuln_db_path).resolve().parent / "build-report.json").is_file()
                               else None),
            diff_text_sha256=hashlib.sha256(task.fix_commit_diff.encode("utf-8")).hexdigest(),
            ground_truth_sha256=hashlib.sha256(Path(FIX_INFO).read_bytes()).hexdigest(),
            project_info_sha256=hashlib.sha256(Path(PROJECT_INFO).read_bytes()).hexdigest(),
            started_at=start_time.isoformat(),
        )
        final_status, stop_reason, final_query, verified_iter = "crash", "controller_error", None, None

        enforce_isolation = os.environ.get("QLCODER_ENFORCE_AGENT_ISOLATION", "1") != "0"
        if enforce_isolation and not self.backend.isolates_workspace_reads:
            raise RuntimeError(
                f"The {type(self.backend).__name__} backend does not enforce workspace read "
                "isolation. Refusing a hidden-ground-truth evaluation run. Set "
                "QLCODER_ENFORCE_AGENT_ISOLATION=0 only for legacy, non-blind runs."
            )
        
        # Create collection name for ChromaDB if caching is enabled
        collection_name = None
        if use_cache:
            cve_id = getattr(task, 'cve_id', None) or 'unknown'
            collection_name = f"cve_analysis_{cve_id.lower().replace('-', '_')}_{self.run_id}"
            self.collection_name = collection_name
        
        try:
            self.logger.info(f"Starting iterative analysis for {task.cve_id}")
            self.logger.info(f"Max iterations: {task.max_iteration}")
             
            output_dir = os.path.join(self.temp_dir, "results")
            self.output_dir = output_dir
            os.makedirs(output_dir, exist_ok=True)
            self.setup_logging(self.private_eval_dir)

            # Update task with the actual working directory that will be used
            task.working_dir = os.path.abspath(output_dir)
            task.cve_workspace_path = self._resolve_agent_cve_workspace(task)
            task.controller_private_dir = self.private_eval_dir
            qlpack_source = os.path.join(QL_CODER_ROOT_DIR, "qlpack.yml")
            qlpack_dest = os.path.join(output_dir, "qlpack.yml")
            shutil.copy2(qlpack_source, qlpack_dest)
            self.logger.info(f"Copied qlpack.yml to {qlpack_dest}") 
            # agent backend specific workspace setup (MCP config, project scoped servers) 
            config_path = self.backend.setup_workspace(output_dir, task)
            # Phase 1 & 2: Run once (context setup)
            self.logger.info("Running Phase 1 & 2 (one-time setup)")
            phase1_result, phase2_result = await self._run_setup_phases(
                task, config_path, output_dir, use_cache, collection_name
            )
            
            if not phase1_result["success"] or not phase2_result["success"]:
                final_status = "unverified"
                stop_reason = "phase1_failed" if not phase1_result["success"] else "phase2_failed"
                if phase1_result.get("error") == "context_timeout":
                    final_status, stop_reason = "timeout", "phase1_context_timeout"
                return {"success": False, "error": "Setup phases failed"}
            
            # Phase 3: Iterative query refinement
            self.logger.info("Starting iterative Phase 3")
            phase1_text = self.backend.extract_text_output(phase1_result.get("output", "")) \
                if hasattr(self.backend, "extract_text_output") else phase1_result.get("output", "")

            if self.backend.ablation_mode == "no_tools":
                sections = extract_phase1_sections(phase1_text)
                phase1_output = "\n\n".join(v for v in sections.values() if v)
                json_path = os.path.join(output_dir, f"phase1_extracted_sections_{task.cve_id}.json")
                with open(json_path, "w") as f:
                    json.dump(sections, f, indent=2)
                self.logger.info(f"Saved extracted sections to: {json_path}")
            else:
                phase1_output = phase1_text

            phase_started = time.monotonic()
            self._capture("phase_started", name="phase3")
            final_result = await self._run_iterative_phase3(
                task, config_path, output_dir, use_cache, collection_name,
                phase1_output=phase1_output
            )
            self._capture("phase", name="phase3", duration_seconds=time.monotonic() - phase_started)
            final_query = final_result.get("final_query")
            verified_iter = final_result.get("iterations_used") if final_result["success"] else None
            final_status = "verified" if final_result["success"] else "unverified"
            stop_reason = "passed_both_dbs" if final_result["success"] else "max_iteration_reached"
            
            # Combine results
            result = {
                "success": final_result["success"],
                "analysis_dir": self.temp_dir,
                "output_dir": output_dir,
                # Returned only to the controller/CLI.  This field is not
                # serialized into the agent-visible run metadata.
                "private_evaluation_dir": self.private_eval_dir,
                "phase1_output": phase1_result["output"],
                "phase2_output": phase2_result["output"],
                "phase3_iterations": self.iteration_results,
                "final_query": final_result.get("final_query"),
                "total_iterations": len(self.iteration_results),
                "error": final_result.get("error")
            }
            
            # Save metadata
            end_time = datetime.now()
            self._save_metadata(task, result, start_time, end_time, use_cache, collection_name)
            
            return result
            
        except Exception as e:
            self.logger.error(f"Iterative analysis failed: {e}")
            self._capture("controller_error", error_type=type(e).__name__, error=str(e))
            return {
                "success": False,
                "error": str(e),
                "analysis_dir": self.temp_dir,
                "private_evaluation_dir": self.private_eval_dir,
            }
        finally:
            self._capture("finish", final_status=final_status, stop_reason=stop_reason,
                          final_ql_path=final_query, verified_iter=verified_iter)
            results_dir = Path(self.temp_dir) / "results"
            if results_dir.is_dir():
                self._create_cost_usage_summary(str(results_dir), task.cve_id)
            try:
                await self.cleanup_mcp_servers()
            finally:
                write_summary(self.capture_path.with_name(f"{self.capture_path.stem}.summary.json"),
                              summarize(read_events(self.capture_path), cve_id=task.cve_id,
                                        run_id=self.capture_path.stem,
                                        wall_time=time.monotonic() - started))

    def _resolve_agent_cve_workspace(self, task: VulnAnalysisTask) -> str:
        """Return only the current ``cves/<CVE-ID>`` directory for the agent."""
        if not task.cve_id:
            raise RuntimeError("A CVE ID is required to expose a CVE workspace.")
        cves_root = os.path.realpath(CVES_PATH)
        cve_workspace = os.path.realpath(os.path.join(cves_root, task.cve_id))
        vuln_db = os.path.realpath(task.vuln_db_path)
        fixed_db = os.path.realpath(task.fixed_db_path)

        if (
            os.path.commonpath([cves_root, cve_workspace]) != cves_root
            or os.path.dirname(vuln_db) != cve_workspace
            or os.path.dirname(fixed_db) != cve_workspace
            or not os.path.isdir(cve_workspace)
        ):
            raise RuntimeError(
                "Refusing to expose a broad or mismatched source directory. "
                "Both databases must be direct children of cves/<CVE-ID>."
            )

        self.logger.info("Agent-readable CVE workspace: %s", cve_workspace)
        return cve_workspace
    
    async def _run_setup_phases(self, task: VulnAnalysisTask, config_path: str,
                               output_dir: str, use_cache: bool, collection_name: str) -> tuple:
        """Run Phase 1 and 2 once to establish context"""
        ablation = self.backend.ablation_mode

        # Phase 1: Identify security components
        phase_started = time.monotonic()
        self._capture("phase_started", name="phase1")
        phase1_prompt = self.backend.create_phase1_prompt(task)
        phase1_result = await self._execute_single_context_window(
            config_path, phase1_prompt, output_dir, task, 1, "phase1"
        )

        if ablation not in ("no_tools") and use_cache and phase1_result["success"]:
            save_output_to_chroma(phase1_result, 1, task, self.temp_dir, self.logger, collection_name)
        self._capture("phase", name="phase1", success=phase1_result["success"],
                      duration_seconds=time.monotonic() - phase_started)

        # Phase 2: Extract AST — skip for no_tools and no_ast modes
        phase_started = time.monotonic()
        self._capture("phase_started", name="phase2")
        skipped = ablation in ("no_tools", "no_ast")
        if skipped:
            self.logger.info(f"Ablation mode '{ablation}': skipping Phase 2 (AST extraction)")
            phase2_result = {"success": True, "output": ""}
        else:
            ast_started = time.monotonic()
            self._capture("analysis_started", name="ast")
            try:
                phase2_result = await run_phase2(self, task, output_dir)
            finally:
                self._capture("analysis_timing", name="ast", duration_seconds=time.monotonic() - ast_started)
            if use_cache and phase2_result["success"]:
                save_output_to_chroma(phase2_result, 2, task, self.temp_dir, self.logger, collection_name)

        phase2_metrics = dict(name="phase2", duration_seconds=time.monotonic() - phase_started,
                              success=phase2_result["success"], skipped=skipped,
                              cached=phase2_result.get("cached", False),
                              cache_id=phase2_result.get("cache_id"))
        write_summary(Path(output_dir) / "phase2_metrics.json", phase2_metrics)
        self._capture("phase", **phase2_metrics)
        return phase1_result, phase2_result
    
    async def _run_iterative_phase3(self, task: VulnAnalysisTask, config_path: str,
                                   output_dir: str, use_cache: bool, collection_name: str,
                                   phase1_output: str = "") -> Dict:
        """Run Phase 3 with iterative context windows"""

        previous_feedback = None

        for iteration in range(1, task.max_iteration + 1):
            self._capture("iteration_started", iteration=iteration)
            self.logger.info(f"Starting iteration {iteration}/{task.max_iteration}")

            # Create iteration-specific prompt
            if iteration == 1:
                prompt = self.backend.create_phase3_initial_prompt(
                    task, use_cache=use_cache, collection_name=collection_name,
                    phase1_output=phase1_output
                )
            else:
                # Refinement prompt with previous feedback
                self.logger.info(f"Creating refinement prompt for iteration {iteration} with feedback: {len(previous_feedback) if previous_feedback else 0} chars")
                prompt = self._create_refinement_prompt(task, previous_feedback, iteration, collection_name)
            
            # Execute context window
            self.logger.info(f"Executing Phase 3 iteration {iteration} context window...")
            result = await self._execute_single_context_window(
                config_path, prompt, output_dir, task, 3, f"phase3_iter_{iteration}"
            )
            
            # Debug the result
            self.logger.info(f"Context window result: success={result.get('success')}, output_length={len(result.get('output', ''))}")
            if not result.get('success'):
                self.logger.error(f"Context window failed: {result.get('error', 'Unknown error')}")
            
            # Extract query and test it
            iteration_result = await self._test_iteration_query(
                result, task, output_dir, iteration
            )
            
            self.iteration_results.append(iteration_result)
            
            # Check if we have a successful query
            passed = self._is_iteration_successful(iteration_result)
            self._capture("iteration", iteration=iteration, query_path=iteration_result.query_path,
                          compilation_successful=iteration_result.compilation_successful,
                          execution_successful=iteration_result.success, verified=passed,
                          error=iteration_result.error)
            if passed:
                self.logger.info(f"Successful query found in iteration {iteration}")
                return {
                    "success": True,
                    "final_query": iteration_result.query_path,
                    "iterations_used": iteration
                }
            
            # Prepare feedback for next iteration
            previous_feedback = self._generate_feedback(iteration_result, task)
            self.logger.info(f"Generated feedback for iteration {iteration}: {len(previous_feedback) if previous_feedback else 0} chars")
            
            # Save iteration feedback to results directory (output_dir is already results)
            os.makedirs(output_dir, exist_ok=True)
            feedback_path = os.path.join(output_dir, f"feedback_iter_{iteration}.txt")
            with open(feedback_path, 'w') as f:
                f.write(previous_feedback or "No feedback generated")
            self.logger.info(f"Saved iteration {iteration} feedback: {feedback_path}")
            
            # Log iteration summary
            self.logger.info(f"Iteration {iteration} summary: {previous_feedback[:200]}...")
        
        # Max iterations reached
        self.logger.warning(f"Max iterations ({task.max_iteration}) reached without success")
        return {
            "success": False,
            "error": f"Max iterations ({task.max_iteration}) reached",
            "iterations_used": task.max_iteration
        }
    
    async def _execute_single_context_window(self, config_path: str, prompt: str,
                                           output_dir: str, task: VulnAnalysisTask,
                                           phase_num: int, phase_name: str) -> Dict:
        """Execute a single context window (up to 50 turns)"""
        
        # Create prompt file
        prompt_path = os.path.join(output_dir, f"{phase_name}_prompt.txt")
        with open(prompt_path, 'w') as f:
            f.write(prompt)
        
        # Prepare environment
        env = os.environ.copy()
        env["CHROMA_DATA_DIR"] = os.path.abspath(self.chroma_db_path)
        
        if task.vuln_db_path:
            env["VULN_CODEQL_DB"] = os.path.abspath(task.vuln_db_path)
        if task.fixed_db_path:
            env["FIXED_CODEQL_DB"] = os.path.abspath(task.fixed_db_path)

        started = time.monotonic()
        self._capture("session_started", name=phase_name,
                      output_path=str(Path(output_dir, f"{phase_name}_output.txt").resolve()),
                      stream_path=str(Path(output_dir, f"{phase_name}_events.jsonl").resolve()))
        result = await self.backend.execute_prompt(prompt, env, output_dir, phase_name)
        stdout_str = result["stdout"]
        stderr_str = result["stderr"]
        api_usage = result.get("api_usage", {})
        
        # Save ALL outputs with detailed metrics
        output_path = os.path.join(output_dir, f"{phase_name}_output.txt")
        with open(output_path, 'w') as f:
            f.write(stdout_str)
        
        # Save stderr if it contains useful info
        if stderr_str.strip():
            stderr_path = os.path.join(output_dir, f"{phase_name}_stderr.txt")
            with open(stderr_path, 'w') as f:
                f.write(stderr_str)
         
        # Save detailed metrics
        success = result["returncode"] == 0 
        metrics = {
            "phase_name": phase_name,
            "success": success,
            "return_code": result['returncode'],
            "character_count": len(stdout_str),
            "stderr_characters": len(stderr_str),
            "output_file": output_path,
            "timestamp": datetime.now().isoformat(),
            "duration_seconds": time.monotonic() - started,
            "api_usage": api_usage
        }
        self._capture("session", name=phase_name, success=success,
                      duration_seconds=metrics["duration_seconds"],
                      return_code=result["returncode"],
                      **{"parsing_errors": api_usage.get("parsing_errors", []),
                         **result.get("capture", {})})
        
        metrics_path = os.path.join(output_dir, f"{phase_name}_metrics.json")
        write_summary(metrics_path, metrics)
        
        
        return {
            "success": success,
            "output": stdout_str,
            "stderr": stderr_str,
            "context_length": len(stdout_str),
            "error": ("context_timeout" if result["returncode"] == 124 else
                      result.get("capture", {}).get("cli_result_subtype") or "Context execution failed")
                     if not success else None,
            "metrics_file": metrics_path
        }
              
    async def _test_iteration_query(self, context_result: Dict, task: VulnAnalysisTask,
                                   output_dir: str, iteration: int) -> IterationResult:
        """Extract query from context and test it automatically"""
        
        iteration_result = IterationResult(
            iteration_number=iteration,
            context_length=context_result.get("context_length", 0)
        )
        
        if not context_result["success"]:
            iteration_result.error = context_result.get("error", "Context execution failed")
            return iteration_result
        
        # Look for query file path in output
        context_output = context_result.get("output", "")
        self.logger.info(f"Looking for QUERY_FILE_PATH marker in output")
        
        query_path = None
        # Look for the QUERY_FILE_PATH marker
        import re
        path_match = re.search(r'QUERY_FILE_PATH:\s*([^\s\"}*\n\r]+)', context_output)
        if path_match:
            file_path = path_match.group(1).strip('*')  # Strip any trailing asterisks
            self.logger.info(f"Found query file path: {file_path}")
            
            # Move file to output directory if needed (output_dir is already results)
            os.makedirs(output_dir, exist_ok=True)
            
            # Try multiple locations for the file
            filename = os.path.basename(file_path) if os.path.sep in file_path else file_path
            possible_locations = [
                file_path,  # Exact path provided (might be absolute)
                os.path.join(".", filename),  # Current directory
                os.path.join(output_dir, filename),  # Output directory (results)
            ]
            
            self.logger.info(f"Searching for file in {len(possible_locations)} locations:")
            for i, loc in enumerate(possible_locations):
                self.logger.info(f"  {i+1}. {loc} (exists: {os.path.exists(loc)})")
            
            found_file = None
            for location in possible_locations:
                if os.path.exists(location):
                    found_file = location
                    self.logger.info(f"Found file at: {location}")
                    break
            
            if found_file:
                # Use the file where it was found (no moving needed)
                query_path = found_file
                self.logger.info(f"Found query file: {query_path}")
            else:
                # Search more broadly for any .ql files with CVE ID
                self.logger.warning(f"Query file not found at any expected location")
                # Try to find any .ql file in current or output directories
                for search_dir in [".", output_dir]:
                    if os.path.exists(search_dir):
                        ql_files = [f for f in os.listdir(search_dir) if f.endswith('.ql') and task.cve_id.replace('-', '_').lower() in f.lower()]
                        if ql_files:
                            query_path = os.path.join(search_dir, ql_files[0])
                            self.logger.info(f"Found alternate query file: {query_path}")
                            break
        
        if not query_path:
            if path_match:
                self.logger.warning(f"QUERY_FILE_PATH found but file not located: {file_path}")
            else:
                self.logger.warning(f"No QUERY_FILE_PATH marker found in output")
            
            # Fallback: search for expected filename pattern CVE-xxxx-xxxx-query-iter-N.ql
            self.logger.info(f"Searching for expected query filename pattern: {task.cve_id}-query-iter-{iteration}.ql")
            expected_filename = f"{task.cve_id}-query-iter-{iteration}.ql"
            
            # Try to find the expected filename in current or output directories
            for search_dir in [".", output_dir]:
                if os.path.exists(search_dir):
                    expected_path = os.path.join(search_dir, expected_filename)
                    if os.path.exists(expected_path):
                        query_path = expected_path
                        self.logger.info(f"Found expected query file: {query_path}")
                        break
                    
                    # Also search for any .ql files with CVE ID and iteration number
                    pattern = f"{task.cve_id}-query-iter-{iteration}.ql"
                    ql_files = [f for f in os.listdir(search_dir) if f == pattern]
                    if ql_files:
                        query_path = os.path.join(search_dir, ql_files[0])
                        self.logger.info(f"Found matching query file: {query_path}")
                        break
            
            if not query_path:
                error_msg = f"Query file not found. Expected: {expected_filename}"
                if path_match:
                    error_msg += f" (QUERY_FILE_PATH pointed to: {file_path})"
                iteration_result.error = error_msg
                return iteration_result
        
        self.logger.info(f"Extracted query: {query_path}")
        
        iteration_result.query_path = query_path
        self._capture("candidate", iteration=iteration, query_path=str(Path(query_path).resolve()),
                      sha256=hashlib.sha256(Path(query_path).read_bytes()).hexdigest())
        
        # Update metrics file with query information
        self._update_metrics_with_query(output_dir, iteration, query_path)
        
        try:
            # Test compilation and save output
            started = time.monotonic()
            self._capture("analysis_started", name="compile", iteration=iteration)
            try:
                compilation_summary = await compile_query_once(query_path, self.logger)
            finally:
                self._capture("analysis_timing", name="compile", iteration=iteration,
                              duration_seconds=time.monotonic() - started)
            self._capture("compilation", iteration=iteration, query_path=query_path,
                          sha256=hashlib.sha256(Path(query_path).read_bytes()).hexdigest(),
                          success="COMPILATION SUCCESS" in compilation_summary)
            iteration_result.compilation_summary = compilation_summary
            
            # Save compilation results
            compilation_path = os.path.join(output_dir, f"compilation_iter_{iteration}.txt")
            with open(compilation_path, 'w') as f:
                f.write(compilation_summary)
            self.logger.info(f"Saved compilation results: {compilation_path}")
            
            # If compilation successful, run on databases
            if "COMPILATION SUCCESS" in compilation_summary:
                iteration_result.compilation_successful = True
                
                started = time.monotonic()
                self._capture("analysis_started", name="dual_validation", iteration=iteration)
                execution_summary, vuln_eval, fixed_eval, execution_successful = await run_query_with_evaluation_results(
                    query_path=query_path,
                    vuln_db_path=task.vuln_db_path,
                    fixed_db_path=task.fixed_db_path,
                    cve_id=task.cve_id,
                    iteration_number=iteration,
                    output_dir=output_dir,
                    logger=self.logger,
                    private_output_dir=self.private_eval_dir,
                )
                self._capture("analysis_timing", name="dual_validation", iteration=iteration,
                              duration_seconds=time.monotonic() - started)
                iteration_result.execution_summary = execution_summary
                iteration_result.vulnerable_results = vuln_eval.num_results if vuln_eval else 0
                iteration_result.fixed_results = fixed_eval.num_results if fixed_eval else 0
                iteration_result.success = execution_successful
                iteration_result.vuln_recall_method = vuln_eval.recall_method if vuln_eval else False
                iteration_result.fixed_recall_method = fixed_eval.recall_method if fixed_eval else False
                iteration_result.vuln_tp_methods = vuln_eval.num_tp_methods if vuln_eval else 0
                iteration_result.fixed_tp_methods = fixed_eval.num_tp_methods if fixed_eval else 0
                iteration_result.vuln_num_results = vuln_eval.num_results if vuln_eval else 0
                iteration_result.fixed_num_results = fixed_eval.num_results if fixed_eval else 0
                iteration_result.vuln_eval_result = vuln_eval if vuln_eval else None
                iteration_result.fixed_eval_result = fixed_eval if fixed_eval else None
                self._capture("validation", iteration=iteration, query_path=query_path,
                              verified=self._is_iteration_successful(iteration_result))

                private_evaluation_path = os.path.join(
                    self.private_eval_dir,
                    f"evaluation_iter_{iteration}.json",
                )
                with open(private_evaluation_path, "w") as f:
                    json.dump(
                        {
                            "iteration": iteration,
                            "vulnerable": asdict(vuln_eval),
                            "fixed": asdict(fixed_eval),
                        },
                        f,
                        indent=2,
                    )
                if not execution_successful:
                    iteration_result.error = "Both database executions and SARIF evaluations must succeed"
                
                # Save execution results 
                execution_path = os.path.join(output_dir, f"execution_iter_{iteration}.txt")
                with open(execution_path, 'w') as f:
                    f.write(execution_summary)
                self.logger.info(f"Saved execution results: {execution_path}") 
 
            else:
                iteration_result.error = "Compilation failed"
            
        except Exception as e:
            iteration_result.error = f"Testing failed: {str(e)}"
        
        return iteration_result
    
    def _is_iteration_successful(self, iteration_result: IterationResult) -> bool:
        """Determine if iteration was successful based on method hit counts"""
        # Success criteria: Query compiled and either:
        # 1) Hit vulnerable methods but fewer hits on fixed methods, OR
        # 2) Query hits targets and vulnerable has more total results than fixed
        
        if not iteration_result.compilation_successful:
            success_reason = "Query compilation failed"
            success = False
        elif not iteration_result.success:
            success_reason = "Both database executions and SARIF evaluations must succeed"
            success = False
        elif iteration_result.vuln_tp_methods <= 0:
            success_reason = "No target methods hit in vulnerable version"
            success = False
        else:
            if iteration_result.fixed_recall_method == False and iteration_result.vuln_tp_methods > 0:
                success_reason = "Vulnerable TP Method Hit > 0 and Fixed Recall Method = false" 
                success = True
            else:
                success_reason = "Neither success condition met"
                success = False
        # Debug logging
        self.logger.info(f"Success check - Compilation: {iteration_result.compilation_successful}, "
                        f"Vuln recall: {iteration_result.vuln_recall_method}, "
                        f"Fixed recall: {iteration_result.fixed_recall_method}, "
                        f"Vuln TP methods: {iteration_result.vuln_tp_methods}, "
                        f"Fixed TP methods: {iteration_result.fixed_tp_methods}, "
                        f"Vuln results: {iteration_result.vuln_num_results}, "
                        f"Fixed results: {iteration_result.fixed_num_results}")
        self.logger.info(f"{success_reason}")
        
        return success
    
    def _generate_feedback(self, iteration_result: IterationResult, task: VulnAnalysisTask) -> str:
        """Generate agent-visible feedback without hidden target identities."""

        feedback = [f"## Iteration {iteration_result.iteration_number} Results"]

        if iteration_result.query_path and os.path.exists(iteration_result.query_path):
            try:
                with open(iteration_result.query_path, "r") as f:
                    query_contents = f.read()
                feedback.extend([
                    f"\n## Previous Query (Iteration {iteration_result.iteration_number})",
                    "```ql",
                    query_contents,
                    "```",
                ])
            except Exception as e:
                feedback.append(f"\nCould not read previous query: {e}")

        if iteration_result.error:
            feedback.append(
                f"\nError in iteration {iteration_result.iteration_number}: "
                f"{iteration_result.error}"
            )
            if iteration_result.compilation_summary:
                feedback.extend(["\n## Compilation Details", iteration_result.compilation_summary])
            if iteration_result.execution_summary:
                feedback.extend(["\n## Execution Details", iteration_result.execution_summary])
        elif not iteration_result.compilation_summary:
            feedback.append(
                f"\nNo compilation attempted in iteration {iteration_result.iteration_number}"
            )
        else:
            feedback.extend(["\n## Compilation Results", iteration_result.compilation_summary])
            if iteration_result.execution_summary:
                feedback.extend(["\n## Execution Results", iteration_result.execution_summary])

        feedback.append("\n## Next Steps")
        if not iteration_result.compilation_successful:
            feedback.append("**Priority**: Fix compilation errors in the query.")
        elif iteration_result.vuln_num_results == 0:
            feedback.append(
                "**Priority**: Inspect source, sink, and propagation predicates; "
                "the vulnerable database produced no results."
            )
        elif iteration_result.fixed_num_results > 0:
            feedback.append(
                "**Priority**: Refine the vulnerability semantics or version discriminator; "
                "the fixed database still produces results."
            )
        elif not self._is_iteration_successful(iteration_result):
            feedback.append(
                "**Priority**: The hidden evaluator rejected this candidate. Inspect the "
                "candidate's own SARIF paths and predicate behavior; no target labels are exposed."
            )
        else:
            feedback.append("**Success**: The candidate passed the hidden evaluator.")

        return "\n".join(feedback)
    
    def _update_metrics_with_query(self, output_dir: str, iteration: int, query_path: str):
        """Update the phase 3 iteration metrics file with query information"""
        try:
            metrics_file = os.path.join(output_dir, f"phase3_iter_{iteration}_metrics.json")
            if os.path.exists(metrics_file):
                with open(metrics_file, 'r') as f:
                    metrics = json.load(f)
                
                # Add query information
                metrics["query_file_path"] = query_path
                metrics["query_filename"] = os.path.basename(query_path) if query_path else None
                metrics["query_extracted"] = bool(query_path)
                
                # Save updated metrics
                with open(metrics_file, 'w') as f:
                    json.dump(metrics, f, indent=2)
                
                self.logger.info(f"Updated metrics with query info: {metrics_file}")
        except Exception as e:
            self.logger.warning(f"Failed to update metrics with query info: {e}")
    
    def _create_cost_usage_summary(self, output_dir: str, cve_id: str):
        """Create comprehensive token usage and cost summary from actual API data"""
        try:
            summary_path = os.path.join(output_dir, "token_usage_summary.txt")
            
            # Collect all API usage data from metrics files
            phase1_usage = None
            phase2_usage = None
            phase3_iterations = []
            
            # Parse Phase 1 metrics
            phase1_metrics_path = os.path.join(output_dir, "phase1_metrics.json")
            if os.path.exists(phase1_metrics_path):
                with open(phase1_metrics_path, 'r') as f:
                    phase1_metrics = json.load(f)
                    phase1_usage = phase1_metrics.get("api_usage", {})
            
            # Parse Phase 2 metrics
            phase2_metrics_path = os.path.join(output_dir, "phase2_metrics.json")
            if os.path.exists(phase2_metrics_path):
                with open(phase2_metrics_path, 'r') as f:
                    phase2_metrics = json.load(f)
                    phase2_usage = phase2_metrics.get("api_usage", {})
            
            # Parse all Phase 3 iteration metrics
            iteration_metrics = sorted(Path(output_dir).glob("phase3_iter_*_metrics.json"),
                                       key=lambda path: int(path.name.split("_")[2]))
            for iter_metrics_path in iteration_metrics:
                i = int(iter_metrics_path.name.split("_")[2])
                if os.path.exists(iter_metrics_path):
                    with open(iter_metrics_path, 'r') as f:
                        iter_metrics = json.load(f)
                        iter_usage = iter_metrics.get("api_usage", {})
                        if iter_usage:
                            phase3_iterations.append((i, iter_usage))
            
            # Calculate totals
            total_cost = 0.0
            total_cny = 0.0
            total_reported_cost = 0.0
            total_input_tokens = 0
            total_cache_creation = 0
            total_cache_read = 0
            total_output_tokens = 0
            cost_sources = set()

            for usage in [phase1_usage, phase2_usage] + [iter_data[1] for iter_data in phase3_iterations]:
                if usage:
                    total_cost += usage.get("total_cost_usd", 0)
                    total_cny += usage.get("total_cost_cny") or 0.0
                    total_reported_cost += usage.get("reported_cost_usd", 0)
                    total_input_tokens += usage.get("total_input_tokens", 0)
                    total_cache_creation += usage.get("total_cache_creation_tokens", 0)
                    total_cache_read += usage.get("total_cache_read_tokens", 0)
                    total_output_tokens += usage.get("total_output_tokens", 0)
                    if usage.get("cost_source"):
                        cost_sources.add(usage["cost_source"])

            # Create summary report
            with open(summary_path, 'w') as f:
                f.write(f"# Token Usage Summary for {cve_id}\n\n")
                f.write(f"**Known Cost (CNY)**: {total_cny:.6f}\n")
                if total_cost:
                    f.write(f"**CLI Estimate (USD)**: ${total_cost:.6f}\n")
                if total_reported_cost and abs(total_reported_cost - total_cost) > 1e-9:
                    f.write(f"**CLI-Reported Cost** (not used): ${total_reported_cost:.6f}\n")
                if cost_sources:
                    f.write(f"**Cost Source**: {', '.join(sorted(cost_sources))}\n")
                f.write(f"**Total Input Tokens**: {total_input_tokens:,}\n")
                f.write(f"**Total Cache Creation Tokens**: {total_cache_creation:,}\n")
                f.write(f"**Total Cache Read Tokens**: {total_cache_read:,}\n")
                f.write(f"**Total Output Tokens**: {total_output_tokens:,}\n")
                f.write(f"**Effective Total Tokens**: {total_input_tokens + total_cache_creation + total_cache_read + total_output_tokens:,}\n\n")
                
                # Phase breakdown
                f.write("## Breakdown by Phase:\n")
                if phase1_usage:
                    f.write(f"- **Phase 1**: {phase1_usage.get('total_cost_cny')} CNY (known cost)\n")
                if phase2_usage:
                    f.write(f"- **Phase 2**: {phase2_usage.get('total_cost_cny')} CNY (known cost)\n")
                
                f.write(f"- **Phase 3 Iterations ({len(phase3_iterations)} iterations)**:\n")
                for iter_num, iter_usage in phase3_iterations:
                    iter_total_tokens = iter_usage.get('total_input_tokens', 0) + iter_usage.get('total_cache_read_tokens', 0) + iter_usage.get('total_output_tokens', 0)
                    f.write(f"  - Iteration {iter_num}: {iter_usage.get('total_cost_cny')} CNY ({iter_total_tokens:,} tokens)\n")
                
                f.write(f"\n## Summary Statistics:\n")
                f.write(f"- Total phases completed: {1 + (1 if phase2_usage else 0) + len(phase3_iterations)}\n")
                f.write(f"- Phase 3 iterations: {len(phase3_iterations)}\n")

            
            self.logger.info(f"Created comprehensive cost summary: {summary_path}")
            self.logger.info(f"Known API cost: {total_cny:.6f} CNY ({', '.join(sorted(cost_sources)) or 'none'}) "
                             f"across {1 + (1 if phase2_usage else 0) + len(phase3_iterations)} phases")
            
        except Exception as e:
            self.logger.error(f"Failed to create cost usage summary: {e}")
     
    def _create_refinement_prompt(self, task: VulnAnalysisTask, previous_feedback: str,
                                 iteration: int, collection_name: str) -> str:
        """Create prompt for query refinement based on previous feedback"""
        return self.backend.create_refinement_prompt(task, previous_feedback, iteration, collection_name)
    
    def _save_metadata(self, task: VulnAnalysisTask, result: Dict, start_time: datetime,
                      end_time: datetime, use_cache: bool, collection_name: str):
        """Save comprehensive iteration metadata with real API token usage"""
        
        # Calculate actual token usage from API data in metrics files
        output_dir = result["output_dir"]
        total_cost = 0.0
        total_cny = 0.0
        total_reported_cost = 0.0
        total_input_tokens = 0
        total_cache_creation_tokens = 0
        total_cache_read_tokens = 0
        total_output_tokens = 0
        cost_sources = set()
        phase_tokens = {}

        # Parse actual API usage from metrics files
        for file_name in os.listdir(output_dir):
            if file_name.endswith("_metrics.json"):
                file_path = os.path.join(output_dir, file_name)
                try:
                    with open(file_path, 'r') as f:
                        metrics = json.load(f)
                        api_usage = metrics.get("api_usage", {})

                    if api_usage:
                        # Extract real API usage data
                        phase_cost = api_usage.get("total_cost_usd", 0)
                        phase_reported_cost = api_usage.get("reported_cost_usd", 0)
                        phase_input = api_usage.get("total_input_tokens", 0)
                        phase_cache_creation = api_usage.get("total_cache_creation_tokens", 0)
                        phase_cache_read = api_usage.get("total_cache_read_tokens", 0)
                        phase_output = api_usage.get("total_output_tokens", 0)
                        phase_total_tokens = phase_input + phase_cache_creation + phase_cache_read + phase_output

                        # Accumulate totals
                        total_cost += phase_cost
                        total_cny += api_usage.get("total_cost_cny") or 0.0
                        total_reported_cost += phase_reported_cost
                        total_input_tokens += phase_input
                        total_cache_creation_tokens += phase_cache_creation
                        total_cache_read_tokens += phase_cache_read
                        total_output_tokens += phase_output
                        if api_usage.get("cost_source"):
                            cost_sources.add(api_usage["cost_source"])

                        # Store phase breakdown
                        phase_tokens[file_name] = {
                            "cost_usd": phase_cost,
                            "cost_cny": api_usage.get("total_cost_cny"),
                            "reported_cost_usd": phase_reported_cost,
                            "cost_source": api_usage.get("cost_source"),
                            "input_tokens": phase_input,
                            "cache_creation_tokens": phase_cache_creation,
                            "cache_read_tokens": phase_cache_read,
                            "output_tokens": phase_output,
                            "total_tokens": phase_total_tokens
                        }
                    else:
                        phase_tokens[file_name] = {
                            "cost_usd": 0.0,
                            "note": "character_estimate_fallback"
                        }
                        
                except Exception as e:
                    self.logger.warning(f"Failed to parse API usage from {file_name}: {e}")
        
        total_effective_tokens = total_input_tokens + total_cache_creation_tokens + total_cache_read_tokens + total_output_tokens
        
        metadata = {
            "analysis_metadata": {
                "approach": "iterative_context_windows",
                "cve_id": task.cve_id,
                "total_iterations": result["total_iterations"],
                "success": result["success"],
                "duration_seconds": (end_time - start_time).total_seconds(),
                "collection_name": collection_name,
                "api_usage_summary": {
                    "total_cost_usd": total_cost,
                    "known_cost_cny": total_cny,
                    "cli_reported_cost_usd": total_reported_cost,
                    "cost_source": ", ".join(sorted(cost_sources)) if cost_sources else "none",
                    "total_input_tokens": total_input_tokens,
                    "total_cache_creation_tokens": total_cache_creation_tokens,
                    "total_cache_read_tokens": total_cache_read_tokens,
                    "total_output_tokens": total_output_tokens,
                    "total_effective_tokens": total_effective_tokens
                },
                # Backward compatibility (deprecated)
                "total_estimated_tokens": int(total_effective_tokens),
                "token_breakdown_by_phase": phase_tokens,
                "iterations": [
                    {
                        "iteration": ir.iteration_number,
                        "query_path": ir.query_path,
                        "success": ir.success,
                        "vulnerable_results": ir.vulnerable_results,
                        "fixed_results": ir.fixed_results,
                        "compilation_successful": ir.compilation_successful,
                        "context_length": ir.context_length,
                        "compilation_summary": ir.compilation_summary,
                        "execution_summary": ir.execution_summary,
                        "error": ir.error
                    }
                    for ir in self.iteration_results
                ]
            },
            "file_inventory": {
                "all_outputs": [f for f in os.listdir(output_dir) if f.endswith(('.txt', '.json', '.ql', '.csv', '.bqrs'))],
                "agent_outputs": [f for f in os.listdir(output_dir) if f.endswith('_output.txt')],
                "metrics_files": [f for f in os.listdir(output_dir) if f.endswith('_metrics.json')],
                "query_files": [f for f in os.listdir(output_dir) if f.endswith('.ql')],
                "result_files": [f for f in os.listdir(output_dir) if f.endswith(('.csv', '.bqrs'))]
            }
        }
        
        metadata_path = os.path.join(output_dir, "iterative_metadata.json")
        with open(metadata_path, 'w') as f:
            json.dump(metadata, f, indent=2)
        
        self.logger.info(f"Saved metadata: {metadata_path}")
        self.logger.info(f"Known API cost: {total_cny:.6f} CNY (source: {', '.join(sorted(cost_sources)) or 'none'}"
                         + (f", CLI reported ${total_reported_cost:.6f}" if total_reported_cost else "") + ")")
        self.logger.info(f"Total effective tokens: {total_effective_tokens:,} (input: {total_input_tokens:,}, cache: {total_cache_read_tokens:,}, output: {total_output_tokens:,})")
        self.logger.info(f"Completed {result['total_iterations']} iterations")


class QLAgentIterativeCLI:
    def __init__(self, working_dir: str = None, agent_type: str = "claude",
                 model: str = "deepseek-v4.1-flash-itkk",
                 ablation_mode: str = "full"):
        self.agent = QLAgentIterative(working_dir, agent_type=agent_type, model=model,
                                      ablation_mode=ablation_mode)
    
    def discover_cve_paths(self, cve_id: str) -> tuple:
        """Discover database and diff paths from CVE ID"""
        cve_dir = os.path.join(CVES_PATH, cve_id)
        
        if not os.path.exists(cve_dir):
            raise FileNotFoundError(f"CVE directory not found: {cve_dir}")
        
        vuln_db = os.path.join(cve_dir, f"{cve_id}-vul")
        fixed_db = os.path.join(cve_dir, f"{cve_id}-fix")
        diff_file = os.path.join(cve_dir, f"{cve_id}.diff")
        
        missing_paths = []
        if not os.path.exists(vuln_db):
            missing_paths.append(f"Vulnerable DB: {vuln_db}")
        if not os.path.exists(fixed_db):
            missing_paths.append(f"Fixed DB: {fixed_db}")
        if not os.path.exists(diff_file):
            missing_paths.append(f"Diff file: {diff_file}")
        
        if missing_paths:
            raise FileNotFoundError(f"Missing required files for {cve_id}:\n" + "\n".join(missing_paths))
        
        return vuln_db, fixed_db, diff_file
    
    async def analyze_vulnerability(self, cve_id: str, vuln_db: str = None, fixed_db: str = None,
                                   diff_file: str = None, 
                                   output_dir: str = None, max_iteration: int = 10,
                                   cache_phase_output: bool = True,
                                   model: str = "deepseek-v4.1-flash-itkk",
                                   dataset_source: Optional[str] = None) -> bool:
        
        # Auto-discover paths if not provided
        if not all([vuln_db, fixed_db, diff_file]):
            try:
                discovered_vuln_db, discovered_fixed_db, discovered_diff_file = self.discover_cve_paths(cve_id)
                vuln_db = vuln_db or discovered_vuln_db
                fixed_db = fixed_db or discovered_fixed_db
                diff_file = diff_file or discovered_diff_file
                print(f"Auto-discovered paths for {cve_id}")
            except FileNotFoundError as e:
                print(f"{e}")
                return False
        
        try:
            # Generated diffs are UTF-8. Tolerate legacy and externally supplied
            # diffs that may still contain undecodable bytes.
            with open(diff_file, 'r', encoding='utf-8', errors='replace') as f:
                diff_content = f.read()
        except Exception as e:
            print(f"Failed to read diff file: {e}")
            return False
        
        task = VulnAnalysisTask(
            vuln_db_path=vuln_db,
            fixed_db_path=fixed_db,
            fix_commit_diff=diff_content,
            cve_id=cve_id,
            output_dir=output_dir or "output",
            working_dir=None,  # Will be set when we know the actual working directory
            max_iteration=max_iteration,
            model=model,
            ast_cache=AST_CACHE,
            nvd_cache=NVD_CACHE,
            dataset_source=dataset_source,
            diff_path=str(Path(diff_file).resolve()),
        )

        # Load pre-fetched CVE description for ablation modes that skip Chroma
        if self.agent.backend.ablation_mode in ("no_tools", "no_docs"):
            if os.path.exists(CVE_DESCRIPTIONS_FILE):
                with open(CVE_DESCRIPTIONS_FILE, 'r', encoding='utf-8') as f:
                    descriptions = json.load(f)
                task.cve_description = descriptions.get(cve_id)
                if task.cve_description:
                    print(f"Loaded CVE description from {CVE_DESCRIPTIONS_FILE}")
                else:
                    print(f"Warning: no description found for {cve_id} in {CVE_DESCRIPTIONS_FILE}")
            else:
                print(f"Warning: {CVE_DESCRIPTIONS_FILE} not found; cve_description will be empty")
         
        print(f"Starting Iterative Vulnerability Analysis")
        print(f"CVE ID: {cve_id}")
        print(f"Max iterations: {max_iteration}")
        print(f"Model: {model}")
        
        result = await self.agent.run_iterative_analysis(task, use_cache=cache_phase_output)
        
        if result["success"]:
            print("Iterative analysis completed successfully!")
            print(f"Results: {result.get('output_dir')}")
            print(f"Private evaluation: {result.get('private_evaluation_dir')}")
            print(f"Total iterations: {result['total_iterations']}")
            if result.get("final_query"):
                print(f"Final query: {result['final_query']}")
            return True
        else:
            print("Iterative analysis failed!")
            print(f"Error: {result.get('error')}")
            print(f"Completed iterations: {result.get('total_iterations', 0)}")
            print(f"Private evaluation: {result.get('private_evaluation_dir')}")
            return False


async def main():
    """Main CLI interface"""
    parser = argparse.ArgumentParser(
        description="QLCoder Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument("--cve-id", required=True, help="CVE identifier")
    parser.add_argument("--dataset-source", choices=["existing", "chainvul"])
    parser.add_argument("--vuln-db", help="Path to vulnerable CodeQL database")
    parser.add_argument("--fixed-db", help="Path to fixed CodeQL database")
    parser.add_argument("--diff", help="Path to fix commit diff file")
    parser.add_argument("--output-dir", default="output", help="Output directory")
    parser.add_argument("--max-iteration", default=10, type=int,
                        help="Max iterations (default: 10)")
    parser.add_argument("--cache-phase-output", action="store_true", default=True)
    parser.add_argument("--no-cache-phase-output", dest="cache_phase_output", action="store_false")
    parser.add_argument("--model", default="deepseek-v4.1-flash-261214-ark",
                        choices=["sonnet-4", "sonnet-4.5", "deepseek-v4.1-flash-itkk",
                                 "gemini-2.5-pro", "gemini-2.5-flash", "gpt-5","deepseek-v4.1-flash-ark-eco","deepseek-v4.1-flash-ark","deepseek-v4.1-flash-261214-ark"])
    parser.add_argument("--agent", default="claude", choices=["claude", "gemini", "codex"],
                        help="Agent backend to use (default: claude)")
    parser.add_argument("--ablation-mode", default="full",
                        choices=["full", "no_tools", "no_lsp", "no_docs", "no_ast"],
                        help="Ablation mode (default: full)")

    args = parser.parse_args()
    capture_path = os.environ.get("QLCODER_CAPTURE_PATH")
    if capture_path:
        record(capture_path, "startup", model=args.model, agent_backend=args.agent,
               ablation_mode=args.ablation_mode, dataset_source=args.dataset_source,
               max_iteration=args.max_iteration)

    cli = QLAgentIterativeCLI(agent_type=args.agent, model=args.model,
                              ablation_mode=args.ablation_mode)
    success = await cli.analyze_vulnerability(
        cve_id=args.cve_id,
        vuln_db=args.vuln_db,
        fixed_db=args.fixed_db,
        diff_file=args.diff,
        output_dir=args.output_dir,
        max_iteration=args.max_iteration,
        model=args.model,
        dataset_source=args.dataset_source,
    )
    if not success:
        raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
