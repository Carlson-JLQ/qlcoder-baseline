import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Dict, Optional

from . import AgentBackend
from src.config import (
    CHROMA_AUTH_TOKEN,
    CHROMA_DB_PATH,
    CHROMA_HOST,
    CHROMA_PORT,
    CODEQL_MCP_PATH,
)
from . import claude_prompts as prompts
from src.run_capture import parse_cli_trace
try:
    from src.pricing import compute_cost
except ImportError:
    from pricing import compute_cost

# Ablation modes that skip Chroma MCP setup
_NO_CHROMA_MODES = ("no_tools",)
# Ablation modes that skip CodeQL LSP MCP setup
_NO_LSP_MODES = ("no_tools", "no_lsp")

MODELS = {
    "sonnet-4": "claude-sonnet-4-20250514",
    "sonnet-4.5": "claude-sonnet-4-5-20250929",
    # Routed through the Anthropic-compatible proxy configured in ~/.claude/settings.json.
    # The [1M] selector asks for the 1M-token context window (200k without it).
    "deepseek-v4.1-flash-itkk": "deepseek-v4.1-flash-itkk[1M]",
    "deepseek-v4.1-flash-ark-eco": "deepseek-v4.1-flash-ark-eco[1M]",
    "deepseek-v4.1-flash-ark": "deepseek-v4.1-flash-ark[1M]",
    "deepseek-v4.1-flash-261214-ark": "deepseek-v4.1-flash-261214-ark[1M]",
}


class ClaudeBackend(AgentBackend):
    session_timeout_sec = 3600

    def __init__(self, model: str, logger, ablation_mode: str = "full"):
        super().__init__(model, logger, ablation_mode=ablation_mode)
        self.cli_path = os.environ.get(
            "CLAUDE_CODE_PATH", shutil.which("claude") or "claude"
        )

    @property
    def isolates_workspace_reads(self) -> bool:
        """Claude uses per-run permission rules plus a PreToolUse path guard."""
        return True

    def get_tool_prefix(self) -> str:
        return "mcp__chroma__"

    def get_codeql_tool_prefix(self) -> str:
        return "mcp__codeql__"

    @staticmethod
    def extract_text_output(stdout: str) -> str:
        """Extract the final assistant text from claude --output-format json output."""
        try:
            objs = json.loads(stdout)
            if not isinstance(objs, list):
                return stdout
            for obj in reversed(objs):
                if obj.get("type") == "assistant":
                    blocks = obj.get("message", {}).get("content", [])
                    text_parts = [b["text"] for b in blocks if b.get("type") == "text"]
                    if text_parts:
                        return "\n".join(text_parts).strip()
        except Exception:
            pass
        return stdout

    def _parse_result_object(self, stdout: str) -> Optional[Dict]:
        """Return the CLI's final ``result`` object, or None if the output isn't JSON.

        Without --verbose the CLI prints one object; with --verbose it prints an
        array of stream events whose last ``type == "result"`` entry carries the
        session totals.
        """
        try:
            parsed = json.loads(stdout)
        except (ValueError, TypeError):
            return None

        if isinstance(parsed, dict):
            return parsed if parsed.get("type") == "result" or "usage" in parsed else None
        if isinstance(parsed, list):
            for entry in reversed(parsed):
                if isinstance(entry, dict) and entry.get("type") == "result":
                    return entry
        return None

    @staticmethod
    def _model_from_result(result: Dict) -> str:
        """Pick the model that produced the usage record.

        modelUsage is keyed by the CLI's normalized model ID; the canonicalModel
        field preserves it when the key has been rewritten.
        """
        model_usage = result.get("modelUsage") or {}
        if not model_usage:
            return ""
        if len(model_usage) == 1:
            entry = next(iter(model_usage.values()))
            return entry.get("canonicalModel") or next(iter(model_usage))
        # Multiple models in one session: report the one with the largest spend.
        key, entry = max(model_usage.items(), key=lambda kv: kv[1].get("costUSD", 0))
        return entry.get("canonicalModel") or key

    @staticmethod
    def _cli_version_from_trace(stdout: str) -> Optional[str]:
        match = re.search(r'"claude_code_version"\s*:\s*"([^"]+)"', stdout[:32768])
        return match[1] if match else None

    def parse_usage(self, stdout: str) -> Dict:
        usage = {
            "total_cost_usd": 0.0,
            "total_cost_cny": None,
            "reported_cost_usd": 0.0,
            "cost_source": "none",
            "total_input_tokens": 0,
            "total_cache_creation_tokens": 0,
            "total_cache_read_tokens": 0,
            "total_output_tokens": 0,
            "sessions_count": 0,
            "parsing_errors": [],
        }

        result = self._parse_result_object(stdout)
        if result is not None:
            tokens = result.get("usage") or {}
            usage["total_input_tokens"] = int(tokens.get("input_tokens", 0))
            usage["total_cache_creation_tokens"] = int(tokens.get("cache_creation_input_tokens", 0))
            usage["total_cache_read_tokens"] = int(tokens.get("cache_read_input_tokens", 0))
            usage["total_output_tokens"] = int(tokens.get("output_tokens", 0))
            usage["reported_cost_usd"] = float(result.get("total_cost_usd") or 0.0)
            usage["sessions_count"] = 1

            model = self._model_from_result(result)
            computed = compute_cost(
                model,
                usage["total_input_tokens"],
                usage["total_cache_read_tokens"],
                usage["total_cache_creation_tokens"],
                usage["total_output_tokens"],
            )
            if computed is not None:
                # The CLI prices unrecognized models at an unrelated list rate.
                usage["total_cost_cny"] = computed
                usage["cost_source"] = "pricing_table"
            else:
                usage["total_cost_usd"] = usage["reported_cost_usd"]
                usage["cost_source"] = "cli_reported"

            amount = (f"{computed:.6f} CNY" if computed is not None
                      else f"${usage['total_cost_usd']:.6f} (CLI estimate)")
            self.logger.info(
                f"Parsed API usage for {model or 'unknown model'}: cost {amount}, "
                f"tokens in={usage['total_input_tokens']}, "
                f"cache_read={usage['total_cache_read_tokens']}, "
                f"cache_write={usage['total_cache_creation_tokens']}, "
                f"out={usage['total_output_tokens']}"
            )
            return usage

        # Fallback for output the JSON parser could not handle (truncated or
        # reformatted by a CLI upgrade): scrape the regex shape the CLI emitted.
        try:
            pattern = (
                r'"total_cost_usd":([0-9.]+),"usage":\{'
                r'"input_tokens":([0-9]+),'
                r'"cache_creation_input_tokens":([0-9]+),'
                r'"cache_read_input_tokens":([0-9]+),'
                r'"output_tokens":([0-9]+)[^}]*\}'
            )
            matches = re.findall(pattern, stdout)
            if matches:
                for m in matches:
                    try:
                        usage["reported_cost_usd"] += float(m[0])
                        usage["total_input_tokens"] += int(m[1])
                        usage["total_cache_creation_tokens"] += int(m[2])
                        usage["total_cache_read_tokens"] += int(m[3])
                        usage["total_output_tokens"] += int(m[4])
                        usage["sessions_count"] += 1
                    except (ValueError, IndexError) as e:
                        usage["parsing_errors"].append(f"Error parsing match {m}: {e}")

                # The regex cannot recover the model the CLI billed for, so price
                # against the model this backend was asked to run.
                computed = compute_cost(
                    self.model,
                    usage["total_input_tokens"],
                    usage["total_cache_read_tokens"],
                    usage["total_cache_creation_tokens"],
                    usage["total_output_tokens"],
                )
                if computed is not None:
                    usage["total_cost_cny"] = computed
                    usage["cost_source"] = "pricing_table"
                else:
                    usage["total_cost_usd"] = usage["reported_cost_usd"]
                    usage["cost_source"] = "cli_reported"

                self.logger.info(
                    f"Parsed {usage['sessions_count']} API usage entries from regex fallback, "
                    f"total cost: {computed:.6f} CNY" if computed is not None else
                    f"CLI USD estimate: ${usage['total_cost_usd']:.6f}"
                )
            else:
                self.logger.warning("No Claude API usage data found in output")
                usage["parsing_errors"].append("No usage pattern matches found")
        except Exception as e:
            self.logger.error(f"Error parsing Claude API usage: {e}")
            usage["parsing_errors"].append(f"General parsing error: {e}")

        return usage

    def setup_workspace(self, output_dir: str, task) -> Optional[str]:
        """Generate MCP desktop config + register project-scoped MCP servers."""
        cve_workspace_path = getattr(task, "cve_workspace_path", None)
        self._cve_workspace_path = (
            os.path.realpath(cve_workspace_path)
            if cve_workspace_path
            else None
        )
        private_policy_dir = getattr(task, "controller_private_dir", None)
        if not private_policy_dir:
            raise RuntimeError("Controller-private policy directory is required.")
        self._runtime_policy_path = self._generate_runtime_policy(private_policy_dir)
        if self.ablation_mode in _NO_CHROMA_MODES:
            # Remove any existing .mcp.json so no MCP tools are available
            mcp_json = os.path.join(output_dir, ".mcp.json")
            if os.path.exists(mcp_json):
                os.remove(mcp_json)
            self.logger.info(f"Ablation mode '{self.ablation_mode}': skipping all MCP setup")
            return None

        config_path = self._generate_mcp_config(output_dir)
        self._mcp_config_path = config_path
        if self.ablation_mode not in _NO_LSP_MODES:
            self._setup_project_scoped_codeql(output_dir)
        else:
            self.logger.info(f"Ablation mode '{self.ablation_mode}': skipping CodeQL LSP MCP setup")
        self._setup_project_scoped_chroma(output_dir)
        return config_path

    async def execute_prompt(
        self,
        prompt: str,
        env: dict,
        cwd: str,
        phase_name: str,
    ) -> Dict:
        """Execute a single Claude Code context window."""
        model_id = MODELS.get(self.model, self.model)
        env = self._runtime_env_for_cli(env)
        cve_workspace_path = getattr(self, "_cve_workspace_path", None)
        env["QLCODER_AGENT_RESULTS_DIR"] = os.path.realpath(cwd)
        env["QLCODER_AGENT_CVE_DIR"] = cve_workspace_path or ""

        allowed_tools, disallowed_tools = self._get_tool_flags()
        allowed_tools = self._scoped_file_permissions(
            allowed_tools, cwd, cve_workspace_path
        )
        cmd = [
            self.cli_path,
            "--print",
            "--output-format", "stream-json",
            "--model", model_id,
            "--max-turns", "50",
            "--verbose",
            "--permission-mode", "dontAsk",
            "--permission-prompts", "none",
            "--allowedTools", allowed_tools,
        ]
        runtime_policy_path = getattr(self, "_runtime_policy_path", None)
        if runtime_policy_path:
            cmd += ["--settings", runtime_policy_path]
        mcp_config_path = getattr(self, "_mcp_config_path", None)
        if mcp_config_path:
            cmd += ["--mcp-config", mcp_config_path, "--strict-mcp-config"]
        if disallowed_tools:
            cmd += ["--disallowedTools", disallowed_tools]

        stdout_path = os.path.join(cwd, f"{phase_name}_events.jsonl")
        stderr_path = os.path.join(cwd, f"{phase_name}_stderr.txt")

        async def save_stream(reader, path):
            with open(path, "wb") as stream:
                while chunk := await reader.read(65536):
                    stream.write(chunk)
                    stream.flush()

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                env=env,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=cwd,
            )

            completion = asyncio.gather(
                save_stream(process.stdout, stdout_path),
                save_stream(process.stderr, stderr_path),
                process.wait(),
            )
            timed_out = False
            try:
                process.stdin.write(prompt.encode())
                process.stdin.close()
                await asyncio.wait_for(asyncio.shield(completion), timeout=self.session_timeout_sec)
            except asyncio.TimeoutError:
                timed_out = True
                if process.returncode is None:
                    process.kill()
                # A descendant can keep inherited pipes open after Claude exits.
                try:
                    await asyncio.wait_for(completion, timeout=5)
                except asyncio.TimeoutError:
                    pass
            trace = Path(stdout_path).read_text(encoding="utf-8", errors="replace")
            events = parse_cli_trace(trace)
            # Keep the established JSON-array output for prompts and the trace viewer.
            stdout_str = json.dumps(events, ensure_ascii=False) if events else trace
            stderr_str = Path(stderr_path).read_text(encoding="utf-8", errors="replace")
            if timed_out:
                stderr_str += f"\nClaude session exceeded {self.session_timeout_sec} seconds"
            api_usage = self.parse_usage(stdout_str)
            raw_result = self._parse_result_object(stdout_str) or {}
            raw_usage = raw_result.get("usage")
            reasoning = (raw_usage or {}).get("output_tokens_details") or {}
            model_usage = raw_result.get("modelUsage") or {}

            return {
                "stdout": stdout_str,
                "stderr": stderr_str,
                "returncode": 124 if timed_out else process.returncode,
                "api_usage": api_usage,
                "capture": {
                    "raw_usage": raw_usage,
                    "raw_model_usage": model_usage,
                    "actual_model": self._model_from_result(raw_result) or None,
                    "agent_turns": raw_result.get("num_turns"),
                    "duration_ms": raw_result.get("duration_ms"),
                    "duration_api_ms": raw_result.get("duration_api_ms"),
                    "reasoning_tokens": reasoning.get("thinking_tokens"),
                    "cli_reported_cost_usd": raw_result.get("total_cost_usd"),
                    "cli_result_subtype": raw_result.get("subtype"),
                    "cli_version": self._cli_version_from_trace(stdout_str),
                    "timed_out": timed_out,
                    "parsing_errors": api_usage["parsing_errors"],
                },
            }

        except Exception as e:
            self.logger.error(f"Claude execution failed: {e}")
            return {
                "stdout": "",
                "stderr": str(e),
                "returncode": 1,
                "api_usage": self.parse_usage(""),
            }

    @staticmethod
    def _runtime_env_for_cli(base_env: dict) -> dict:
        """Carry provider routing into the child process without exposing settings.

        Some deployments keep the Anthropic-compatible endpoint and token in a
        user settings file, so the controller copies only provider runtime
        entries into the child process. The settings file itself is not exposed
        through the agent's file-access policy.
        """
        runtime_env = dict(base_env)
        settings_path = os.environ.get(
            "CLAUDE_SETTINGS_PATH",
            os.path.expanduser("~/.claude/settings.json"),
        )
        try:
            with open(settings_path, encoding="utf-8") as settings_file:
                settings = json.load(settings_file)
            for name, value in settings.get("env", {}).items():
                if name.startswith(("ANTHROPIC_", "CLAUDE_CODE_")):
                    runtime_env.setdefault(name, str(value))
        except (OSError, ValueError, TypeError):
            pass
        return runtime_env

    @staticmethod
    def _absolute_rule(tool: str, path: str) -> str:
        # Claude permission syntax uses a double slash for filesystem-absolute
        # paths: Read(//root/project/**), not Read(/root/project/**).
        normalized = os.path.realpath(path).replace(os.sep, "/")
        return f"{tool}(/" + normalized + "/**)"

    def _scoped_file_permissions(
        self, allowed_tools: str, results_dir: str, cve_dir: Optional[str]
    ) -> str:
        rules = [rule for rule in allowed_tools.split(",") if rule]
        rules.append(self._absolute_rule("Read", results_dir))
        rules.append(self._absolute_rule("Edit", results_dir))
        if cve_dir:
            rules.append(self._absolute_rule("Read", cve_dir))
        return ",".join(rules)

    def _generate_runtime_policy(self, private_policy_dir: str) -> str:
        """Create a controller-owned hook policy for this Claude invocation."""
        policy_dir = os.path.join(private_policy_dir, "agent_policy")
        os.makedirs(policy_dir, exist_ok=True)
        policy_path = os.path.join(policy_dir, "agent_path_policy.json")
        guard_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "claude_path_guard.py")
        )
        policy = {
            "permissions": {
                "denyInsteadOfPrompting": True,
                "disableBypassPermissionsMode": "disable",
                "disableAutoMode": "disable",
            },
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": (
                            "Read|Glob|Grep|Edit|Write|NotebookEdit|Bash|PowerShell|"
                            "mcp__codeql__.*"
                        ),
                        "hooks": [
                            {
                                "type": "command",
                                "command": sys.executable,
                                "args": [guard_path],
                                "timeout": 10,
                            }
                        ],
                    }
                ]
            },
        }
        with open(policy_path, "w") as policy_file:
            json.dump(policy, policy_file, indent=2)
        return policy_path

    def _get_tool_flags(self) -> tuple:
        """Return (allowed_tools_str, disallowed_tools_str) for the current ablation mode."""
        chroma_disallow = (
            "mcp__chroma__chroma_list_collections,"
            "mcp__chroma__chroma_modify_collection,"
            "mcp__chroma__chroma_delete_collection,"
            "mcp__chroma__chroma_add_documents,"
            "mcp__chroma__chroma_update_documents,"
            "mcp__chroma__chroma_delete_documents"
        )
        base_disallow = (
            "WebSearch,WebFetch,Bash,PowerShell,"
            "mcp__codeql__codeql_open_file,mcp__codeql__codeql_set_workspace,"
            f"{chroma_disallow}"
        )

        # Do not expose CodeQL MCP operations that can retarget the language
        # server or open arbitrary host files. Query editing and diagnostics
        # remain available for candidate queries under results/.
        codeql_safe = ",".join([
            "mcp__codeql__codeql_complete",
            "mcp__codeql__codeql_definition",
            "mcp__codeql__codeql_diagnostics",
            "mcp__codeql__codeql_format",
            "mcp__codeql__codeql_hover",
            "mcp__codeql__codeql_references",
            "mcp__codeql__codeql_status",
            "mcp__codeql__codeql_update_file",
            "mcp__codeql__codeql_validate",
        ])

        if self.ablation_mode == "no_tools":
            return "TodoWrite", "WebSearch,WebFetch,Bash,PowerShell"
        elif self.ablation_mode == "no_lsp":
            return "mcp__chroma,TodoWrite", base_disallow
        else:
            # full, no_docs, no_ast — full MCP access; prompt controls behaviour
            return f"mcp__chroma,{codeql_safe},TodoWrite", base_disallow

    # Prompt generation

    def create_phase1_prompt(self, task) -> str:
        if self.ablation_mode in ("no_tools", "no_docs"):
            return prompts.phase1_no_docs(task)
        return prompts.phase1_full(task)

    def create_phase3_initial_prompt(self, task, use_cache: bool, collection_name: str,
                                     phase1_output: str = "") -> str:
        if self.ablation_mode == "no_tools":
            return prompts.phase3_no_tools(task, phase1_output=phase1_output)
        elif self.ablation_mode == "no_lsp":
            return prompts.phase3_no_lsp(task, use_cache, collection_name)
        elif self.ablation_mode == "no_docs":
            return prompts.phase3_no_docs(task, use_cache, collection_name)
        elif self.ablation_mode == "no_ast":
            return prompts.phase3_no_ast(task, use_cache, collection_name)
        else:
            return prompts.phase3_full(task, use_cache=use_cache, collection_name=collection_name)

    def create_refinement_prompt(self, task, previous_feedback: str,
                                 iteration: int, collection_name: str) -> str:
        if self.ablation_mode == "no_tools":
            return prompts.refinement_no_tools(task, previous_feedback, iteration)
        elif self.ablation_mode == "no_lsp":
            return prompts.refinement_no_lsp(task, previous_feedback, iteration, collection_name)
        elif self.ablation_mode == "no_docs":
            return prompts.refinement_no_docs(task, previous_feedback, iteration, collection_name)
        elif self.ablation_mode == "no_ast":
            return prompts.refinement_no_ast(task, previous_feedback, iteration, collection_name)
        else:
            return prompts.refinement_full(task, previous_feedback, iteration, collection_name)

    # Claude-specific helpers

    def _generate_mcp_config(self, working_dir: str) -> str:
        """Generate MCP desktop config JSON from environment variables."""
        config = {
            "mcpServers": {
                "chroma": {
                    "command": "uvx",
                    "args": self._chroma_mcp_args()[1:],
                },
                "codeql": {
                    "command": "node",
                    "args": [CODEQL_MCP_PATH],
                },
            }
        }

        config_dir = os.path.join(working_dir, "mcp_configs")
        os.makedirs(config_dir, exist_ok=True)
        config_path = os.path.join(config_dir, "claude_desktop_config.json")
        with open(config_path, "w") as f:
            json.dump(config, f, indent=2)

        self.logger.info(f"Generated MCP config at {config_path}")
        return config_path

    @staticmethod
    def _chroma_mcp_args() -> list[str]:
        """Build the one canonical Chroma MCP command used by all configs."""
        args = [
            "uvx",
            "--with", "pydantic==2.10.6",
            "--with", "numpy==2.5.5",
            "--with", "fastavro==1.14.0",
            "chroma-mcp==0.2.6",
            "--client-type", "http",
            "--host", CHROMA_HOST,
            "--port", str(CHROMA_PORT),
            "--ssl", "false",
        ]
        if CHROMA_AUTH_TOKEN:
            args.extend(["--custom-auth-credentials", CHROMA_AUTH_TOKEN])
        return args

    @staticmethod
    def _validate_chroma_server() -> None:
        """Fail before model execution when the configured server is unavailable."""
        url = f"http://{CHROMA_HOST}:{CHROMA_PORT}/api/v2/heartbeat"
        headers = {}
        if CHROMA_AUTH_TOKEN:
            headers["Authorization"] = f"Bearer {CHROMA_AUTH_TOKEN}"
        try:
            request = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(request, timeout=3) as response:
                if response.status != 200:
                    raise ConnectionError(f"Heartbeat returned HTTP {response.status}")
        except Exception as exc:
            raise ConnectionError(
                f"Chroma server is unavailable at http://{CHROMA_HOST}:{CHROMA_PORT}. "
                f"Start it with 'chroma run --path {CHROMA_DB_PATH}'."
            ) from exc

    def _setup_project_scoped_codeql(self, workspace_dir: str):
        """Register project-scoped CodeQL MCP server."""
        if not os.path.isfile(CODEQL_MCP_PATH):
            raise FileNotFoundError(
                f"CodeQL MCP entry point not found: {CODEQL_MCP_PATH}. "
                "Build codeql-lsp-mcp or set CODEQL_MCP_PATH."
            )

        original_cwd = os.getcwd()
        os.chdir(workspace_dir)
        try:
            self.logger.info("Setting up project-scoped CodeQL MCP server...")
            result = subprocess.run(
                [
                    self.cli_path, "mcp", "add", "codeql",
                    "--scope", "project",
                    "node",
                    CODEQL_MCP_PATH,
                ],
                capture_output=True, text=True, timeout=30,
            )
            if result.returncode != 0:
                raise RuntimeError(f"CodeQL MCP registration failed: {result.stderr.strip()}")
            self.logger.info("CodeQL MCP configured")

            if not os.path.exists(".mcp.json"):
                raise RuntimeError("CodeQL MCP registration did not create .mcp.json")
            with open(".mcp.json") as f:
                project_config = json.load(f)
            if "codeql" not in project_config.get("mcpServers", {}):
                raise RuntimeError("CodeQL MCP is missing from .mcp.json")
            self.logger.info("Project-scoped CodeQL MCP configured successfully")
            self.logger.debug(f"MCP config: {project_config}")
        finally:
            os.chdir(original_cwd)

    def _setup_project_scoped_chroma(self, workspace_dir: str):
        """Register project-scoped Chroma MCP server (HTTP client)."""
        if not shutil.which("uvx"):
            raise FileNotFoundError("uvx is required to start chroma-mcp")
        self._validate_chroma_server()

        original_cwd = os.getcwd()
        os.chdir(workspace_dir)
        try:
            self.logger.info("Setting up project-scoped Chroma MCP server...")
            chroma_command = self._chroma_mcp_args()
            result = subprocess.run(
                [
                    self.cli_path, "mcp", "add", "chroma",
                    "--scope", "project", "--",
                    *chroma_command,
                ],
                capture_output=True, text=True, timeout=30,
            )
            if result.returncode != 0:
                raise RuntimeError(f"Chroma MCP registration failed: {result.stderr.strip()}")
            self.logger.info("Chroma MCP configured with HTTP client")

            if not os.path.exists(".mcp.json"):
                raise RuntimeError("Chroma MCP registration did not create .mcp.json")
            with open(".mcp.json") as f:
                project_config = json.load(f)
            if "chroma" not in project_config.get("mcpServers", {}):
                raise RuntimeError("Chroma MCP is missing from .mcp.json")
            self.logger.info("Project-scoped Chroma MCP configured successfully")
            self.logger.debug(f"MCP config: {project_config}")
        finally:
            os.chdir(original_cwd)
