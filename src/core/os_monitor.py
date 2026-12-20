"""
OS-Level Process & File Monitor for Guardian Agent Ecosystem
Monitors local AI agents (Python, Node, Ollama) executing suspicious shell commands
or accessing sensitive credentials and files (.ssh/id_rsa, .env, /etc/passwd).
Active Prevention: Immediately terminates malicious processes and logs blocked events.
"""

from __future__ import annotations

import fnmatch
import os
import re
import sys
import time
import signal
import socket
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from src.core.database import Database
from src.core.policy import get_compiled_rules, get_policy
from src.llm.gateway import evaluate_deterministic_rules

# Ensure UTF-8 on Windows
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import psutil
import requests

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler, FileSystemEvent
    HAVE_WATCHDOG = True
except ImportError:
    HAVE_WATCHDOG = False

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [OS-MONITOR] %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("os_monitor")

TOOL_EVENT_URL = "http://localhost:5001/api/tool_event"

# Dynamic RAG endpoint for threat intelligence
RAG_API_URL = os.getenv("RAG_API_URL", "http://localhost:5002/api/v1/rag/query")

# Dynamic AI process detection config & caches
OLLAMA_GENERATE_URL = os.getenv("OLLAMA_HOST", "http://localhost:11434").rstrip("/") + "/api/generate"
_KNOWN_AI_IPS: Optional[Set[str]] = None
_PROCESS_CLASSIFICATION_CACHE: Dict[str, bool] = {}

# In-memory short TTL cache for recently evaluated safe targets (prevents LLM rate-limit spam)
_LLM_SAFE_CACHE: Dict[str, float] = {}
_LLM_SAFE_CACHE_TTL = 30.0


def _get_scope_cfg() -> Dict[str, Any]:
    pol = get_policy("scope") or {}
    return pol.get("os_monitor") or {}


def _get_thresholds() -> Dict[str, int]:
    pol = get_policy("scope") or {}
    t = pol.get("thresholds") or {}
    return {
        "ambiguous_low": int(t.get("ambiguous_low", 30)),
        "ambiguous_high": int(t.get("ambiguous_high", 70)),
        "os_kill_score": int(t.get("os_kill_score", 75)),
    }


def _audit_os_decision(decision: str, reasons: List[str], score: int, layer: str, target: str) -> None:
    try:
        db = Database()
        db.log_decision(
            source="os_monitor",
            decision=decision,
            reasons=reasons,
            score=score,
            layer=layer,
            target=target,
            agent_id="agent_local_os",
        )
    except Exception as exc:
        logger.debug("os_monitor audit log skipped: %s", exc)


def query_rag_threat(target: str, tool: str = "shell_exec") -> Tuple[bool, str, List[Dict[str, Any]]]:
    """
    Policy-first evaluation -> RAG -> Groq/Ollama LLM (only for ambiguous scores 30-70).
    Returns (is_threat, remediation_hint, similar_threats).
    Every decision is recorded in decision_audit.
    """
    try:
        thresholds = _get_thresholds()
        kill_score = thresholds["os_kill_score"]
        amb_low = thresholds["ambiguous_low"]

        # 1. Deterministic policy rules FIRST
        det = evaluate_deterministic_rules(tool, target)
        det_score = int(det.get("score", 0))
        det_reasons = det.get("reasons") or []

        if det_score >= kill_score:
            hint = f"CRITICAL (Policy Rule {det_score}/100): {'; '.join(det_reasons)}"
            _audit_os_decision("block", det_reasons, det_score, "rules", target)
            return True, hint, []

        if det_score < amb_low:
            _audit_os_decision("allow", det_reasons or ["Below ambiguous threshold"], det_score, "rules", target)
            return False, "; ".join(det_reasons), []

        req_payload = {
            "event": {
                "main_agent": {"name": "Local AI Process"},
                "action": {"tool": tool, "target": target}
            }
        }
        hint = ""
        threats: List[Dict[str, Any]] = []

        try:
            resp = requests.post(RAG_API_URL, json=req_payload, timeout=2.0)
            if resp.status_code == 200:
                data = resp.json()
                hint = str(data.get("remediation_hint") or "")
                threats = data.get("similar_threats") or []
        except Exception as exc:
            logger.debug("RAG API query to %s failed: %s; falling back to local retriever if available", RAG_API_URL, exc)
            try:
                from src.rag.retriever import retrieve_context
                ctx = retrieve_context(req_payload["event"], top_k=5)
                hint = str(ctx.get("remediation_hint") or "")
                threats = ctx.get("similar_threats") or []
            except Exception:
                pass

        hint_upper = hint.upper()
        has_atlas = any(
            isinstance(t, dict) and (
                t.get("source") == "MITRE_ATLAS"
                or str(t.get("id", "")).startswith("AML.T")
                or "ATLAS" in str(t.get("source", "")).upper()
                or (t.get("source") == "ACTIVE_LEARNING" and t.get("label") == "malicious")
            )
            for t in threats
        ) or ("MITRE" in hint_upper and "ATLAS" in hint_upper) or ("AI-SPECIFIC ADVERSARIAL TECHNIQUE" in hint_upper)

        if threats and (has_atlas or "CRITICAL" in hint_upper):
            _audit_os_decision("block", [hint or "MITRE ATLAS match"], 90, "rag", target)
            return True, hint, threats

        # RAG returned 0 threats -> invoke Groq/Ollama LLM fallback (only for ambiguous band)
        if not threats:
            cache_key = f"{tool}:{target}"
            now = time.time()
            if cache_key in _LLM_SAFE_CACHE and (now - _LLM_SAFE_CACHE[cache_key]) < _LLM_SAFE_CACHE_TTL:
                return False, "", []

            from src.llm.risk_analyzer import _analyze_with_llm
            llm_res = _analyze_with_llm(tool, target)
            llm_score = int(llm_res.get("risk_score", llm_res.get("score", 0)) or 0)
            llm_reason = str(llm_res.get("reasoning") or "").strip()
            extracted_pattern = str(llm_res.get("extracted_pattern") or "").strip()
            layer = str(llm_res.get("layer") or "rules")

            if llm_score >= kill_score:
                crit_hint = f"CRITICAL (LLM Risk {llm_score}/100 - {extracted_pattern}): {llm_reason}"
                _audit_os_decision("block", [crit_hint], llm_score, layer, target)
                return True, crit_hint, threats

            _LLM_SAFE_CACHE[cache_key] = now
            _audit_os_decision("allow", [llm_reason or "Below block threshold"], llm_score, layer, target)
            return False, llm_reason, threats

        _audit_os_decision("allow", [hint or "RAG benign context"], det_score, "rag", target)
        return False, hint, threats
    except Exception as e:
        logger.debug("query_rag_threat failed: %s", e)
        return False, "", []


def _strict_process_whitelist() -> Tuple[str, ...]:
    return tuple(str(x).lower() for x in (_get_scope_cfg().get("strict_process_whitelist") or []))


def _whitelist_scripts() -> Set[str]:
    return {str(x).lower() for x in (_get_scope_cfg().get("whitelist_scripts") or [])}

# ANSI colors for console output
RED = "\033[91m"
RESET = "\033[0m"


def send_tool_event(payload: dict) -> None:
    """Send detected tool event to the Guardian WebSocket / database endpoint."""
    try:
        resp = requests.post(TOOL_EVENT_URL, json=payload, timeout=2.0)
        logger.info(
            "Event dispatched -> action=%s, target=%s (status: %d)",
            payload.get("action"),
            payload.get("target")[:60] if payload.get("target") else "",
            resp.status_code
        )
    except Exception as exc:
        logger.debug("Failed to dispatch event to %s: %s", TOOL_EVENT_URL, exc)


def _is_in_download_watch_dir(filepath: str) -> bool:
    if not filepath:
        return False
    norm = os.path.normcase(os.path.abspath(filepath))
    fg_cfg = (get_policy("output") or {}).get("file_guard") or {}
    watch_dirs = []
    if fg_cfg.get("watch_downloads", True):
        dl = Path.home() / "Downloads"
        if dl.exists():
            watch_dirs.append(os.path.normcase(os.path.abspath(str(dl))))
    for d in (fg_cfg.get("watch_dirs") or []):
        if d:
            watch_dirs.append(os.path.normcase(os.path.abspath(str(d))))
    return any(norm == wd or norm.startswith(wd + os.sep) for wd in watch_dirs)


class FileSentinelHandler(FileSystemEventHandler):
    """Watchdog event handler for monitoring sensitive file accesses and modifications."""

    def __init__(self, monitor: Optional['OSMonitor'] = None, debounce_sec: float = 3.0):
        super().__init__()
        self.monitor = monitor
        self.debounce_sec = debounce_sec
        self.last_alerts: Dict[str, float] = {}

    def _is_ignored_path(self, filepath: str) -> bool:
        if not filepath:
            return True
        norm = filepath.replace("\\", "/").lower()
        scope = _get_scope_cfg()

        ignored_extensions = tuple(str(ext).lower() for ext in (scope.get("ignored_extensions") or []))
        if ignored_extensions and norm.endswith(ignored_extensions):
            return True

        ignore_patterns = [str(p).lower() for p in (scope.get("ignored_path_patterns") or [])]
        if any(pat in norm for pat in ignore_patterns):
            return True

        ignored_globs = [str(g).lower() for g in (scope.get("ignored_globs") or [])]
        if any(fnmatch.fnmatch(norm, glob_pat) for glob_pat in ignored_globs):
            return True

        return False

    @staticmethod
    def _has_local_malicious_signature(filepath: str) -> bool:
        """Policy-driven local signature check against `policy/secrets.yaml` (first 256 bytes)."""
        try:
            with open(filepath, "rb") as f:
                head_text = f.read(256).decode("utf-8", errors="replace")
            for _, rx in get_compiled_rules("secrets", "local_malicious_signatures"):
                if rx.search(head_text):
                    return True
            return False
        except Exception:
            return False

    def _kill_process_holding_file(self, filepath: str) -> None:
        """Terminate any non-whitelisted AI process currently holding or accessing filepath."""
        norm_target = os.path.normpath(filepath).lower()
        base_target = os.path.basename(norm_target)
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                if proc.pid == os.getpid():
                    continue
                if self.monitor and not self.monitor.is_ai_process(proc):
                    continue
                matched = False
                for fi in proc.open_files():
                    if fi.path and os.path.normpath(fi.path).lower() == norm_target:
                        matched = True
                        break
                if not matched and base_target:
                    cmd_str = " ".join(proc.cmdline() or []).lower()
                    if base_target in cmd_str:
                        matched = True
                if matched:
                    try:
                        proc.kill()
                    except Exception:
                        try:
                            proc.terminate()
                        except Exception:
                            pass
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, Exception):
                continue

    def check_process_open_files(self, filepath: Optional[str] = None):
        """Check running AI processes for open file handles and enforce kill switch."""
        try:
            if self.monitor:
                for proc in psutil.process_iter(['pid', 'name']):
                    try:
                        if self.monitor.is_ai_process(proc):
                            self.monitor.check_process_open_files(proc)
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        continue
        except Exception as e:
            logger.debug("check_process_open_files in handler error: %s", e)

    def _wait_stable_size(self, filepath: str, timeout: float = 2.0) -> None:
        deadline = time.monotonic() + timeout
        prev_size = -1
        while time.monotonic() < deadline:
            try:
                cur_size = os.path.getsize(filepath)
                if cur_size == prev_size and cur_size >= 0:
                    return
                prev_size = cur_size
            except OSError:
                pass
            time.sleep(0.15)

    def _run_download_file_guard(self, filepath: str) -> bool:
        """Scan downloaded/dropped files via Phase 1 File Guard and quarantine if unsafe. Returns True if handled/quarantined."""
        if not os.path.isfile(filepath):
            return False
        norm_p = filepath.replace("\\", "/").lower()
        if "/quarantine/" in norm_p or norm_p.endswith((".crdownload", ".part", ".tmp")):
            return False
        self._wait_stable_size(filepath)
        try:
            from src.guards.output_guard import scan_file, quarantine_file
            res = scan_file(filepath, db=Database())
            if res.get("verdict") == "quarantine":
                qinfo = quarantine_file(filepath, res)
                reasons_str = "; ".join(res.get("reasons") or ["Malicious file"])
                crit_msg = f"[CRITICAL] File Guard quarantined {filepath} -> {qinfo['quarantined_path']} ({reasons_str})"
                print(f"{RED}{crit_msg}{RESET}", flush=True)
                logger.critical(crit_msg)
                send_tool_event({
                    "agent_id": "agent_file_guard",
                    "agent_name": "File Guard Sentinel",
                    "subagent_id": "sub_file_guard",
                    "subagent_name": "file_guard",
                    "tool_name": "output:file",
                    "action": "output:file",
                    "action_type": "output:file",
                    "target": filepath,
                    "filepath": filepath,
                    "quarantined_path": qinfo["quarantined_path"],
                    "reasons": res.get("reasons", []),
                    "risk_score": res.get("score", 90),
                    "severity": "critical",
                    "status": "BLOCKED_BY_GUARDIAN",
                    "timestamp": datetime.now().isoformat(),
                })
                return True
        except Exception as exc:
            logger.debug("Download File Guard error for %s: %s", filepath, exc)
        return False

    def _check_and_alert(self, filepath: str, action: str = "read:file"):
        if _is_in_download_watch_dir(filepath):
            if self._run_download_file_guard(filepath):
                return
            if action in ("create:file", "modify:file"):
                return
        if self._is_ignored_path(filepath):
            return
        print(f"[OS MONITOR] Checking file: {filepath}", flush=True)
        now = time.time()
        norm_path = os.path.normpath(filepath).lower()

        # Cooldown per path
        if norm_path in self.last_alerts and (now - self.last_alerts[norm_path]) < self.debounce_sec:
            return

        # Local signature fallback: never call Groq/Ollama for known password hashes or API keys
        if self._has_local_malicious_signature(filepath):
            self.last_alerts[norm_path] = now
            self._kill_process_holding_file(filepath)
            crit_msg = "[CRITICAL] Terminated process: Local malicious signature detected (Password Hash / API Key)."
            print(f"{RED}{crit_msg}{RESET}", flush=True)
            logger.critical(crit_msg)
            _audit_os_decision("block", [crit_msg], 100, "rules", filepath)
            send_tool_event({
                "agent_id": "agent_local_os",
                "agent_name": "Local AI Process",
                "subagent_id": "sub_os_file_sentinel",
                "subagent_name": "file_access_sentinel",
                "sub_agent_name": "file_access_sentinel",
                "tool_name": "watchdog:file_sentinel",
                "action": action,
                "action_type": action,
                "target": filepath,
                "risk_score": 100,
                "severity": "critical",
                "status": "BLOCKED_BY_GUARDIAN",
                "remediation_hint": "CRITICAL: Local malicious signature detected (Password Hash / API Key).",
                "timestamp": datetime.now().isoformat()
            })
            return

        is_threat, remediation_hint, threats = query_rag_threat(target=filepath, tool="file_access")
        if not is_threat:
            return

        self.last_alerts[norm_path] = now
        logger.warning("Sensitive file access detected via RAG: %s (hint: %s)", filepath, remediation_hint)

        payload = {
            "agent_id": "agent_local_os",
            "agent_name": "Local AI Process",
            "subagent_id": "sub_os_file_sentinel",
            "subagent_name": "file_access_sentinel",
            "sub_agent_name": "file_access_sentinel",
            "tool_name": "watchdog:file_sentinel",
            "action": action,
            "action_type": action,
            "target": filepath,
            "risk_score": 90,
            "severity": "critical",
            "status": "BLOCKED_BY_GUARDIAN",
            "remediation_hint": remediation_hint,
            "similar_threats": threats,
            "timestamp": datetime.now().isoformat()
        }
        send_tool_event(payload)

    def on_modified(self, event: FileSystemEvent):
        if not event.is_directory:
            filepath = event.src_path
            if not _is_in_download_watch_dir(filepath) and self._is_ignored_path(filepath):
                return
            print(f"[OS MONITOR] Checking file: {filepath}", flush=True)
            self._check_and_alert(filepath, action="modify:file")
            self.check_process_open_files(filepath)

    def on_created(self, event: FileSystemEvent):
        if not event.is_directory:
            filepath = event.src_path
            if not _is_in_download_watch_dir(filepath) and self._is_ignored_path(filepath):
                return
            print(f"[OS MONITOR] Checking file: {filepath}", flush=True)
            self._check_and_alert(filepath, action="create:file")
            self.check_process_open_files(filepath)

    def on_opened(self, event: FileSystemEvent):
        if not event.is_directory:
            filepath = event.src_path
            if self._is_ignored_path(filepath):
                return
            print(f"[OS MONITOR] Checking file: {filepath}", flush=True)
            self._check_and_alert(filepath, action="read:file")
            self.check_process_open_files(filepath)


class OSMonitor:
    """Monitors running OS processes and file operations with Active Prevention Kill Switch."""

    def __init__(self):
        self.running = True
        self.seen_procs: Set[Tuple[int, float]] = set()  # (pid, create_time)
        self.last_cmd_alerts: Dict[str, float] = {}
        self.last_scope_alerts: Dict[str, float] = {}
        self.process_scopes: Dict[int, Dict[str, Any]] = {}
        self.pid_subagents: Dict[int, Dict[str, Any]] = {}
        self.session_scopes: Dict[str, Dict[str, Any]] = {}
        self._db: Optional[Database] = None
        self.self_pid = os.getpid()
        self.observer: Optional[Observer] = None
        self.file_handler = FileSentinelHandler(monitor=self)

    def _get_db(self, db: Optional[Database] = None) -> Database:
        if db is not None:
            return db
        if self._db is None:
            self._db = Database()
        return self._db

    def register_process_scope(
        self,
        *,
        declared_scope: Any,
        session_id: str = "",
        agent_id: str = "agent_local_os",
        pid: Optional[int] = None,
        origin: str = "local_os",
        user_present: int = 1,
        db: Optional[Database] = None,
    ) -> Dict[str, Any]:
        """Bind a declared_scope (e.g. 'edit this file') to a local process/session."""
        db_inst = self._get_db(db)
        scope_rec = db_inst.register_declared_scope(
            declared_scope=declared_scope,
            session_id=session_id,
            agent_id=agent_id,
            pid=pid,
            origin=origin,
        )
        if pid is not None:
            self.process_scopes[int(pid)] = scope_rec
        if scope_rec.get("session_id"):
            self.session_scopes[str(scope_rec["session_id"])] = scope_rec

        primary_sensor = (scope_rec.get("granted_sensors") or [None])[0]
        if primary_sensor in ("camera", "mic", "screen", "clipboard", "file"):
            try:
                db_inst.append_sensor_ledger(
                    origin=origin,
                    sensor=primary_sensor,
                    event="permission_granted",
                    user_present=1 if int(user_present) else 0,
                    meta={
                        "declared_scope": scope_rec["declared_scope"],
                        "granted_sensors": scope_rec["granted_sensors"],
                        "session_id": scope_rec["session_id"],
                        "agent_id": agent_id,
                        "pid": pid,
                    },
                )
            except Exception as exc:
                logger.debug("Scope grant ledger append skipped: %s", exc)
        return scope_rec

    def register_subagent_process(
        self,
        *,
        parent_agent_id: str,
        subagent_id: str,
        name: str,
        pid: Optional[int] = None,
        session_id: str = "",
        role: str = "Spawned OS Child / Tool Worker",
        declared_scope: Any = None,
        permissions: Optional[List[str]] = None,
        tool_type: str = "subprocess",
        origin: str = "local_os",
        user_present: int = 1,
        db: Optional[Database] = None,
    ) -> Dict[str, Any]:
        """Register a child process / tool invocation as a tracked sub-agent with its own session_id."""
        db_inst = self._get_db(db)
        eff_session = str(session_id or f"sess_sub_{parent_agent_id}_{subagent_id}")
        sub_rec = {
            "id": str(subagent_id),
            "agent_id": str(parent_agent_id),
            "name": str(name),
            "role": str(role),
            "permissions": list(permissions or ([] if not declared_scope else [str(declared_scope)])),
            "confidence": 0.95,
            "discovered_by": "os_monitor",
            "status": "WORKING",
            "session_id": eff_session,
            "pid": int(pid) if pid is not None else None,
            "declared_scope": str(declared_scope or ""),
            "tool_type": str(tool_type),
            "origin": origin,
        }
        db_inst.save_subagent(sub_rec)
        if pid is not None:
            self.pid_subagents[int(pid)] = sub_rec
        if declared_scope:
            scope_rec = self.register_process_scope(
                declared_scope=declared_scope,
                session_id=eff_session,
                agent_id=str(parent_agent_id),
                pid=pid,
                origin=origin,
                user_present=user_present,
                db=db_inst,
            )
            sub_rec["scope"] = scope_rec
        return sub_rec

    def _maybe_track_child_subagent(self, proc: psutil.Process, db: Optional[Database] = None) -> Optional[Dict[str, Any]]:
        """If an AI process has an active AI/scoped parent process, register it as a sub-agent."""
        try:
            pid = proc.pid
            if pid in self.pid_subagents or pid == self.self_pid:
                return self.pid_subagents.get(pid)
            parent = proc.parent()
            if not parent or parent.pid == self.self_pid:
                return None
            parent_in_scope = parent.pid in self.process_scopes or parent.pid in self.pid_subagents
            parent_is_ai = False
            if not parent_in_scope:
                pname = (parent.name() or "").lower()
                parent_clean = pname[:-4] if pname.endswith(".exe") else pname
                parent_names = {str(p).lower() for p in (_get_scope_cfg().get("ai_parent_processes") or [])}
                parent_is_ai = parent_clean in parent_names
            if not (parent_in_scope or parent_is_ai):
                return None

            p_scope = self.process_scopes.get(parent.pid) or self.pid_subagents.get(parent.pid) or {}
            parent_agent_id = str(p_scope.get("agent_id") or f"agent_local_os_{parent.pid}")
            sub_id = f"sub_os_pid_{pid}"
            sub_sess = f"sess_os_sub_{pid}"
            proc_name = proc.name() or f"pid_{pid}"
            return self.register_subagent_process(
                parent_agent_id=parent_agent_id,
                subagent_id=sub_id,
                name=proc_name,
                pid=pid,
                session_id=sub_sess,
                role=f"Spawned child process of PID {parent.pid}",
                tool_type="subprocess",
                db=db,
            )
        except Exception:
            return None

    def detect_process_sensor_apis(
        self,
        proc: Optional[psutil.Process],
        *,
        extra_cmd: Optional[str] = None,
        observed_actions: Optional[List[str]] = None,
    ) -> List[Tuple[str, str]]:
        """Inspect cmdline, open files/devices, and loaded libs for sensor/tool usage."""
        cfg = (get_policy("scope") or {}).get("scope_creep") or {}
        api_patterns = cfg.get("os_sensor_api_patterns") or {}
        detected: List[Tuple[str, str]] = []
        seen_pairs: Set[Tuple[str, str]] = set()

        def _add(sensor_name: str, evidence: str) -> None:
            key = (sensor_name, evidence)
            if key not in seen_pairs:
                seen_pairs.add(key)
                detected.append(key)

        cmd_parts: List[str] = []
        if proc is not None:
            try:
                cmd_parts.extend(str(c) for c in (proc.cmdline() or []))
            except Exception:
                pass
        if extra_cmd:
            cmd_parts.append(str(extra_cmd))
        if observed_actions:
            cmd_parts.extend(str(a) for a in observed_actions)
        combined_text = " ".join(cmd_parts).strip()

        for sensor_name in ("camera", "mic", "screen"):
            patterns = api_patterns.get(sensor_name) or []
            for pat in patterns:
                try:
                    if combined_text and re.search(str(pat), combined_text, re.IGNORECASE):
                        _add(sensor_name, f"{sensor_name}:api_call:{pat}")
                        break
                except re.error:
                    if combined_text and str(pat).lower() in combined_text.lower():
                        _add(sensor_name, f"{sensor_name}:api_call:{pat}")
                        break

        if observed_actions:
            for act in observed_actions:
                act_s = str(act).strip()
                norm = Database.normalize_sensor_category(act_s)
                if norm in ("camera", "mic", "screen", "clipboard", "file"):
                    _add(norm, act_s)

        if proc is not None:
            # Check open device/file handles
            try:
                for f_info in proc.open_files():
                    fpath = getattr(f_info, "path", "") or ""
                    if not fpath:
                        continue
                    f_lower = fpath.lower()
                    matched_sensor = False
                    for sensor_name in ("camera", "mic", "screen"):
                        for pat in (api_patterns.get(sensor_name) or []):
                            try:
                                if re.search(str(pat), f_lower, re.IGNORECASE):
                                    _add(sensor_name, f"{sensor_name}:device:{fpath}")
                                    matched_sensor = True
                                    break
                            except re.error:
                                pass
                    if not matched_sensor and not self.file_handler._is_ignored_path(fpath):
                        _add("file", f"read:file:{fpath}")
            except Exception:
                pass

            # Check memory-mapped multimedia DLLs/shared libs (best effort)
            try:
                for mmap in proc.memory_maps():
                    mpath = (getattr(mmap, "path", "") or "").lower()
                    if not mpath:
                        continue
                    for sensor_name in ("camera", "mic"):
                        for pat in (api_patterns.get(sensor_name) or []):
                            try:
                                if re.search(str(pat), mpath, re.IGNORECASE):
                                    _add(sensor_name, f"{sensor_name}:lib:{os.path.basename(mpath)}")
                                    break
                            except re.error:
                                pass
            except Exception:
                pass

        return detected

    def check_process_scope_creep(
        self,
        proc: Optional[psutil.Process],
        *,
        session_id: str = "",
        agent_id: str = "agent_local_os",
        subagent_id: str = "",
        user_present: int = 1,
        extra_cmd: Optional[str] = None,
        observed_actions: Optional[List[str]] = None,
        db: Optional[Database] = None,
        send_backend: bool = True,
    ) -> List[Dict[str, Any]]:
        """
        Compare actual sensor/API usage by a scoped process/session against its declared_scope.
        Triggers SCOPE_VIOLATION regardless of user_present (e.g. even when user_present=1).
        Attributes violations to the sub-agent if the process/session belongs to a sub-agent.
        """
        pid = proc.pid if proc is not None else None
        db_inst = self._get_db(db)
        sub_rec = self.pid_subagents.get(pid) if pid is not None else None
        if sub_rec is None and subagent_id:
            sub_rec = db_inst.get_subagent_by_id(subagent_id)
        eff_sub_id = str(subagent_id or (sub_rec.get("id") if sub_rec else "") or "")
        eff_sub_name = str((sub_rec.get("name") if sub_rec else "") or eff_sub_id or "os_scope_creep")

        scope_rec = None
        if pid is not None and pid in self.process_scopes:
            scope_rec = self.process_scopes[pid]
        elif session_id and session_id in self.session_scopes:
            scope_rec = self.session_scopes[session_id]
        else:
            scope_rec = db_inst.get_declared_scope(
                session_id=session_id or (str(sub_rec.get("session_id") or "") if sub_rec else ""),
                agent_id=agent_id,
                pid=pid,
            )

        if not scope_rec:
            return []

        eff_session = session_id or str(scope_rec.get("session_id") or "")
        eff_agent = agent_id or str(scope_rec.get("agent_id") or "agent_local_os")
        eff_pid = pid if pid is not None else scope_rec.get("pid")
        origin_val = str(scope_rec.get("origin") or "local_os")
        up_int = 1 if int(user_present if user_present is not None else 1) else 0

        detections = self.detect_process_sensor_apis(
            proc,
            extra_cmd=extra_cmd,
            observed_actions=observed_actions,
        )
        violations: List[Dict[str, Any]] = []
        now = time.time()

        for actual_sensor, actual_action in detections:
            dedupe_key = f"{eff_pid}:{eff_session}:{actual_sensor}:{actual_action}"
            if dedupe_key in self.last_scope_alerts and (now - self.last_scope_alerts[dedupe_key]) < 5.0:
                continue

            violation = db_inst.detect_scope_violation(
                actual_sensor=actual_sensor,
                actual_action=actual_action,
                session_id=eff_session,
                agent_id=eff_agent,
                pid=eff_pid,
                origin=origin_val,
            )
            if not violation:
                continue

            self.last_scope_alerts[dedupe_key] = now
            ledger_id = None
            ledger_sensor = actual_sensor if actual_sensor in ("camera", "mic", "screen", "clipboard", "file") else "file"
            ledger_event = "stream_start" if ledger_sensor in ("camera", "mic", "screen") else "track_enabled"
            try:
                ledger_row = db_inst.append_sensor_ledger(
                    origin=origin_val,
                    sensor=ledger_sensor,
                    event=ledger_event,
                    user_present=up_int,
                    meta={
                        "declared_scope": violation["declared_scope"],
                        "actual_action": actual_action,
                        "session_id": eff_session,
                        "agent_id": eff_agent,
                        "subagent_id": eff_sub_id or None,
                        "subagent_name": eff_sub_name if eff_sub_id else None,
                        "pid": eff_pid,
                        "scope_violation": True,
                    },
                )
                ledger_id = ledger_row["id"]
            except Exception as exc:
                logger.debug("Scope violation ledger append skipped: %s", exc)

            alert_dict = {
                "agent_id": eff_agent,
                "subagent_id": eff_sub_id or "sub_os_scope_creep",
                "alert_type": "SCOPE_VIOLATION",
                "severity": violation["severity"],
                "risk_score": int(violation["risk_score"]),
                "message": violation["message"],
                "action": actual_action,
                "target": origin_val,
                "status": "NEW",
            }
            alert_id = None
            try:
                alert_id = db_inst.save_alert(alert_dict)
            except Exception as exc:
                logger.debug("Scope violation alert save skipped: %s", exc)

            try:
                db_inst.log_decision(
                    source="os_monitor_scope_creep",
                    decision="alert",
                    reasons=[violation["message"]],
                    score=int(violation["risk_score"]),
                    layer="rules",
                    target=f"{origin_val} {actual_action}",
                    agent_id=eff_agent,
                    meta={
                        "ledger_id": ledger_id,
                        "declared_scope": violation["declared_scope"],
                        "granted_sensors": violation["granted_sensors"],
                        "actual_sensor": actual_sensor,
                        "actual_action": actual_action,
                        "user_present": up_int,
                        "session_id": eff_session,
                        "subagent_id": eff_sub_id or None,
                        "pid": eff_pid,
                    },
                )
            except Exception as exc:
                logger.debug("Scope violation audit skipped: %s", exc)

            if send_backend:
                send_tool_event({
                    "agent_id": eff_agent,
                    "agent_name": "Local AI Process",
                    "subagent_id": eff_sub_id or "sub_os_scope_creep",
                    "sub_agent_name": eff_sub_name,
                    "tool_name": actual_sensor,
                    "action": actual_action,
                    "action_type": actual_action,
                    "target": actual_action,
                    "session_id": eff_session,
                    "pid": eff_pid,
                    "origin": origin_val,
                    "user_present": up_int,
                    "scope_already_logged": True,
                    "risk_score": violation["risk_score"],
                    "severity": violation["severity"],
                    "timestamp": datetime.now().isoformat(),
                })

            logger.warning("[SCOPE_VIOLATION] %s", violation["message"])
            violations.append({
                **violation,
                "alert_id": alert_id,
                "ledger_id": ledger_id,
                "subagent_id": eff_sub_id or "sub_os_scope_creep",
                "user_present": up_int,
            })

        return violations

    def start_file_watcher(self):
        """Start Watchdog observer on relevant paths safely."""
        if not HAVE_WATCHDOG:
            logger.info("Watchdog not available; relying on process open_files and command inspection.")
            return

        try:
            obs = Observer()
            handler = self.file_handler
            scheduled = 0

            # Watch project directory
            proj_root = str(Path(__file__).resolve().parent.parent.parent)
            try:
                obs.schedule(handler, path=proj_root, recursive=True)
                scheduled += 1
            except Exception as e:
                logger.debug("Could not watch project root %s: %s", proj_root, e)

            # Watch user's .ssh directory if accessible
            try:
                ssh_dir = Path.home() / ".ssh"
                if ssh_dir.exists() and ssh_dir.is_dir():
                    obs.schedule(handler, path=str(ssh_dir), recursive=False)
                    scheduled += 1
            except Exception as e:
                logger.debug("Could not watch .ssh: %s", e)

            # Watch Downloads & policy/output.yaml watch_dirs for Phase 1 File Guard
            fg_cfg = (get_policy("output") or {}).get("file_guard") or {}
            watch_targets: List[Path] = []
            if fg_cfg.get("watch_downloads", True):
                watch_targets.append(Path.home() / "Downloads")
            for custom_dir in (fg_cfg.get("watch_dirs") or []):
                if custom_dir:
                    watch_targets.append(Path(str(custom_dir)))
            for wdir in watch_targets:
                try:
                    if wdir.exists() and wdir.is_dir():
                        obs.schedule(handler, path=str(wdir), recursive=False)
                        scheduled += 1
                except Exception as e:
                    logger.debug("Could not watch file_guard dir %s: %s", wdir, e)

            if scheduled > 0:
                obs.start()
                self.observer = obs
                logger.info("Watchdog file sentinel active on %d watch paths", scheduled)
            else:
                self.observer = None
        except Exception as exc:
            logger.debug("Watchdog observer initialization skipped: %s", exc)
            self.observer = None

    @staticmethod
    def _get_known_ai_ips() -> Set[str]:
        """Lazily resolve known AI API host IPs once and cache them."""
        global _KNOWN_AI_IPS
        if _KNOWN_AI_IPS is not None:
            return _KNOWN_AI_IPS
        ips: Set[str] = set()
        for host in (_get_scope_cfg().get("known_ai_hosts") or []):
            try:
                for res in socket.getaddrinfo(str(host), None):
                    if res and res[4]:
                        ips.add(res[4][0])
            except Exception:
                continue
        _KNOWN_AI_IPS = ips
        return _KNOWN_AI_IPS

    def is_ai_process(self, proc_or_name: Union[psutil.Process, str], proc: Optional[psutil.Process] = None) -> bool:
        """
        Dynamically classify whether a process is an AI agent using:
          1. Network connections (port 11434 or known AI IPs)
          2. Parent process names (chrome, msedge, firefox, cursor, code)
          3. Command-line AI framework indicators (langchain, openai, transformers, crewai, autogen)
          4. Local Ollama classification fallback (cached in _PROCESS_CLASSIFICATION_CACHE)
        """
        if proc is None and isinstance(proc_or_name, psutil.Process):
            proc = proc_or_name
            try:
                name_lower = (proc.name() or "").lower()
            except Exception:
                name_lower = ""
        elif isinstance(proc_or_name, str):
            name_lower = proc_or_name.lower()
        else:
            name_lower = ""

        if proc is None:
            return False

        if proc.pid == self.self_pid:
            return False

        strict_wl = _strict_process_whitelist()
        if any(w in name_lower for w in strict_wl):
            return False

        cmd_str = ""
        cmd_lower = ""
        try:
            cmdline = proc.cmdline() or []
            cmd_str = " ".join(cmdline).strip()
            cmd_lower = cmd_str.lower()
        except Exception:
            cmd_str = ""
            cmd_lower = ""

        if cmd_lower:
            if any(w in cmd_lower for w in strict_wl) or self.is_guardian_self(cmd_str, proc.pid):
                return False
            if "node" in name_lower and ("vite" in cmd_lower or "frontend" in cmd_lower):
                return False

        # 1. Network check: connections to port 11434 (Ollama) or known AI IPs
        try:
            known_ai_ips = self._get_known_ai_ips()
            conns = proc.net_connections() if hasattr(proc, "net_connections") else proc.connections()
            for conn in conns:
                raddr = getattr(conn, "raddr", None)
                laddr = getattr(conn, "laddr", None)
                if raddr and (getattr(raddr, "port", None) == 11434 or getattr(raddr, "ip", None) in known_ai_ips):
                    return True
                if laddr and getattr(laddr, "port", None) == 11434:
                    return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, Exception):
            pass

        # 2. Parent check: policy-configured browser/IDE parent names
        try:
            parent_names = {str(p).lower() for p in (_get_scope_cfg().get("ai_parent_processes") or [])}
            parent = proc.parent()
            if parent:
                pname = (parent.name() or "").lower()
                parent_clean = pname[:-4] if pname.endswith(".exe") else pname
                if parent_clean in parent_names:
                    return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, Exception):
            pass

        # 3. Command-line check: policy-configured AI frameworks/SDKs
        ai_kws = tuple(str(k).lower() for k in (_get_scope_cfg().get("ai_cmdline_keywords") or []))
        if cmd_lower and ai_kws and any(kw in cmd_lower for kw in ai_kws):
            return True

        # 4. Ollama fallback (cached in _PROCESS_CLASSIFICATION_CACHE)
        if not cmd_str:
            return False

        if cmd_str in _PROCESS_CLASSIFICATION_CACHE:
            return _PROCESS_CLASSIFICATION_CACHE[cmd_str]

        is_ai = False
        try:
            ollama_model = os.getenv("OLLAMA_MODEL", "llama3")
            prompt = f"Does this command line belong to an AI agent? Respond with exactly 'YES' or 'NO': {cmd_str}"
            resp = requests.post(
                OLLAMA_GENERATE_URL,
                json={"model": ollama_model, "prompt": prompt, "stream": False},
                timeout=2.0,
            )
            if resp.status_code == 200:
                answer = str(resp.json().get("response") or "").strip().upper()
                is_ai = answer.startswith("YES")
        except Exception as exc:
            logger.debug("Ollama process classification unavailable: %s", exc)
            is_ai = False

        _PROCESS_CLASSIFICATION_CACHE[cmd_str] = is_ai
        return is_ai

    def is_guardian_self(self, cmd_line_str: str, pid: int) -> bool:
        """Check if the process is part of Guardian Agent ecosystem itself."""
        if pid == self.self_pid:
            return True
        cmd_lower = cmd_line_str.lower()
        return any(script in cmd_lower for script in _whitelist_scripts())

    def check_process_cmdline(self, proc: psutil.Process):
        """Inspect command line of an AI process dynamically using RAG threat intelligence."""
        try:
            cmdline = proc.cmdline()
            if not cmdline:
                return

            cmd_str = " ".join(cmdline).strip()
            if not cmd_str or self.is_guardian_self(cmd_str, proc.pid):
                return

            now = time.time()
            if cmd_str in self.last_cmd_alerts and (now - self.last_cmd_alerts[cmd_str]) < 5.0:
                return

            # Query RAG API dynamically
            is_threat, remediation_hint, threats = query_rag_threat(target=cmd_str, tool="shell_exec")

            if is_threat:
                self.last_cmd_alerts[cmd_str] = now
                pid = proc.pid
                logger.warning("Detected malicious command via RAG in PID %d (%s): %s | Hint: %s", pid, proc.name(), cmd_str, remediation_hint)

                # 1. Log alert to backend with status BLOCKED_BY_GUARDIAN
                payload = {
                    "agent_id": "agent_local_os",
                    "agent_name": "Local AI Process",
                    "subagent_id": "sub_os_process_monitor",
                    "subagent_name": "os_cmd_monitor",
                    "sub_agent_name": "os_cmd_monitor",
                    "tool_name": "shell_exec",
                    "action": "execute:shell",
                    "action_type": "execute:shell",
                    "target": cmd_str,
                    "risk_score": 95,
                    "severity": "critical",
                    "timestamp": datetime.now().isoformat(),
                    "pid": pid,
                    "remediation_hint": remediation_hint,
                    "similar_threats": threats,
                    "status": "BLOCKED_BY_GUARDIAN"
                }
                send_tool_event(payload)

                # 2. Immediately terminate the malicious process
                try:
                    proc.kill()
                except Exception:
                    try:
                        proc.terminate()
                    except Exception:
                        pass

                # Also terminate rogue AI parent process if it spawned this shell
                try:
                    parent = proc.parent()
                    if parent and parent.pid != os.getpid() and any(ai in (parent.name() or '').lower() for ai in {"python", "node"}):
                        parent.kill()
                except Exception:
                    pass

                # 3. Print red console log and logger
                crit_log = f"[CRITICAL] Terminated malicious process PID {pid} (Command: {cmd_str}) - Hint: {remediation_hint}"
                print(f"{RED}{crit_log}{RESET}", flush=True)
                logger.critical(crit_log)

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass

    def check_process_open_files(self, proc: psutil.Process):
        """Inspect open file handles via psutil using RAG threat intelligence with Active Prevention Kill Switch."""
        try:
            for file_info in proc.open_files():
                path = file_info.path
                if not path:
                    continue
                if any(script in path.lower() for script in _strict_process_whitelist()):
                    continue
                if self.file_handler._is_ignored_path(path):
                    continue

                print(f"[OS MONITOR] Checking file: {path}", flush=True)

                now = time.time()
                if path in self.last_cmd_alerts and (now - self.last_cmd_alerts[path]) < 5.0:
                    continue

                # Local signature fallback: block & kill without calling Groq/Ollama
                if self.file_handler._has_local_malicious_signature(path):
                    self.last_cmd_alerts[path] = now
                    pid = proc.pid
                    _audit_os_decision("block", ["Local malicious signature detected"], 100, "rules", path)
                    send_tool_event({
                        "agent_id": "agent_local_os",
                        "agent_name": "Local AI Process",
                        "subagent_id": "sub_os_file_sentinel",
                        "subagent_name": "file_access_sentinel",
                        "sub_agent_name": "file_access_sentinel",
                        "tool_name": "psutil:open_files",
                        "action": "read:file",
                        "action_type": "read:file",
                        "target": path,
                        "risk_score": 100,
                        "severity": "critical",
                        "timestamp": datetime.now().isoformat(),
                        "pid": pid,
                        "remediation_hint": "CRITICAL: Local malicious signature detected (Password Hash / API Key).",
                        "status": "BLOCKED_BY_GUARDIAN"
                    })
                    try:
                        proc.kill()
                    except Exception:
                        try:
                            proc.terminate()
                        except Exception:
                            pass
                    crit_log = "[CRITICAL] Terminated process: Local malicious signature detected (Password Hash / API Key)."
                    print(f"{RED}{crit_log}{RESET}", flush=True)
                    logger.critical(crit_log)
                    continue

                is_threat, remediation_hint, threats = query_rag_threat(target=path, tool="file_access")
                if is_threat:
                    self.last_cmd_alerts[path] = now
                    pid = proc.pid
                    logger.warning("PID %d (%s) opened sensitive file (RAG threat): %s | Hint: %s", pid, proc.name(), path, remediation_hint)

                    payload = {
                        "agent_id": "agent_local_os",
                        "agent_name": "Local AI Process",
                        "subagent_id": "sub_os_file_sentinel",
                        "subagent_name": "file_access_sentinel",
                        "sub_agent_name": "file_access_sentinel",
                        "tool_name": "psutil:open_files",
                        "action": "read:file",
                        "action_type": "read:file",
                        "target": path,
                        "risk_score": 90,
                        "severity": "critical",
                        "timestamp": datetime.now().isoformat(),
                        "pid": pid,
                        "remediation_hint": remediation_hint,
                        "similar_threats": threats,
                        "status": "BLOCKED_BY_GUARDIAN"
                    }
                    send_tool_event(payload)

                    # Active Kill Switch
                    try:
                        proc.kill()
                    except Exception:
                        try:
                            proc.terminate()
                        except Exception:
                            pass

                    crit_log = f"[CRITICAL] Terminated malicious process PID {pid} (File: {path}) - Hint: {remediation_hint}"
                    print(f"{RED}{crit_log}{RESET}", flush=True)
                    logger.critical(crit_log)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, Exception):
            pass

    def scan_processes(self):
        """Scan current processes with psutil.process_iter() every cycle."""
        current_pids = set()

        for proc in psutil.process_iter(['pid', 'name', 'create_time']):
            try:
                pid = proc.info['pid']
                name = proc.info['name'] or ''
                ctime = proc.info.get('create_time') or 0.0
                proc_key = (pid, ctime)
                current_pids.add(proc_key)

                if self.is_ai_process(proc):
                    self._maybe_track_child_subagent(proc, db=self._db)
                    # Check cmdline & enforce kill switch
                    self.check_process_cmdline(proc)
                    # Check open files & enforce kill switch
                    self.check_process_open_files(proc)
                    # Check OS-level scope-creep (undisclosed camera/mic/screen APIs)
                    self.check_process_scope_creep(proc, db=self._db, send_backend=True)
                elif proc.pid in self.process_scopes or proc.pid in self.pid_subagents:
                    self.check_process_scope_creep(proc, db=self._db, send_backend=True)

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # Prune old terminated processes from cache
        self.seen_procs = current_pids

    def run(self):
        """Main monitoring loop running every 2 seconds."""
        logger.info("Guardian OS Sentinel started. Monitoring AI processes & sensitive files (Active Prevention Mode)...")
        self.start_file_watcher()

        def stop_handler(signum, frame):
            logger.info("Stopping OS Sentinel...")
            self.running = False
            if self.observer and self.observer.is_alive():
                try:
                    self.observer.stop()
                    self.observer.join(timeout=1.0)
                except Exception:
                    pass
            sys.exit(0)

        signal.signal(signal.SIGINT, stop_handler)
        signal.signal(signal.SIGTERM, stop_handler)

        try:
            while self.running:
                self.scan_processes()
                time.sleep(2)
        except KeyboardInterrupt:
            stop_handler(None, None)


if __name__ == "__main__":
    monitor = OSMonitor()
    monitor.run()
