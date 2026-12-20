"""
Guardian Agent Ecosystem - Hardened Orchestration Entry Point

Features (Phase 0.1):
  - `python start_all.py --check` verifies .env keys, Ollama reachability, and target ports free.
  - Before launching, frees target ports (5000, 5001, 5002, 5003, 5173) by terminating stale
    python/node processes holding them.
  - Launches services sequentially with HTTP GET /health readiness waits (or process-alive checks
    for background daemons).
  - Prints a structured service status table and exits non-zero with a clear reason on failure.
"""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil
import requests
from dotenv import dotenv_values, load_dotenv

# Ensure UTF-8 output on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT_DIR = Path(__file__).resolve().parent
TARGET_PORTS = (5000, 5001, 5002, 5003, 5173)


def is_port_free(port: int, host: str = "127.0.0.1") -> bool:
    """Return True if TCP port is not bound or actively listening."""
    # Check active listeners via psutil first
    try:
        for conn in psutil.net_connections(kind="inet"):
            laddr = getattr(conn, "laddr", None)
            if laddr and getattr(laddr, "port", None) == port and conn.status in ("LISTEN", "NONE"):
                return False
    except Exception:
        pass

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        if s.connect_ex((host, port)) == 0:
            return False

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("0.0.0.0", port))
            return True
        except OSError:
            return False


def _kill_pid_tree(pid: int) -> None:
    if pid <= 0 or pid == os.getpid():
        return
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
        else:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
    except Exception:
        try:
            psutil.Process(pid).kill()
        except Exception:
            pass


def free_ports(ports: Tuple[int, ...] = TARGET_PORTS) -> List[str]:
    """
    Find and terminate stale python/node processes listening on any of `ports`.
    Returns list of descriptions of terminated processes.
    """
    port_set = set(ports)
    self_pid = os.getpid()
    killed: List[str] = []
    pids_to_kill: Dict[int, Tuple[str, int]] = {}

    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        conns = []

    for conn in conns:
        laddr = getattr(conn, "laddr", None)
        port = getattr(laddr, "port", None) if laddr else None
        pid = getattr(conn, "pid", None)
        if port not in port_set or not pid or pid == self_pid:
            continue
        try:
            proc = psutil.Process(pid)
            pname = (proc.name() or "").lower()
            is_python_or_node = any(tok in pname for tok in ("python", "node", "vite", "cmd"))
            # Avoid killing arbitrary browsers/editors if somehow listening on another interface
            if is_python_or_node:
                pids_to_kill[pid] = (proc.name(), port)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    for pid, (pname, port) in pids_to_kill.items():
        _kill_pid_tree(pid)
        killed.append(f"PID {pid} ({pname}) on :{port}")

    # Wait up to 4 seconds for OS sockets to release
    deadline = time.monotonic() + 4.0
    while time.monotonic() < deadline:
        if all(is_port_free(p) for p in ports):
            break
        time.sleep(0.2)

    return killed


def _tail_file(path: Path, max_lines: int = 12) -> str:
    try:
        if not path.exists():
            return ""
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-max_lines:])
    except Exception:
        return ""


def run_preflight_check(require_ollama: bool = False) -> int:
    """Verify .env keys, Ollama reachability, and target ports free. Prints clear table."""
    env_file = ROOT_DIR / ".env"
    load_dotenv(env_file)
    env_vals = dotenv_values(env_file) if env_file.exists() else {}

    groq_key = (os.getenv("GROQ_API_KEY") or env_vals.get("GROQ_API_KEY") or "").strip()
    ollama_host = (os.getenv("OLLAMA_HOST") or env_vals.get("OLLAMA_HOST") or "http://localhost:11434").strip().rstrip("/")
    ollama_model = (os.getenv("OLLAMA_MODEL") or env_vals.get("OLLAMA_MODEL") or "llama3").strip()

    ollama_ok = False
    ollama_detail = "unreachable"
    try:
        probe_host = ollama_host.replace("://localhost", "://127.0.0.1")
        r = requests.get(f"{probe_host}/api/tags", timeout=2.0)
        if r.status_code == 200:
            ollama_ok = True
            models = [m.get("name", "") for m in (r.json().get("models") or [])]
            ollama_detail = f"reachable ({len(models)} models; default={ollama_model})"
        else:
            ollama_detail = f"HTTP {r.status_code}"
    except Exception as exc:
        ollama_detail = f"unreachable ({type(exc).__name__})"

    port_results = {p: is_port_free(p) for p in TARGET_PORTS}
    ports_all_free = all(port_results.values())

    env_ok = env_file.exists() and bool(groq_key or ollama_ok)
    if not env_file.exists():
        env_detail = ".env missing"
    elif groq_key:
        env_detail = "GROQ_API_KEY set"
    else:
        env_detail = "GROQ_API_KEY missing"

    rows = [
        ("Environment (.env)", "PASS" if env_ok else "FAIL", env_detail),
        ("Groq Key", "PASS" if groq_key else "WARN", "configured" if groq_key else "not set (will rely on Ollama/rules)"),
        ("Ollama Reachable", "PASS" if ollama_ok else ("FAIL" if require_ollama else "WARN"), f"{ollama_host} -> {ollama_detail}"),
    ]
    for p in TARGET_PORTS:
        free = port_results[p]
        rows.append((f"Port {p}", "PASS" if free else "FAIL", "free" if free else "IN USE"))

    print("\n================ Guardian Pre-Flight Check (--check) ================")
    print(f"{'Check':<24} | {'Result':<6} | Detail")
    print("-" * 72)
    for name, status, detail in rows:
        print(f"{name:<24} | {status:<6} | {detail}")
    print("=" * 72)

    critical_ok = env_ok and ports_all_free and (ollama_ok if require_ollama else True)
    if not critical_ok:
        reasons = []
        if not env_ok:
            reasons.append(".env missing or no Groq/Ollama config")
        if not ports_all_free:
            busy = [str(p) for p, ok in port_results.items() if not ok]
            reasons.append(f"ports busy: {', '.join(busy)}")
        if require_ollama and not ollama_ok:
            reasons.append(f"Ollama unreachable at {ollama_host}")
        print(f"[CHECK FAILED] {'; '.join(reasons)}", file=sys.stderr)
        return 1

    print("[CHECK PASSED] Environment and required ports are ready.")
    return 0


def _is_tcp_listening(port: int, host: str = "127.0.0.1") -> bool:
    """Return True once TCP port is bound and accepting connections on host."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex((host, port)) == 0


def _wait_for_http_health(
    proc: subprocess.Popen,
    url: str,
    timeout_sec: float,
    port: Optional[int] = None,
    svc_name: str = "SERVICE",
) -> Tuple[bool, str]:
    """
    Wait until `proc` binds `port` (if given) and HTTP GET `url` returns 200 OK.
    Uses short exponential backoff and captures actual HTTP status/body or socket error.
    """
    deadline = time.monotonic() + timeout_sec
    last_err = "no response"
    backoff = 0.25
    session = requests.Session()
    session.trust_env = False  # Never route localhost health checks through system HTTP_PROXY

    try:
        while time.monotonic() < deadline:
            ret = proc.poll()
            if ret is not None:
                return False, f"process exited prematurely with code {ret} (last probe: {last_err})"

            # 1. Wait until Flask/Vite has bound to the TCP port before blasting HTTP GET
            if port is not None and not _is_tcp_listening(int(port), "127.0.0.1"):
                last_err = f"port 127.0.0.1:{port} not yet listening"
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(backoff, remaining))
                backoff = min(backoff * 1.5, 2.0)
                continue

            # 2. Port is listening; probe /health with backoff and capture full status/body on errors
            try:
                resp = session.get(url, timeout=2.0, headers={"Connection": "close"})
                if resp.status_code == 200:
                    return True, "healthy (HTTP 200)"
                body_preview = (resp.text or "").strip().replace("\n", " ")[:180]
                last_err = f"HTTP {resp.status_code} ({body_preview})"
                print(f"[ORCHESTRATOR] {svc_name} health probe non-200 at {url}: {last_err}", flush=True)
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                print(f"[ORCHESTRATOR] {svc_name} health probe error at {url}: {last_err}", flush=True)

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(backoff, remaining))
            backoff = min(backoff * 1.5, 2.0)
    finally:
        session.close()

    return False, f"health-check timeout after {timeout_sec:.0f}s at {url} ({last_err})"


def main() -> int:
    parser = argparse.ArgumentParser(description="Guardian Agent Ecosystem Orchestrator")
    parser.add_argument("--check", action="store_true", help="Verify env, Ollama, and free ports then exit")
    parser.add_argument("--require-ollama", action="store_true", help="Fail --check if Ollama is unreachable")
    parser.add_argument("--skip-frontend", action="store_true", help="Skip Vite frontend dev server")
    parser.add_argument("--health-timeout", type=float, default=35.0, help="Seconds to wait per HTTP service /health")
    args = parser.parse_args()

    if args.check:
        return run_preflight_check(require_ollama=args.require_ollama)

    load_dotenv(ROOT_DIR / ".env")

    venv_python = ROOT_DIR / ".venv-rag" / "Scripts" / "python.exe"
    python_bin = str(venv_python) if venv_python.exists() else sys.executable
    npm_bin = shutil.which("npm.cmd") or shutil.which("npm") or "npm"

    services: List[Dict[str, Any]] = [
        {
            "name": "EXTENSION",
            "cmd": [python_bin, "-u", "extension_server.py"],
            "cwd": str(ROOT_DIR),
            "port": 5000,
            "health_url": "http://127.0.0.1:5000/health",
            "endpoint": "http://localhost:5000",
            "timeout": args.health_timeout,
        },
        {
            "name": "WEBSOCKET",
            "cmd": [python_bin, "-u", "src/web/websocket.py"],
            "cwd": str(ROOT_DIR),
            "port": 5001,
            "health_url": "http://127.0.0.1:5001/health",
            "endpoint": "ws://localhost:5001",
            "timeout": args.health_timeout,
        },
        {
            "name": "RAG API",
            "cmd": [python_bin, "-u", "-m", "src.rag.api"],
            "cwd": str(ROOT_DIR),
            "port": 5002,
            "health_url": "http://127.0.0.1:5002/health",
            "endpoint": "http://localhost:5002",
            "timeout": max(args.health_timeout, 45.0),
        },
        {
            "name": "DASHBOARD",
            "cmd": [python_bin, "-u", "src/web/dashboard.py"],
            "cwd": str(ROOT_DIR),
            "port": 5003,
            "health_url": "http://127.0.0.1:5003/health",
            "endpoint": "http://localhost:5003",
            "timeout": args.health_timeout,
        },
        {
            "name": "THREAT RADAR",
            "cmd": [python_bin, "-u", "run_threat_radar.py"],
            "cwd": str(ROOT_DIR),
            "port": None,
            "health_url": None,
            "endpoint": "daemon (12h NVD sync)",
            "timeout": 1.0,
        },
        {
            "name": "OS MONITOR",
            "cmd": [python_bin, "-u", "src/core/os_monitor.py"],
            "cwd": str(ROOT_DIR),
            "port": None,
            "health_url": None,
            "endpoint": "daemon (psutil/watchdog)",
            "timeout": 1.0,
        },
    ]

    if not args.skip_frontend:
        services.append({
            "name": "FRONTEND",
            "cmd": ["cmd.exe", "/c", "npm", "run", "dev"] if os.name == "nt" else [npm_bin, "run", "dev"],
            "cwd": str(ROOT_DIR / "frontend"),
            "port": 5173,
            "health_url": "http://127.0.0.1:5173/health",
            "endpoint": "http://localhost:5173",
            "timeout": args.health_timeout,
        })

    # 1. Free ports before launching
    ports_to_free = TARGET_PORTS if not args.skip_frontend else (5000, 5001, 5002, 5003)
    killed = free_ports(ports_to_free)
    if killed:
        print(f"[ORCHESTRATOR] Freed stale port holders: {', '.join(killed)}", flush=True)

    still_busy = [p for p in ports_to_free if not is_port_free(p)]
    if still_busy:
        print(
            f"[ERROR] Cannot start Guardian: non-python/node process is still holding port(s): {still_busy}",
            file=sys.stderr,
            flush=True,
        )
        return 1

    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONPATH"] = str(ROOT_DIR)
    env["HF_HUB_OFFLINE"] = "1"
    env["TRANSFORMERS_OFFLINE"] = "1"

    logs_dir = ROOT_DIR / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_path = logs_dir / "guardian.log"
    log_file = open(log_path, "a", encoding="utf-8", errors="replace")

    procs: List[Tuple[Dict[str, Any], subprocess.Popen]] = []
    stop_requested = False

    def _handle_sig(signum, frame):
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _handle_sig)

    status_rows: List[Tuple[str, str, int, str, str]] = []
    exit_code = 0

    try:
        print("[ORCHESTRATOR] Launching services sequentially with health checks...", flush=True)
        for svc in services:
            if stop_requested:
                break
            p = subprocess.Popen(
                svc["cmd"],
                cwd=svc["cwd"],
                stdout=log_file,
                stderr=log_file,
                env=env,
            )
            procs.append((svc, p))

            if svc["health_url"]:
                ok, detail = _wait_for_http_health(
                    p,
                    svc["health_url"],
                    float(svc["timeout"]),
                    port=svc.get("port"),
                    svc_name=svc["name"],
                )
            else:
                time.sleep(0.8)
                ret = p.poll()
                if ret is not None:
                    ok, detail = False, f"exited immediately with code {ret}"
                else:
                    ok, detail = True, "running (daemon)"

            port_str = str(svc["port"]) if svc["port"] else "-"
            status_rows.append((svc["name"], port_str, p.pid, "READY" if ok else "FAILED", f"{svc['endpoint']} ({detail})"))

            if not ok:
                print("\n[ORCHESTRATOR] Service Status Table:", flush=True)
                print(f"{'Service':<14} | {'Port':<5} | {'PID':<7} | {'Status':<7} | Detail")
                print("-" * 82)
                for r_name, r_port, r_pid, r_st, r_det in status_rows:
                    print(f"{r_name:<14} | {r_port:<5} | {r_pid:<7} | {r_st:<7} | {r_det}")
                log_tail = _tail_file(log_path)
                print(f"\n[ERROR] Service '{svc['name']}' failed to start: {detail}", file=sys.stderr, flush=True)
                if log_tail:
                    print(f"--- Last log lines ({log_path}) ---\n{log_tail}", file=sys.stderr, flush=True)
                exit_code = 1
                return exit_code

        # Print clean service status table once all are healthy
        print("\n================== Guardian Agent Ecosystem Status ==================", flush=True)
        print(f"{'Service':<14} | {'Port':<5} | {'PID':<7} | {'Status':<7} | Endpoint")
        print("-" * 82)
        for r_name, r_port, r_pid, r_st, r_det in status_rows:
            print(f"{r_name:<14} | {r_port:<5} | {r_pid:<7} | {r_st:<7} | {r_det}")
        print("=" * 82, flush=True)
        print(f"[ORCHESTRATOR] All {len(services)} services healthy. Logs: {log_path}", flush=True)

        reported_exits = set()
        while not stop_requested:
            for idx, (svc, p) in enumerate(procs):
                ret = p.poll()
                if ret is not None and idx not in reported_exits:
                    reported_exits.add(idx)
                    print(f"[ORCHESTRATOR] ERROR: {svc['name']} exited unexpectedly with code {ret}", file=sys.stderr, flush=True)
                    exit_code = 1
                    stop_requested = True
                    break
            time.sleep(0.5)

    except KeyboardInterrupt:
        print("\n[ORCHESTRATOR] Caught KeyboardInterrupt. Shutting down...", flush=True)
    finally:
        for _, p in reversed(procs):
            if p.poll() is None:
                _kill_pid_tree(p.pid)
        try:
            log_file.close()
        except Exception:
            pass
        print("[ORCHESTRATOR] All services terminated cleanly.", flush=True)

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
