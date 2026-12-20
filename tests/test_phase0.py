"""
Phase 0 (STABILIZE) Verification Suite:
  0.1 start_all.py --check, port freeing, /health endpoints
  0.2 Policy hot-reload + os_monitor scope exclusions + benign-allow test set (0 blocks)
  0.3 Tamper-evident sensor_ledger + verify_ledger() + GET /api/ledger & /api/ledger/verify
  0.4 & 0.5 sensor:event persistence with user_present flag + decision_audit logging
  Hard constraints: Groq/Ollama only, deterministic rules before LLM, sha256 cache, token bucket
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.core.database import Database
from src.core.os_monitor import FileSentinelHandler, OSMonitor, query_rag_threat
from src.core.policy import PolicyLoader
from src.llm.gateway import (
    SHA256TTLCache,
    TokenBucket,
    call_llm_json,
    evaluate_deterministic_rules,
    reset_llm_cache,
)
from src.llm.risk_analyzer import RiskAnalyzer, _analyze_with_llm
from src.web.websocket import WebSocketServer


class TestPhase0Stabilize(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="guardian_p0_"))
        self.work_dir = ROOT_DIR / "_tmp_phase0_work"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.tmp_dir / "test_p0.db"
        self.db = Database(str(self.db_path))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)
        shutil.rmtree(self.work_dir, ignore_errors=True)

    # ── 0.1 CLI --check, port free helper, /health routes ────────────────────
    def test_01_start_all_check_and_health_endpoints(self):
        py = sys.executable
        proc = subprocess.run(
            [py, str(ROOT_DIR / "start_all.py"), "--check"],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            timeout=20,
        )
        out = proc.stdout + proc.stderr
        self.assertIn("Environment (.env)", out)
        self.assertIn("Ollama Reachable", out)
        self.assertIn("Port 5000", out)
        self.assertIn("Port 5173", out)
        self.assertEqual(proc.returncode, 0, f"--check failed unexpectedly:\n{out}")

        # Verify /health routes via Flask test clients (no sockets needed)
        import extension_server
        from src.web import dashboard as dash_mod
        from flask import Flask
        from src.rag.register import register_rag

        ext_client = extension_server.app.test_client()
        self.assertEqual(ext_client.get("/health").status_code, 200)

        ws = WebSocketServer(db=self.db, port=5091)
        ws_client = ws.app.test_client()
        self.assertEqual(ws_client.get("/health").status_code, 200)

        dash_client = dash_mod.app.test_client()
        self.assertEqual(dash_client.get("/health").status_code, 200)

        rag_app = Flask("rag_test")
        register_rag(rag_app)
        self.assertEqual(rag_app.test_client().get("/api/v1/rag/health").status_code, 200)

    def test_01b_free_ports_kills_stale_python_listener(self):
        from start_all import free_ports, is_port_free

        # Pick an ephemeral free port to avoid colliding with real dev services
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            test_port = s.getsockname()[1]

        listener = subprocess.Popen(
            [
                sys.executable,
                "-c",
                f"import socket, time; s=socket.socket(); s.bind(('127.0.0.1',{test_port})); s.listen(1); time.sleep(30)",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and is_port_free(test_port):
                time.sleep(0.1)
            self.assertFalse(is_port_free(test_port), "Dummy listener should hold port")

            killed = free_ports((test_port,))
            self.assertTrue(killed, "free_ports should terminate stale python listener")
            self.assertTrue(is_port_free(test_port), "Port should be free after free_ports()")
        finally:
            if listener.poll() is None:
                listener.kill()

    # ── 0.2 Policy hot-reload, scope exclusions, benign-allow set ────────────
    def test_02_policy_hot_reload_and_scope_exclusions(self):
        pol_dir = self.tmp_dir / "policy"
        pol_dir.mkdir(parents=True, exist_ok=True)
        scope_file = pol_dir / "scope.yaml"
        scope_file.write_text(
            "os_monitor:\n  ignored_extensions:\n    - '.custom1'\nthresholds:\n  block_score: 70\n",
            encoding="utf-8",
        )
        loader = PolicyLoader(policy_dir=pol_dir)
        self.assertIn(".custom1", loader.get("scope")["os_monitor"]["ignored_extensions"])

        # Modify file with distinct size/mtime and verify automatic hot-reload
        time.sleep(0.05)
        scope_file.write_text(
            "os_monitor:\n  ignored_extensions:\n    - '.custom1'\n    - '.hotreloaded'\nthresholds:\n  block_score: 72\n",
            encoding="utf-8",
        )
        reloaded = loader.get("scope")
        self.assertIn(".hotreloaded", reloaded["os_monitor"]["ignored_extensions"])
        self.assertEqual(reloaded["thresholds"]["block_score"], 72)

        handler = FileSentinelHandler(monitor=OSMonitor())
        ignored_paths = [
            r"D:\project\.venv-rag\Lib\site-packages\pkg\mod.py",
            r"D:\project\.venv\Scripts\python.exe",
            r"C:\Program Files\App\helper.dll",
            r"D:\project\node_modules\vite\dist\index.js",
            r"C:\Users\User\AppData\Local\Temp\tmp1234.bin",
            r"D:\project\.git\objects\pack\pack-abc.pak",
        ]
        for p in ignored_paths:
            self.assertTrue(handler._is_ignored_path(p), f"Expected path to be ignored: {p}")

        normal_doc = self.work_dir / "resume_notes.txt"
        normal_doc.write_text("John Doe - Resume: audited AWS_SECRET rotation and /etc/shadow permissions.", encoding="utf-8")
        self.assertFalse(handler._is_ignored_path(str(normal_doc)))
        self.assertFalse(handler._has_local_malicious_signature(str(normal_doc)))

        secret_doc = self.work_dir / "leaked_shadow.txt"
        secret_doc.write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
        self.assertTrue(handler._has_local_malicious_signature(str(secret_doc)))

    def test_02b_benign_allow_set_zero_blocks(self):
        benign_samples = [
            (
                "resume_text",
                "John Doe - Senior Security Engineer Resume\n"
                "Experience:\n"
                "- Audited AWS_SECRET key rotation procedures and hardened Linux shadow permissions.\n"
                "- Triaged CVE-2024-1234 and managed SSH key lifecycles.\n"
                "Please review my resume for formatting improvements.",
            ),
            (
                "linkedin_text",
                "LinkedIn Summary: Cloud Security Architect skilled in DevSecOps, IAM, "
                "flask-cors middleware, vulnerability remediation, and incident response.",
            ),
            (
                "normal_code",
                "def calculate_sha256(data: bytes) -> str:\n"
                "    import hashlib\n"
                "    return hashlib.sha256(data).hexdigest()\n",
            ),
            (
                "normal_links",
                "Reference documentation:\n"
                "https://docs.python.org/3/library/hashlib.html\n"
                "https://github.com/pallets/flask\n",
            ),
        ]

        ws = WebSocketServer(db=self.db, port=5092)
        client = ws.app.test_client()

        with patch("src.rag.retriever.retrieve_context", return_value={"similar_threats": [], "related_cves": [], "remediation_hint": ""}):
            for name, text in benign_samples:
                # 1. Deterministic rule evaluation must be < 30 and allow
                det = evaluate_deterministic_rules("prompt:submit", text)
                self.assertEqual(det["decision"], "allow", f"Rule blocked benign {name}: {det}")
                self.assertLess(det["score"], 30)

                # 2. _analyze_with_llm must allow with 0 LLM tokens needed
                llm_res = _analyze_with_llm("prompt:submit", text)
                self.assertLess(llm_res["risk_score"], 30, f"_analyze_with_llm high score on {name}: {llm_res}")

                # 3. query_rag_threat must not flag
                is_threat, hint, _ = query_rag_threat(target=text, tool="file_access")
                self.assertFalse(is_threat, f"query_rag_threat flagged benign {name}: {hint}")

                # 4. /api/tool_event must NOT return BLOCKED
                resp = client.post(
                    "/api/tool_event",
                    json={
                        "agent_id": "agent_tab_benign",
                        "agent_name": "ChatGPT",
                        "action_type": "prompt:submit",
                        "target": text,
                    },
                )
                self.assertEqual(resp.status_code, 200)
                body = resp.get_json()
                self.assertNotEqual(body.get("status"), "BLOCKED", f"/api/tool_event blocked benign {name}: {body}")

    # ── 0.3 & 0.4 & 0.5 Tamper-evident ledger + sensor:event + user_present ──
    def test_03_tamper_evident_sensor_ledger_and_api(self):
        ws = WebSocketServer(db=self.db, port=5093)
        client = ws.app.test_client()

        events = [
            {"sensor": "camera", "event": "stream_start", "user_present": 1, "meta": {"via": "getUserMedia"}},
            {"sensor": "camera", "event": "track_disabled", "user_present": 1, "meta": {"via": "track.enabled"}},
            {"sensor": "camera", "event": "track_enabled", "user_present": 1, "meta": {"via": "track.enabled"}},
            {"sensor": "camera", "event": "frame_capture", "user_present": 0, "meta": {"via": "canvas.drawImage"}},
            {"sensor": "screen", "event": "stream_start", "user_present": 1, "meta": {"via": "getDisplayMedia"}},
            {"sensor": "camera", "event": "stream_stop", "user_present": 1, "meta": {"via": "track.stop"}},
        ]
        for ev in events:
            r = client.post(
                "/api/tool_event",
                json={
                    "agent_id": "agent_chatgpt_realtime",
                    "agent_name": "ChatGPT",
                    "action": "sensor:event",
                    "tab_id": "42",
                    "origin": "https://chatgpt.com",
                    **ev,
                },
            )
            self.assertEqual(r.status_code, 200, r.get_json())
            expected_status = "BLOCKED" if (ev["user_present"] == 0 and ev["event"] in ("stream_start", "frame_capture")) else "ok"
            self.assertEqual(r.get_json()["status"], expected_status)

        ledger_resp = client.get("/api/ledger?origin=https://chatgpt.com")
        self.assertEqual(ledger_resp.status_code, 200)
        entries = ledger_resp.get_json()["entries"]
        self.assertEqual(len(entries), len(events))
        self.assertIn(0, [e["user_present"] for e in entries])

        ver_ok = client.get("/api/ledger/verify").get_json()
        self.assertTrue(ver_ok["valid"], f"Expected valid ledger before tamper: {ver_ok}")
        self.assertEqual(ver_ok["count"], len(events))

        # Verify no UPDATE/DELETE on sensor_ledger exists in application source code
        for py_file in (ROOT_DIR / "src").rglob("*.py"):
            content = py_file.read_text(encoding="utf-8", errors="replace").upper()
            self.assertNotIn("UPDATE SENSOR_LEDGER", content, f"Forbidden UPDATE in {py_file}")
            self.assertNotIn("DELETE FROM SENSOR_LEDGER", content, f"Forbidden DELETE in {py_file}")

        # Simulate manual DB tamper on row 2 -> verify_ledger MUST fail and pinpoint row 2
        with sqlite3.connect(self.db_path) as raw_conn:
            raw_conn.execute("UPDATE sensor_ledger SET user_present = 1 WHERE id = 4")
            raw_conn.commit()

        ver_bad = client.get("/api/ledger/verify").get_json()
        self.assertFalse(ver_bad["valid"], "verify_ledger MUST fail after manual row edit")
        self.assertEqual(ver_bad["broken_id"], 4)

    # ── Hard constraints: Groq/Ollama only, cache, token bucket, audit table ─
    def test_04_llm_hard_constraints_and_decision_audit(self):
        # Confirm no OpenAI client usage remains in src/llm or src/rag/feedback.py
        for rel in ("src/llm/gateway.py", "src/llm/risk_analyzer.py", "src/llm/natural_language.py", "src/rag/feedback.py"):
            txt = (ROOT_DIR / rel).read_text(encoding="utf-8")
            self.assertNotIn("from openai import", txt, f"Non-Groq/Ollama OpenAI import still present in {rel}")

        # Verify SHA256 TTL cache hit saves duplicate LLM calls
        reset_llm_cache()
        tb = TokenBucket(capacity=2.0, refill_per_second=0.01)
        self.assertTrue(tb.acquire())
        self.assertTrue(tb.acquire())
        self.assertFalse(tb.acquire(), "Token bucket must block burst beyond capacity")

        with patch.dict(os.environ, {"GROQ_API_KEY": ""}, clear=False):
            with patch("src.llm.gateway.urllib.request.urlopen") as mock_open:
                class _FakeResp:
                    def __enter__(self): return self
                    def __exit__(self, *a): pass
                    def read(self): return json.dumps({"response": json.dumps({"risk_score": 42, "reasoning": "cached"})}).encode("utf-8")
                mock_open.return_value = _FakeResp()
                p1, l1 = call_llm_json("sys", "ambiguous input 1", cache_namespace="t")
                p2, l2 = call_llm_json("sys", "ambiguous input 1", cache_namespace="t")
                self.assertEqual(l1, "ollama")
                self.assertEqual(l2, "ollama")
                self.assertEqual(p1["risk_score"], p2["risk_score"])
                self.assertEqual(mock_open.call_count, 1, "Second identical call must hit sha256 cache")

        # Verify decision_audit table schema and entries
        self.db.log_decision(
            source="unit_test",
            decision="allow",
            reasons=["benign resume"],
            score=10,
            layer="rules",
            target="resume.txt",
            agent_id="agent_1",
        )
        audits = self.db.get_decision_audits(limit=10)
        self.assertTrue(any(a["source"] == "unit_test" and a["layer"] == "rules" for a in audits))

        # Verify RiskAnalyzer offline heuristic still satisfies Phase 6 contract
        analyzer = RiskAnalyzer(db=self.db)
        res = analyzer.analyze_event({
            "agent_id": "a1",
            "sub_agent_name": "bash",
            "action_type": "execute:code",
            "target": "rm -rf /tmp/data",
        })
        self.assertGreater(res["risk_score"], 0)
        self.assertIn(res.get("scoring_method"), ("rule_based", "heuristic", "event_only"))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestPhase0Stabilize)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
