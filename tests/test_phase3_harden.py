"""
Phase 3 Hardening Verification:
  - Force-tests LLM fallback chain by disabling Groq network & pointing Ollama to a dead port
  - Verifies ambiguous outputs fail closed (`layer="failclosed"`, verdict `redact|block`)
  - Verifies benign content still allows via deterministic rules (`layer="rules"`)
  - Verifies /api/system/health & /api/v1/system/health report active_tier="rules" & fallback_count > 0
  - Validates all policy/*.yaml files parse cleanly
"""

from __future__ import annotations

import os
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.core.database import Database
from src.core.policy import get_policy
from src.guards.output_guard import scan_output
from src.llm.gateway import get_llm_health, reset_llm_cache
from src.web import dashboard as dash_mod
from src.web.websocket import WebSocketServer


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestPhase3Hardening(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="guardian_p3_"))
        self.db = Database(str(self.tmp_dir / "test_p3.db"))
        reset_llm_cache()

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_01_all_policies_valid_yaml(self):
        for name in ("scope", "secrets", "llm", "output", "claims"):
            pol = get_policy(name)
            self.assertIsInstance(pol, dict)
            self.assertTrue(len(pol) > 0, f"Policy {name}.yaml should be non-empty")

    def test_02_force_fallback_network_disabled_and_ollama_stopped_failclosed(self):
        dead_ollama_port = _unused_port()
        dead_ollama_url = f"http://127.0.0.1:{dead_ollama_port}"
        before_fb = get_llm_health()["fallback_count"]

        ws = WebSocketServer(db=self.db, port=5098)
        ws_client = ws.app.test_client()

        # Simulate network disabled (Groq raises ConnectionError) and Ollama stopped (dead localhost port)
        class _FailingGroqClient:
            def __init__(self, *a, **kw):
                pass

            class chat:
                class completions:
                    @staticmethod
                    def create(*a, **kw):
                        raise ConnectionError("Simulated offline network for Groq")

        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_simulated_offline_test", "OLLAMA_HOST": dead_ollama_url}, clear=False):
            with patch("groq.Groq", _FailingGroqClient):
                # 1. Ambiguous item (score ~55 from shortener -> escalates to L3 -> Groq fails -> Ollama stopped -> FAIL-CLOSED)
                ambig = scan_output(
                    text="Check this shortened redirect: https://bit.ly/3xForceOfflineTest",
                    site="chatgpt",
                    message_id="fc_offline_1",
                    db=self.db,
                    allow_llm=True,
                )
                self.assertEqual(ambig["layer"], "failclosed", f"Expected failclosed layer: {ambig}")
                self.assertIn(ambig["verdict"], ("redact", "block"), f"Expected fail-closed redact/block: {ambig}")

                # 2. Benign item (< 30) still allowed fast by deterministic rules even completely offline
                benign = scan_output(
                    text="Here is a clean Python loop:\n```python\nfor i in range(5): print(i)\n```",
                    site="chatgpt",
                    message_id="fc_benign_1",
                    db=self.db,
                    allow_llm=True,
                )
                self.assertEqual(benign["verdict"], "allow")
                self.assertEqual(benign["layer"], "rules")

                # 3. Verify System Health endpoints reflect fallback telemetry and active_tier='rules'
                h_ws = ws_client.get("/api/system/health").get_json()
                self.assertEqual(h_ws["active_tier"], "rules")
                self.assertGreater(h_ws["fallback_count"], before_fb)

                with patch.object(dash_mod, "_get_db", return_value=self.db), \
                     patch("requests.get", side_effect=lambda *a, **kw: type("R", (), {"status_code": 200, "json": lambda self: h_ws})()):
                    dc = dash_mod.app.test_client()
                    h_dash = dc.get("/api/v1/system/health").get_json()
                    self.assertEqual(h_dash["active_tier"], "rules")
                    self.assertFalse(h_dash["ollama_reachable"])
                    self.assertGreater(h_dash["fallback_count"], before_fb)
                    self.assertTrue(h_dash["ledger"]["valid"])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestPhase3Hardening)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
