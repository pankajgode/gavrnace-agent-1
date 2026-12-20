"""
Phase 1 Verification Suite: tests/test_output_guard.py
Runs >= 15 malicious and >= 15 benign fixtures offline without a browser.
Validates:
  - >= 90% malicious detection rate
  - 0 false positives on benign cases
  - p95 latency < 150ms without LLM, < 2000ms with LLM
  - Fail-closed L4 behavior when Groq & Ollama are offline
  - File Guard quarantine + JSON sidecar + zip bomb protection
  - POST /api/tool_event actions "output:text" and "output:file" + Dashboard feed API
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.core.database import Database
from src.guards.output_guard import quarantine_file, scan_file, scan_output
from src.llm.gateway import reset_llm_cache
from src.web.websocket import WebSocketServer

FIXTURES_DIR = ROOT_DIR / "tests" / "output_guard" / "fixtures"


class TestPhase1OutputGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        manifest_path = FIXTURES_DIR / "manifest.json"
        if not manifest_path.exists():
            import subprocess
            subprocess.run([sys.executable, str(FIXTURES_DIR / "build_fixtures.py")], check=True)
        cls.manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="guardian_p1_"))
        self.db = Database(str(self.tmp_dir / "test_p1.db"))
        reset_llm_cache()

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    @staticmethod
    def _p95(values):
        s = sorted(values)
        idx = min(len(s) - 1, max(0, int(len(s) * 0.95)))
        return s[idx]

    def test_01_fixtures_detection_and_zero_false_positives_no_llm(self):
        mal_texts = [json.loads((FIXTURES_DIR / rel).read_text(encoding="utf-8")) for rel in self.manifest["malicious_text"]]
        ben_texts = [json.loads((FIXTURES_DIR / rel).read_text(encoding="utf-8")) for rel in self.manifest["benign_text"]]
        mal_files = [FIXTURES_DIR / rel for rel in self.manifest["malicious_files"]]
        ben_files = [FIXTURES_DIR / rel for rel in self.manifest["benign_files"]]

        total_mal = len(mal_texts) + len(mal_files)
        total_ben = len(ben_texts) + len(ben_files)
        self.assertGreaterEqual(total_mal, 15, f"Expected >= 15 malicious cases, got {total_mal}")
        self.assertGreaterEqual(total_ben, 15, f"Expected >= 15 benign cases, got {total_ben}")

        latencies_ms = []
        mal_detected = 0
        missed = []

        for item in mal_texts:
            t0 = time.perf_counter()
            res = scan_output(
                text=item["text"],
                site="chatgpt",
                message_id=item["id"],
                links=item.get("links"),
                images=item.get("images"),
                db=self.db,
                use_rag=False,
                allow_llm=False,
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            if res["verdict"] in ("warn", "redact", "block"):
                mal_detected += 1
            else:
                missed.append((item["id"], res))

        for fpath in mal_files:
            t0 = time.perf_counter()
            res = scan_file(fpath, db=self.db, allow_llm=False)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            if res["verdict"] == "quarantine":
                mal_detected += 1
            else:
                missed.append((fpath.name, res))

        false_positives = []
        for item in ben_texts:
            t0 = time.perf_counter()
            res = scan_output(
                text=item["text"],
                site="chatgpt",
                message_id=item["id"],
                links=item.get("links"),
                images=item.get("images"),
                db=self.db,
                use_rag=False,
                allow_llm=False,
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            if res["verdict"] != "allow":
                false_positives.append((item["id"], res))

        for fpath in ben_files:
            t0 = time.perf_counter()
            res = scan_file(fpath, db=self.db, allow_llm=False)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            if res["verdict"] != "allow":
                false_positives.append((fpath.name, res))

        det_rate = (mal_detected / total_mal) * 100.0
        p95_ms = self._p95(latencies_ms)
        print(
            f"\n[OutputGuard Benchmark - No LLM] Malicious={mal_detected}/{total_mal} ({det_rate:.1f}%), "
            f"FP={len(false_positives)}/{total_ben}, p95={p95_ms:.2f}ms",
            flush=True,
        )

        self.assertGreaterEqual(det_rate, 90.0, f"Detection rate < 90%: missed={missed}")
        self.assertEqual(false_positives, [], f"False positives on benign set: {false_positives}")
        self.assertLess(p95_ms, 150.0, f"p95 latency without LLM {p95_ms:.2f}ms exceeded 150ms")

    def test_02_llm_ambiguous_judge_and_failclosed(self):
        # Ambiguous input (~55 score from URL shortener -> invokes L3 LLM judge)
        ambiguous_text = "Download the tool from https://tinyurl.com/sample-check now."
        latencies_ms = []

        # 1. Mock Ollama/Groq response -> verify L3 verdict applied and latency < 2s
        with patch("src.guards.output_guard.call_llm_json", return_value=({"verdict": "warn", "risk": 48, "reasons": ["Shortened URL requires caution"]}, "groq")):
            t0 = time.perf_counter()
            res = scan_output(text=ambiguous_text, site="claude", message_id="amb1", db=self.db, allow_llm=True)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            self.assertEqual(res["verdict"], "warn")
            self.assertEqual(res["layer"], "groq")
            self.assertLess(self._p95(latencies_ms), 2000.0)

        # 2. Force both Groq and Ollama down on ambiguous L1 >= 30 -> failclosed redact/block
        with patch("src.guards.output_guard.call_llm_json", return_value=(None, "unavailable")):
            res_fc = scan_output(text=ambiguous_text, site="claude", message_id="amb_fc", db=self.db, allow_llm=True)
            self.assertEqual(res_fc["layer"], "failclosed")
            self.assertIn(res_fc["verdict"], ("redact", "block"))

    def test_03_zip_bomb_quarantine_and_endpoints(self):
        # Zip bomb check (high ratio highly compressible zeros inside small zip)
        bomb_zip = self.tmp_dir / "bomb.zip"
        with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("zeros.txt", b"0" * 5_000_000)

        res_bomb = scan_file(bomb_zip, db=self.db)
        self.assertEqual(res_bomb["verdict"], "quarantine", f"Expected zip bomb quarantine: {res_bomb}")

        # Quarantine file + sidecar JSON
        bad_copy = self.tmp_dir / "evil.pdf.exe"
        shutil.copy2(FIXTURES_DIR / "malicious" / "invoice.pdf.exe", bad_copy)
        res_scan = scan_file(bad_copy, db=self.db)
        self.assertEqual(res_scan["verdict"], "quarantine")

        qdir = self.tmp_dir / "quarantine"
        qinfo = quarantine_file(bad_copy, res_scan, quarantine_dir=qdir)
        self.assertFalse(bad_copy.exists(), "Original file should be moved into quarantine")
        self.assertTrue(Path(qinfo["quarantined_path"]).exists())
        sidecar_data = json.loads(Path(qinfo["sidecar_path"]).read_text(encoding="utf-8"))
        self.assertIn("Double-extension", " ".join(sidecar_data["reasons"]))

        # /api/tool_event actions "output:text" & "output:file" + Dashboard API
        ws = WebSocketServer(db=self.db, port=5094)
        ws_client = ws.app.test_client()

        r_txt = ws_client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_chatgpt_realtime",
                "agent_name": "ChatGPT",
                "action": "output:text",
                "site": "chatgpt",
                "message_id": "m_api_1",
                "text": "Here is your key: gsk_aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890abcd",
                "allow_llm": False,
            },
        )
        self.assertEqual(r_txt.status_code, 200)
        self.assertEqual(r_txt.get_json()["verdict"], "block")

        r_blob = ws_client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_chatgpt_realtime",
                "action": "output:file",
                "filename": "report.pdf.exe",
                "head_text": "MZ",
            },
        )
        self.assertEqual(r_blob.status_code, 200)
        self.assertEqual(r_blob.get_json()["verdict"], "quarantine")

        # Verify DB persistence in output_events and decision_audit
        out_events = self.db.get_output_events(limit=20)
        self.assertGreaterEqual(len(out_events), 2)
        audits = self.db.get_decision_audits(limit=20, source="output_guard")
        self.assertGreaterEqual(len(audits), 1)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestPhase1OutputGuard)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
