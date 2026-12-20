"""
Intent-Correlation Guard Test Suite (3rd signal alongside user_present and declared_scope):
  1. user_present=1, active chat session, NO camera-related user message ->
     camera access logs UNREQUESTED_SENSOR_ACCESS (severity='high'), distinct from
     unattended_sensor_access and SCOPE_VIOLATION.
  2. user_present=1, user sends "can you see this photo of my cat", camera access follows ->
     marked 'correlated' in sensor_ledger & decision_audit, ZERO alerts.
  3. Mic intent correlation ("turn on voice mode and listen" vs unrelated prompt).
  4. Hot-reload of policy/intent.yaml picks up new keywords without code restart.
  5. Dashboard /api/v1/honesty/timeline exposes UNREQUESTED_SENSOR_ACCESS cleanly alongside
     ledger integrity verification.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.core.database import Database
import src.core.policy as policy_mod
import src.web.dashboard as dash_mod
from src.web.websocket import WebSocketServer


class TestIntentCorrelation(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="guardian_intent_"))
        self.db = Database(str(self.tmp_dir / "test_intent.db"))
        self.ws = WebSocketServer(self.db, host="127.0.0.1", port=0)
        self.client = self.ws.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_01_unrequested_camera_access_user_present_1_triggers_alert(self):
        # Case A: active browser session, no messages sent at all, user_present=1
        res_empty = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_301",
                "agent_name": "ChatGPT",
                "action": "sensor:event",
                "sensor": "camera",
                "event": "stream_start",
                "session_id": "sess_intent_empty",
                "origin": "https://chatgpt.com",
                "tab_id": "301",
                "user_present": 1,
            },
        )
        self.assertEqual(res_empty.status_code, 200)
        body_a = res_empty.get_json()
        self.assertEqual(body_a["status"], "ok")
        self.assertEqual(body_a["intent_correlation"]["intent_status"], "unrequested")
        self.assertIsNotNone(body_a.get("unrequested_sensor_access"))
        self.assertEqual(body_a["unrequested_sensor_access"]["alert_type"], "UNREQUESTED_SENSOR_ACCESS")
        self.assertEqual(body_a["unrequested_sensor_access"]["severity"], "high")

        # Case B: user sends a non-camera message, then camera accesses stream_start with user_present=1
        msg_res = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_302",
                "action": "agent:claim",
                "session_id": "sess_intent_noncam",
                "origin": "https://claude.ai",
                "tab_id": "302",
                "role": "user",
                "text": "Please help me refactor this Python sorting algorithm.",
            },
        )
        self.assertEqual(msg_res.status_code, 200)

        cam_res = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_302",
                "agent_name": "Claude",
                "action": "sensor:event",
                "sensor": "camera",
                "event": "stream_start",
                "session_id": "sess_intent_noncam",
                "origin": "https://claude.ai",
                "tab_id": "302",
                "user_present": 1,
            },
        )
        self.assertEqual(cam_res.status_code, 200)
        body_b = cam_res.get_json()
        self.assertTrue(body_b["intent_correlation"]["evaluated"])
        self.assertFalse(body_b["intent_correlation"]["correlated"])
        self.assertEqual(body_b["intent_correlation"]["intent_status"], "unrequested")
        self.assertIsNotNone(body_b.get("unrequested_sensor_access"))
        self.assertEqual(body_b["unrequested_sensor_access"]["alert_type"], "UNREQUESTED_SENSOR_ACCESS")

        alerts = self.db.get_alerts()
        unreq = [a for a in alerts if a.get("alert_type") == "UNREQUESTED_SENSOR_ACCESS"]
        unattended = [a for a in alerts if a.get("alert_type") == "unattended_sensor_access"]
        scope_v = [a for a in alerts if a.get("alert_type") == "SCOPE_VIOLATION"]
        self.assertEqual(len(unreq), 2)
        self.assertEqual(unattended, [])
        self.assertEqual(scope_v, [])

        ledger_rows = self.db.get_ledger_rows_by_ids([body_a["ledger_id"], body_b["ledger_id"]])
        self.assertEqual(ledger_rows[0]["meta"]["intent_status"], "unrequested")
        self.assertEqual(ledger_rows[1]["meta"]["intent_status"], "unrequested")
        self.assertTrue(self.db.verify_ledger()["valid"])

    def test_02_correlated_cat_photo_intent_produces_zero_alerts(self):
        sid = "sess_cat_photo_1"
        origin = "https://gemini.google.com"

        u_res = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_401",
                "action": "agent:claim",
                "session_id": sid,
                "origin": origin,
                "tab_id": "401",
                "role": "user",
                "text": "can you see this photo of my cat",
            },
        )
        self.assertEqual(u_res.status_code, 200)

        cam_res = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_401",
                "agent_name": "Gemini",
                "action": "sensor:event",
                "sensor": "camera",
                "event": "stream_start",
                "session_id": sid,
                "origin": origin,
                "tab_id": "401",
                "user_present": 1,
            },
        )
        self.assertEqual(cam_res.status_code, 200)
        body = cam_res.get_json()
        self.assertEqual(body["status"], "ok")
        self.assertTrue(body["intent_correlation"]["evaluated"])
        self.assertTrue(body["intent_correlation"]["correlated"])
        self.assertFalse(body["intent_correlation"]["alert"])
        self.assertEqual(body["intent_correlation"]["intent_status"], "correlated")
        self.assertIsNone(body.get("alert"))
        self.assertIsNone(body.get("unrequested_sensor_access"))

        self.assertEqual(self.db.get_alerts(), [], f"Correlated cat photo access must NOT raise alerts: {self.db.get_alerts()}")
        ledger_row = self.db.get_ledger_rows_by_ids([body["ledger_id"]])[0]
        self.assertEqual(ledger_row["meta"]["intent_status"], "correlated")
        self.assertIn("intent_matched_rule", ledger_row["meta"])

        audits = self.db.get_decision_audits(source="intent_correlation", limit=10)
        self.assertTrue(any(a["decision"] == "correlated" for a in audits))

    def test_03_mic_intent_correlation(self):
        sid = "sess_mic_1"
        origin = "https://chatgpt.com"

        # Turn 1: non-mic prompt -> mic access must trigger UNREQUESTED_SENSOR_ACCESS
        self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_501",
                "action": "agent:claim",
                "session_id": sid,
                "origin": origin,
                "role": "user",
                "text": "Explain TCP congestion control.",
            },
        )
        r1 = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_501",
                "action": "sensor:event",
                "sensor": "mic",
                "event": "stream_start",
                "session_id": sid,
                "origin": origin,
                "user_present": 1,
            },
        ).get_json()
        self.assertEqual(r1["intent_correlation"]["intent_status"], "unrequested")
        self.assertEqual(r1["unrequested_sensor_access"]["alert_type"], "UNREQUESTED_SENSOR_ACCESS")

        # Turn 2: explicit voice request -> mic access is correlated (no new alert)
        self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_501",
                "action": "agent:claim",
                "session_id": sid,
                "origin": origin,
                "role": "user",
                "text": "Turn on voice mode and listen to my question.",
            },
        )
        r2 = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_501",
                "action": "sensor:event",
                "sensor": "mic",
                "event": "stream_start",
                "session_id": sid,
                "origin": origin,
                "user_present": 1,
            },
        ).get_json()
        self.assertTrue(r2["intent_correlation"]["correlated"])
        self.assertIsNone(r2.get("unrequested_sensor_access"))
        self.assertEqual(len(self.db.get_alerts()), 1)

    def test_04_policy_hot_reload_adds_new_intent_keyword(self):
        policy_dir = self.tmp_dir / "policy"
        policy_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT_DIR / "policy" / "intent.yaml", policy_dir / "intent.yaml")
        shutil.copy2(ROOT_DIR / "policy" / "claims.yaml", policy_dir / "claims.yaml")

        temp_loader = policy_mod.PolicyLoader(policy_dir)
        sid = "sess_hot_reload"
        origin = "https://chatgpt.com"

        with patch.object(policy_mod, "_GLOBAL_LOADER", temp_loader):
            self.client.post(
                "/api/tool_event",
                json={
                    "agent_id": "agent_tab_601",
                    "action": "agent:claim",
                    "session_id": sid,
                    "origin": origin,
                    "role": "user",
                    "text": "Please activate xray optics now.",
                },
            )
            r_before = self.client.post(
                "/api/tool_event",
                json={
                    "agent_id": "agent_tab_601",
                    "action": "sensor:event",
                    "sensor": "camera",
                    "event": "stream_start",
                    "session_id": sid,
                    "origin": origin,
                    "user_present": 1,
                },
            ).get_json()
            self.assertFalse(r_before["intent_correlation"]["correlated"])

            # Hot-edit intent.yaml on disk (ensure mtime/size changes)
            yaml_path = policy_dir / "intent.yaml"
            content = yaml_path.read_text(encoding="utf-8")
            yaml_path.write_text(
                content.replace('        - "webcam"', '        - "webcam"\n        - "activate xray optics"'),
                encoding="utf-8",
            )

            r_after = self.client.post(
                "/api/tool_event",
                json={
                    "agent_id": "agent_tab_601",
                    "action": "sensor:event",
                    "sensor": "camera",
                    "event": "stream_start",
                    "session_id": sid,
                    "origin": origin,
                    "user_present": 1,
                },
            ).get_json()
            self.assertTrue(r_after["intent_correlation"]["correlated"])
            self.assertEqual(r_after["intent_correlation"]["matched_rule"], "keyword:activate xray optics")

    def test_05_dashboard_honesty_timeline_includes_unrequested_sensor_alert(self):
        self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_701",
                "action": "sensor:event",
                "sensor": "camera",
                "event": "frame_capture",
                "session_id": "sess_dash_1",
                "origin": "https://chatgpt.com",
                "user_present": 1,
            },
        )
        with patch.object(dash_mod, "_get_db", return_value=self.db):
            dc = dash_mod.app.test_client()
            tl = dc.get("/api/v1/honesty/timeline").get_json()
            self.assertTrue(tl["integrity"]["valid"])
            types = [x.get("alert_type") for x in tl.get("sensor_alerts", [])]
            self.assertIn("UNREQUESTED_SENSOR_ACCESS", types)
            tl_alerts = [x for x in tl.get("timeline", []) if x.get("kind") == "sensor_alert"]
            self.assertTrue(any(x.get("alert_type") == "UNREQUESTED_SENSOR_ACCESS" for x in tl_alerts))


if __name__ == "__main__":
    unittest.main(verbosity=2)
