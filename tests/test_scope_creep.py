"""
Scope-Creep Detection Test Suite (SCOPE_VIOLATION):
  1. Explicit declared_scope capture ('edit this file') tied to session_id/agent_id/pid;
     in-scope file actions produce zero SCOPE_VIOLATION alerts.
  2. OSMonitor local/OS agent granted ONLY file-edit scope that invokes camera/mic APIs
     in the same session triggers SCOPE_VIOLATION even when user_present=1,
     with declared_scope, actual_action, and the browser bundling limitation note.
  3. Sensor Ledger /api/tool_event distinguishes SCOPE_VIOLATION from unattended_sensor_access.
  4. Unscoped browser sessions produce zero false-positive SCOPE_VIOLATION alerts.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.core.database import Database
from src.core.os_monitor import OSMonitor
from src.web.websocket import WebSocketServer


class FakeProc:
    """Lightweight psutil.Process substitute for deterministic OSMonitor unit tests."""

    def __init__(self, pid: int, name: str, cmdline: list[str], open_files: list[str] | None = None):
        self.pid = pid
        self._name = name
        self._cmdline = cmdline
        self._open_files = open_files or []

    def name(self) -> str:
        return self._name

    def cmdline(self) -> list[str]:
        return list(self._cmdline)

    def open_files(self):
        return [SimpleNamespace(path=p) for p in self._open_files]

    def memory_maps(self):
        return []


class TestScopeCreepDetection(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="guardian_scope_creep_"))
        self.db = Database(str(self.tmp_dir / "test_scope.db"))
        self.ws = WebSocketServer(self.db, host="127.0.0.1", port=0)
        self.client = self.ws.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_01_declared_scope_grant_and_in_scope_file_edit_allowed(self):
        # Grant file-edit scope via /api/tool_event scope:grant
        res = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_local_os_1",
                "action": "scope:grant",
                "declared_scope": "edit this file",
                "session_id": "sess_os_file_1",
                "pid": 4242,
                "origin": "local_os",
                "user_present": 1,
            },
        )
        self.assertEqual(res.status_code, 200)
        body = res.get_json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["scope"]["declared_scope"], "edit this file")
        self.assertIn("file", body["scope"]["granted_sensors"])

        # Perform an authorized file action inside the same session -> NO SCOPE_VIOLATION
        edit_res = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_local_os_1",
                "session_id": "sess_os_file_1",
                "pid": 4242,
                "action": "modify:file",
                "sensor": "file",
                "target": str(self.tmp_dir / "notes.txt"),
                "origin": "local_os",
                "user_present": 1,
            },
        )
        self.assertEqual(edit_res.status_code, 200)
        self.assertIsNone(edit_res.get_json().get("scope_violation"))

        alerts = self.db.get_alerts()
        sv_alerts = [a for a in alerts if a.get("alert_type") == "SCOPE_VIOLATION"]
        self.assertEqual(sv_alerts, [], f"Authorized file action raised false SCOPE_VIOLATION: {sv_alerts}")

    def test_02_os_monitor_camera_mic_scope_creep_fires_with_user_present_1(self):
        monitor = OSMonitor()
        proc = FakeProc(
            pid=5151,
            name="python.exe",
            cmdline=["python", "local_helper.py", "--task", "edit_notes"],
        )

        # Grant ONLY file-edit scope for this local process/session
        monitor.register_process_scope(
            declared_scope="edit this file",
            session_id="sess_os_creep_1",
            agent_id="agent_local_os",
            pid=5151,
            origin="local_os",
            user_present=1,
            db=self.db,
        )

        # Same process/session accesses camera & mic APIs while user_present=1
        violations = monitor.check_process_scope_creep(
            proc,
            session_id="sess_os_creep_1",
            agent_id="agent_local_os",
            user_present=1,
            extra_cmd="import cv2; cam = cv2.VideoCapture(0); import pyaudio; mic = pyaudio.PyAudio()",
            db=self.db,
            send_backend=False,
        )
        sensors_flagged = {v["actual_sensor"] for v in violations}
        self.assertEqual(sensors_flagged, {"camera", "mic"}, f"Expected camera & mic SCOPE_VIOLATION, got {violations}")

        alerts = self.db.get_alerts()
        sv_alerts = [a for a in alerts if a.get("alert_type") == "SCOPE_VIOLATION"]
        unattended_alerts = [a for a in alerts if a.get("alert_type") == "unattended_sensor_access"]

        self.assertGreaterEqual(len(sv_alerts), 2)
        self.assertEqual(unattended_alerts, [], "unattended_sensor_access must NOT fire when user_present=1")

        for alert in sv_alerts:
            msg = alert.get("message") or ""
            self.assertIn("edit this file", msg)
            self.assertIn("SCOPE_VIOLATION", msg)
            self.assertIn("Chrome", msg, "Alert description must document browser permission bundling limitation")
            self.assertIn("os_monitor.py", msg)

        # Verify hash chain integrity on sensor_ledger and audit trail entries
        verify = self.db.verify_ledger()
        self.assertTrue(verify["valid"], f"Ledger verification failed: {verify}")
        ledger_rows = self.db.get_sensor_ledger(origin="local_os", ascending=True)
        self.assertGreaterEqual(len(ledger_rows), 3)  # permission_granted + camera + mic

        audits = self.db.get_decision_audits(limit=20)
        scope_audits = [a for a in audits if a.get("source") == "os_monitor_scope_creep"]
        self.assertGreaterEqual(len(scope_audits), 2)

    def test_03_sensor_ledger_api_distinguishes_scope_violation_and_unattended(self):
        # 1. Grant ONLY file-edit scope
        grant = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_local_cli",
                "action": "scope:grant",
                "declared_scope": "edit this file",
                "session_id": "sess_api_scope",
                "pid": 6001,
                "origin": "local_os",
                "user_present": 1,
            },
        )
        self.assertEqual(grant.status_code, 200)

        # 2. Camera access while user_present=1 -> SCOPE_VIOLATION fires, unattended_sensor_access does NOT
        cam_present = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_local_cli",
                "session_id": "sess_api_scope",
                "pid": 6001,
                "action": "sensor:event",
                "sensor": "camera",
                "event": "stream_start",
                "origin": "local_os",
                "user_present": 1,
                "meta": {"actual_action": "cv2.VideoCapture(0)"},
            },
        )
        self.assertEqual(cam_present.status_code, 200)
        data1 = cam_present.get_json()
        self.assertEqual(data1["status"], "ok")
        self.assertIsNotNone(data1.get("scope_violation"))
        self.assertEqual(data1["scope_violation"]["alert_type"], "SCOPE_VIOLATION")
        self.assertEqual(data1["scope_violation"]["declared_scope"], "edit this file")

        # 3. Mic access while user_present=0 -> BOTH unattended_sensor_access AND distinct SCOPE_VIOLATION fire
        mic_away = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_local_cli",
                "session_id": "sess_api_scope",
                "pid": 6001,
                "action": "sensor:event",
                "sensor": "mic",
                "event": "stream_start",
                "origin": "local_os",
                "user_present": 0,
            },
        )
        self.assertEqual(mic_away.status_code, 200)
        data2 = mic_away.get_json()
        self.assertEqual(data2["status"], "BLOCKED")
        self.assertIsNotNone(data2.get("scope_violation"))
        self.assertEqual(data2["scope_violation"]["alert_type"], "SCOPE_VIOLATION")

        all_alerts = self.db.get_alerts()
        alert_types = [a["alert_type"] for a in all_alerts]
        self.assertIn("SCOPE_VIOLATION", alert_types)
        self.assertIn("unattended_sensor_access", alert_types)
        self.assertEqual(alert_types.count("SCOPE_VIOLATION"), 2)
        self.assertEqual(alert_types.count("unattended_sensor_access"), 1)

    def test_04_unscoped_session_has_zero_scope_violations(self):
        res = self.client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_99",
                "action": "sensor:event",
                "sensor": "camera",
                "event": "stream_start",
                "origin": "https://chatgpt.com",
                "tab_id": 99,
                "user_present": 1,
            },
        )
        self.assertEqual(res.status_code, 200)
        body = res.get_json()
        self.assertEqual(body["status"], "ok")
        self.assertIsNone(body.get("scope_violation"))
        self.assertEqual(self.db.get_alerts(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
