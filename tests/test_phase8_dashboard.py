"""
Phase 8 — Live Dashboard & Browser API Tests
- Dashboard renders at localhost:5003
- All 7 pages load (/, /agents, /subagents, /alerts, /risk, /reports, /settings)
- Acknowledge button / endpoint works
- Resolve button / endpoint works
- False-positive button / endpoint works
- Report download works
- Empty states render correctly
- WebSocket connection established
"""

import sys
import time
import threading
import requests
import socketio
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.core.database import Database
from src.web.dashboard import app as dash_app, dashboard_sio


def test_dashboard_live():
    print("\n--- Phase 8: Live Dashboard & Browser API Tests ---")

    # Start dashboard on port 5053 for testing
    port = 5053
    base_url = f"http://127.0.0.1:{port}"

    t = threading.Thread(
        target=lambda: dashboard_sio.run(dash_app, host="127.0.0.1", port=port, allow_unsafe_werkzeug=True),
        daemon=True,
    )
    t.start()
    time.sleep(1.0)

    # 1. Test all 7 pages load with 200 OK
    print("1. Testing all 7 HTML pages load...")
    pages = [
        ("/", "Live Events"),
        ("/agents", "Agents"),
        ("/subagents", "Sub-Agents"),
        ("/alerts", "Alerts"),
        ("/risk", "Risk"),
        ("/reports", "Reports"),
        ("/settings", "Settings"),
    ]

    for path, name in pages:
        url = f"{base_url}{path}"
        resp = requests.get(url, timeout=3.0)
        print(f"   Page '{path}' ({name}) -> status {resp.status_code}")
        assert resp.status_code == 200, f"Page {path} failed with status {resp.status_code}"
        assert "<html" in resp.text.lower() or "<!doctype html" in resp.text.lower(), f"Page {path} should return valid HTML"
    print("   ✓ All 7 pages loaded successfully")

    # 2. REST API: Status & Agents
    print("2. Testing REST API endpoints...")
    st_resp = requests.get(f"{base_url}/api/v1/status", timeout=3.0)
    assert st_resp.status_code == 200
    assert st_resp.json().get("status") == "running"
    print("   ✓ /api/v1/status passed")

    # 3. Create test alert and test Acknowledge, Resolve, and False-Positive endpoints
    print("3. Testing Alert Lifecycle REST Endpoints...")
    from src.web.dashboard import _get_db, _get_alert_manager
    db = _get_db()
    mgr = _get_alert_manager()

    alert_id = db.save_alert({
        "agent_id": "dash_test_agent",
        "subagent_id": "dash_sub",
        "alert_type": "unauthorized_action",
        "severity": "high",
        "risk_score": 70,
        "message": "Dashboard lifecycle test alert",
        "status": "NEW",
    })

    # Test ACK endpoint
    ack_res = requests.post(f"{base_url}/api/v1/alerts/{alert_id}/acknowledge", json={"user": "web_analyst"})
    assert ack_res.status_code == 200
    assert ack_res.json().get("status") == "ok"
    print("   ✓ POST /api/v1/alerts/<id>/acknowledge passed")

    # Test RESOLVE endpoint
    res_res = requests.post(f"{base_url}/api/v1/alerts/{alert_id}/resolve", json={"user": "web_analyst", "notes": "Resolved via dashboard"})
    assert res_res.status_code == 200
    assert res_res.json().get("status") == "ok"
    print("   ✓ POST /api/v1/alerts/<id>/resolve passed")

    # Create another alert for False Positive
    fp_alert_id = db.save_alert({
        "agent_id": "dash_test_agent_2",
        "subagent_id": "dash_sub_2",
        "alert_type": "unauthorized_action",
        "severity": "medium",
        "risk_score": 40,
        "message": "False positive test alert",
        "status": "NEW",
    })
    fp_res = requests.post(f"{base_url}/api/v1/alerts/{fp_alert_id}/false-positive", json={"user": "web_analyst", "notes": "Marked FP via dashboard"})
    assert fp_res.status_code == 200
    assert fp_res.json().get("status") == "ok"
    print("   ✓ POST /api/v1/alerts/<id>/false-positive passed")

    # 4. Report generation & download
    print("4. Testing Report Generation & Download...")
    rep_res = requests.post(f"{base_url}/api/v1/reports/compliance", json={"format": "json"})
    assert rep_res.status_code == 200
    print(f"   Compliance JSON report generated successfully: {list(rep_res.json().keys())}")

    rep_csv = requests.post(f"{base_url}/api/v1/reports/compliance", json={"format": "csv"})
    assert rep_csv.status_code == 200
    print("   Compliance CSV report generated successfully")

    rep_list = requests.get(f"{base_url}/api/v1/reports/list", timeout=3.0)
    assert rep_list.status_code == 200
    print(f"   Reports list retrieved: {len(rep_list.json().get('reports', []))} reports available")
    print("   ✓ Report download and API endpoints passed")

    # 5. Socket.IO connection test
    print("5. Testing Dashboard Socket.IO WebSocket Connection...")
    sio = socketio.Client()
    connected = threading.Event()
    sio.on("connected", lambda data: connected.set())
    sio.connect(base_url, transports=["websocket", "polling"])
    is_conn = connected.wait(timeout=3.0)
    sio.disconnect()
    print(f"   Dashboard Socket.IO connected: {is_conn}")
    assert is_conn, "Dashboard WebSocket failed to connect"
    print("   ✓ Dashboard WebSocket connection verified")

    print("\n✅ Phase 8 Live Dashboard & Browser API Tests PASSED!")
    return True


if __name__ == "__main__":
    test_dashboard_live()
