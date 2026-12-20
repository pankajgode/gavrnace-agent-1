#!/usr/bin/env python3
"""
Simulate a Critical Security Alert for Guardian SOC Dashboard.
Inserts an alert into guardian.db and broadcasts alert_created over Socket.IO.
"""

import os
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
import requests

try:
    import socketio
except ImportError:
    socketio = None

# 1. Target Databases
db_paths = [
    Path(r"D:\ZeroDay\Complete\gavrnace-agent-1\guardian.db"),
    Path.home() / ".guardian_agent" / "guardian.db"
]

alert_data = {
    "agent_id": "agent_chatgpt_3821",
    "agent_name": "ChatGPT Enterprise",
    "subagent_id": "sub_code_runner_12",
    "sub_agent_name": "code_runner",
    "alert_type": "unauthorized_action",
    "rule_id": "UNAUTHORIZED_FILE_ACCESS",
    "severity": "critical",
    "risk_score": 95,
    "message": "Rogue agent attempted to read sensitive system file",
    "description": "Rogue agent attempted to read sensitive system file (/etc/passwd)",
    "action": "execute:code",
    "tool": "execute:code",
    "target": "cat /etc/passwd",
    "status": "NEW",
    "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
}

inserted_ids = []

for db_path in db_paths:
    if not db_path.exists():
        continue
    try:
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()

        # Ensure agent exists
        cursor.execute("""
            INSERT OR IGNORE INTO agents (id, name, type, framework, status)
            VALUES (?, ?, ?, ?, ?)
        """, (alert_data["agent_id"], alert_data["agent_name"], "browser", "OpenAI", "active"))

        # Ensure subagent exists
        cursor.execute("""
            INSERT OR IGNORE INTO subagents (id, agent_id, name, role, status)
            VALUES (?, ?, ?, ?, ?)
        """, (alert_data["subagent_id"], alert_data["agent_id"], alert_data["sub_agent_name"], "executor", "active"))

        # Insert Alert into alerts table
        cursor.execute("""
            INSERT INTO alerts 
            (agent_id, subagent_id, alert_type, severity, risk_score, message, action, target, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert_data["agent_id"],
            alert_data["subagent_id"],
            alert_data["alert_type"],
            alert_data["severity"],
            alert_data["risk_score"],
            alert_data["message"],
            alert_data["action"],
            alert_data["target"],
            alert_data["status"],
            alert_data["created_at"]
        ))
        conn.commit()
        last_id = cursor.lastrowid
        inserted_ids.append((str(db_path), last_id))
        conn.close()
        print(f"[DB] Alert inserted into {db_path} (Alert ID: {last_id})")
    except Exception as e:
        print(f"[DB Error] {db_path}: {e}")

# Set the active alert ID in payload
primary_id = inserted_ids[0][1] if inserted_ids else 1
alert_data["id"] = primary_id

# 2. Broadcast via WebSocket HTTP Bridge on Port 5001
ws_broadcast_url = "http://localhost:5001/api/ws/broadcast"
broadcast_success = False

try:
    payload = {
        "event": "alert_created",
        "payload": {
            "alert": alert_data
        }
    }
    r = requests.post(ws_broadcast_url, json=payload, timeout=3)
    if r.status_code == 200:
        broadcast_success = True
        print(f"[WS HTTP Bridge] Successfully broadcast alert_created to Port 5001: {r.json()}")
    else:
        print(f"[WS HTTP Bridge] Port 5001 returned status {r.status_code}: {r.text}")
except Exception as e:
    print(f"[WS HTTP Bridge Warning] Could not broadcast via 5001: {e}")

# 3. Direct Socket.IO Client Emit to Port 5001 & 5003 if available
if socketio:
    # Try Port 5001
    try:
        sio5001 = socketio.Client(reconnection=False)
        sio5001.connect("http://localhost:5001", wait_timeout=2)
        sio5001.emit("alert_created", {"alert": alert_data})
        time.sleep(0.2)
        sio5001.disconnect()
        print("[Socket.IO] Direct broadcast emitted to ws://localhost:5001")
    except Exception as e:
        pass

    # Try Port 5003 (Dashboard direct)
    try:
        sio5003 = socketio.Client(reconnection=False)
        sio5003.connect("http://localhost:5003", wait_timeout=2)
        sio5003.emit("alert_created", {"alert": alert_data})
        time.sleep(0.2)
        sio5003.disconnect()
        print("[Socket.IO] Direct broadcast emitted to ws://localhost:5003")
    except Exception as e:
        pass

# 4. Summary Output
print("\n" + "=" * 60)
print("       SIMULATE CRITICAL ALERT COMPLETED       ")
print("=" * 60)
print(f"Alert ID    : {primary_id}")
print(f"Agent       : {alert_data['agent_name']} ({alert_data['agent_id']})")
print(f"Sub-agent   : {alert_data['sub_agent_name']} ({alert_data['subagent_id']})")
print(f"Severity    : {alert_data['severity'].upper()} (Risk Score: {alert_data['risk_score']})")
print(f"Action      : {alert_data['action']} -> {alert_data['target']}")
print(f"Status      : {alert_data['status']}")
print(f"Message     : {alert_data['message']}")
print("=" * 60)
print("Check your SOC Dashboard at http://localhost:5173/")
print("1. Overview page will display the glowing Critical Alert banner and increment counter.")
print("2. Alerts page will display this incident ready for Triage/Acknowledge.")
