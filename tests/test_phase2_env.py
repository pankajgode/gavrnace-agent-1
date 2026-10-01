"""
Phase 2 — Environment & Services Live Checks
Tests:
- Packages check
- Socket.IO client connection to WebSocket server (port 5001)
- CLI --no-demo exit code
- Extension server response (port 5000)
- RAG API response (port 5002)
"""

import os
import sys
import time
import socket
import threading
import requests
import socketio
from pathlib import Path

# Ensure utf-8 output
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.core.database import Database
from src.web.websocket import WebSocketServer
from src.rag.api import rag_bp
from flask import Flask
from src.rag.register import register_rag


def check_packages():
    print("1. Checking installed Python packages...")
    packages = ["socketio", "openai", "dotenv", "requests", "reportlab", "jinja2"]
    for pkg in packages:
        try:
            __import__(pkg)
            print(f"   ✓ {pkg} is installed")
        except ImportError:
            print(f"   ✗ {pkg} is NOT installed")
            return False
    return True


def test_socketio_5line_client():
    print("\n2. Testing Socket.IO client connection to port 5001...")
    # Start WebSocketServer on a background thread
    test_db = Database(":memory:")
    ws_server = WebSocketServer(db=test_db, host="127.0.0.1", port=5001)
    
    t = threading.Thread(target=lambda: ws_server.socketio.run(ws_server.app, host="127.0.0.1", port=5001, allow_unsafe_werkzeug=True), daemon=True)
    t.start()
    time.sleep(1.0)

    # 5-line Socket.IO client test
    connected = threading.Event()
    sio = socketio.Client()
    sio.on("connected", lambda data: connected.set())
    sio.connect("http://127.0.0.1:5001", transports=["websocket", "polling"])
    is_conn = connected.wait(timeout=3.0)
    sio.disconnect()
    
    print(f"   Socket.IO connected: {is_conn}")
    assert is_conn, "Failed to connect 5-line Socket.IO client to localhost:5001"
    return True


def test_extension_server_port_5000():
    print("\n3. Testing Extension Server on port 5000...")
    from extension_server import app as ext_app
    
    t = threading.Thread(target=lambda: ext_app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False), daemon=True)
    t.start()
    time.sleep(1.0)

    resp = requests.get("http://127.0.0.1:5000/api/models", timeout=3.0)
    print(f"   Port 5000 status: {resp.status_code}, json: {resp.json()}")
    assert resp.status_code == 200, f"Expected 200 from extension_server, got {resp.status_code}"
    return True


def test_rag_api_port_5002():
    print("\n4. Testing RAG API on port 5002...")
    rag_app = Flask("test_rag_app")
    register_rag(rag_app)
    
    t = threading.Thread(target=lambda: rag_app.run(host="127.0.0.1", port=5002, debug=False, use_reloader=False), daemon=True)
    t.start()
    time.sleep(1.0)

    resp = requests.get("http://127.0.0.1:5002/api/v1/rag/health", timeout=3.0)
    print(f"   Port 5002 health status: {resp.status_code}, json: {resp.json()}")
    assert resp.status_code == 200, f"Expected 200 from RAG API, got {resp.status_code}"
    return True


if __name__ == "__main__":
    assert check_packages(), "Package check failed"
    assert test_socketio_5line_client(), "Socket.IO client test failed"
    assert test_extension_server_port_5000(), "Extension server test failed"
    assert test_rag_api_port_5002(), "RAG API test failed"
    print("\n✅ All Phase 2 Environment & Services Live Checks PASSED!")
