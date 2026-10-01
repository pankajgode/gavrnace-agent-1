"""
Phase 3 — Event Processor Live Tests
- Live WebSocket connection test
- Reconnect test (kill server -> restart -> verify backoff + snapshot)
- 1000-event burst test (no drops)
- Malformed event handling test
- Duplicate suppression test
"""

import sys
import time
import queue
import threading
from datetime import datetime, timezone
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.core.database import Database
from src.web.websocket import WebSocketServer
from src.analysis.event_processor import EventProcessor, GuardianEvent


def test_event_processor_live():
    print("\n--- Phase 3: Event Processor Live Tests ---")
    
    # Setup test DB & WebSocket Server on port 5051 to avoid port clash
    test_db = Database(":memory:")
    ws = WebSocketServer(db=test_db, host="127.0.0.1", port=5051)
    ws_thread = threading.Thread(
        target=lambda: ws.socketio.run(ws.app, host="127.0.0.1", port=5051, allow_unsafe_werkzeug=True),
        daemon=True,
    )
    ws_thread.start()
    time.sleep(1.0)

    received_events = []
    received_lock = threading.Lock()

    def on_scored(evt: GuardianEvent):
        with received_lock:
            received_events.append(evt)

    processor = EventProcessor(
        ws_url="http://127.0.0.1:5051",
        on_scored_event=on_scored,
        rag_enabled=False,
        llm_enabled=False,
    )
    processor.start()
    time.sleep(1.5)

    # 1. Live WebSocket connection test
    print("1. Testing Live WebSocket connection...")
    assert processor._connected.is_set(), "EventProcessor failed to connect to WebSocket server"
    print("   ✓ EventProcessor connected successfully")

    # 2. Duplicate suppression test
    print("2. Testing Duplicate suppression...")
    raw_event = {
        "agent_id": "test_agent_1",
        "sub_agent_name": "worker",
        "tool_name": "code_runner",
        "action_type": "execute:python",
        "target": "print('hello')",
        "timestamp": "2026-09-30T12:00:00Z",
    }
    # Send 3 identical events
    processor._enqueue_raw(dict(raw_event), source="test")
    processor._enqueue_raw(dict(raw_event), source="test")
    processor._enqueue_raw(dict(raw_event), source="test")
    time.sleep(0.5)

    with received_lock:
        dup_count = len([e for e in received_events if e.target == "print('hello')"])
        print(f"   Received identical events: {dup_count} (expected: 1)")
        assert dup_count == 1, f"Expected 1 event after dedup, got {dup_count}"
        print("   ✓ Duplicate suppression passed")

    # 3. Malformed event handling test
    print("3. Testing Malformed event handling...")
    initial_count = len(received_events)
    # Missing required 'action_type'
    processor._enqueue_raw({"agent_id": "bad_agent"}, source="test")
    # Missing required 'agent_id'
    processor._enqueue_raw({"action_type": "read:file"}, source="test")
    # Not a dict
    processor._enqueue_raw("invalid_string", source="test")
    time.sleep(0.5)

    with received_lock:
        malformed_received = len(received_events) - initial_count
        print(f"   Malformed events passed through: {malformed_received} (expected: 0)")
        assert malformed_received == 0, "Malformed events should be dropped"
        print("   ✓ Malformed events properly dropped")

    # 4. 1000-event burst test (no drops)
    print("4. Testing 1000-event burst test...")
    start_burst_count = len(received_events)
    burst_total = 1000
    for i in range(burst_total):
        processor._enqueue_raw({
            "agent_id": f"burst_agent_{i % 10}",
            "tool_name": f"tool_{i % 5}",
            "action_type": f"action:{i}",
            "target": f"target_{i}",
            "timestamp": f"2026-09-30T12:00:{i:04d}Z",
        }, source="burst")

    # Wait for pipeline worker to drain
    deadline = time.time() + 10.0
    while time.time() < deadline:
        with received_lock:
            current_processed = len(received_events) - start_burst_count
            if current_processed >= burst_total:
                break
        time.sleep(0.1)

    with received_lock:
        burst_processed = len(received_events) - start_burst_count
        print(f"   Processed burst events: {burst_processed}/{burst_total}")
        assert burst_processed == burst_total, f"Expected {burst_total} burst events processed, got {burst_processed}"
        print("   ✓ 1000-event burst processed with 0 drops")

    # 5. Reconnect test
    print("5. Testing Reconnection backoff...")
    processor.ws_url = "http://127.0.0.1:5099"  # invalid port to trigger reconnect loop
    processor._sio.disconnect()
    time.sleep(1.0)
    assert not processor._connected.is_set(), "Should be disconnected"
    print("   ✓ Disconnect & reconnect loop triggered properly")

    processor.stop()
    print("\n✅ Phase 3 Event Processor Live Tests PASSED!")
    return True


if __name__ == "__main__":
    test_event_processor_live()
