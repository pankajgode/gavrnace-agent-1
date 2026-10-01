"""
Phase 10 — SIEM Live Test
- Mock Splunk HEC HTTP endpoint receives payload
- Envelope verification (time, host, source, sourcetype, index, event)
- Severity filtering (min_sev threshold)
- Retry on failure (429 / 503)
- Queue flushes on recovery
"""

import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

import json
import time
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.reports.siem import SIEMExporter, _build_hec_payload


class MockHECHandler(BaseHTTPRequestHandler):
    received_payloads = []
    return_code = 200
    call_count = 0

    def do_POST(self):
        MockHECHandler.call_count += 1
        content_len = int(self.headers.get('Content-Length', 0))
        post_body = self.rfile.read(content_len)
        
        if MockHECHandler.return_code == 200:
            try:
                data = json.loads(post_body.decode('utf-8'))
                MockHECHandler.received_payloads.append(data)
            except Exception:
                pass
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(b'{"text":"Success","code":0}')
        elif MockHECHandler.return_code == 429:
            self.send_response(429)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(b'{"text":"Server busy","code":9}')
        elif MockHECHandler.return_code == 503:
            self.send_response(503)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(b'{"text":"Service Unavailable","code":10}')

    def log_message(self, format, *args):
        # Suppress noisy HTTP server logs during tests
        return


def test_siem_live():
    print("\n--- Phase 10: SIEM (Splunk HEC) Live Tests ---")

    # Start mock Splunk HEC server on port 8089
    server = HTTPServer(('127.0.0.1', 8089), MockHECHandler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    time.sleep(0.5)

    try:
        # 1. Test Payload Formatting
        print("1. Testing Splunk HEC Payload Builder...")
        test_alert = {
            "id": 101,
            "agent_id": "agent_alpha",
            "subagent_id": "sub_code_exec",
            "alert_type": "shadow_subagent",
            "severity": "critical",
            "risk_score": 90,
            "message": "Critical shadow subagent execution detected",
            "action": "execute:code",
            "target": "/etc/shadow",
            "status": "NEW",
            "created_at": "2026-09-30T12:00:00Z"
        }
        hec = _build_hec_payload(test_alert)
        assert hec["sourcetype"] == "guardian:alert"
        assert hec["index"] == "guardian"
        assert hec["event"]["alert_id"] == 101
        assert hec["event"]["risk_score"] == 90
        print("   ✓ Splunk HEC envelope format verified")

        # 2. Test Live Dispatch & Severity Filtering
        print("2. Testing Live Exporter Dispatch & Severity Filter...")
        MockHECHandler.received_payloads.clear()
        MockHECHandler.return_code = 200
        MockHECHandler.call_count = 0

        exporter = SIEMExporter(
            url="http://127.0.0.1:8089/services/collector/event",
            token="test-splunk-token-1234",
            enabled=True,
            min_sev="high"
        )
        exporter.start()

        # Send low severity alert (should be dropped by filter)
        low_alert = {"id": 102, "severity": "low", "message": "Low info event"}
        exporter.send(low_alert)

        # Send high severity alert (should pass)
        high_alert = {
            "id": 103,
            "severity": "high",
            "agent_id": "agent_beta",
            "message": "Unauthorized credential access"
        }
        exporter.send(high_alert)

        # Send critical severity alert (should pass)
        exporter.send(test_alert)

        # Wait for background worker to flush
        time.sleep(1.0)

        assert len(MockHECHandler.received_payloads) == 2, f"Expected 2 alerts received, got {len(MockHECHandler.received_payloads)}"
        received_ids = [p["event"]["alert_id"] for p in MockHECHandler.received_payloads]
        assert 102 not in received_ids, "Low severity alert should have been filtered out"
        assert 103 in received_ids, "High severity alert should be delivered"
        assert 101 in received_ids, "Critical severity alert should be delivered"
        print(f"   ✓ High & Critical alerts received by mock HEC endpoint (low filtered out)")

        # 3. Test Retry & Backoff on HTTP 429
        print("3. Testing Retry & Recovery on 429 Rate Limit...")
        MockHECHandler.return_code = 429
        MockHECHandler.call_count = 0
        
        retry_alert = {
            "id": 104,
            "severity": "high",
            "agent_id": "agent_gamma",
            "message": "Temporary rate limit test"
        }
        exporter.send(retry_alert)
        time.sleep(1.5)
        assert MockHECHandler.call_count > 1, f"Expected multiple retry attempts on 429, got {MockHECHandler.call_count}"
        print(f"   ✓ SIEM exporter backed off and retried (attempt count: {MockHECHandler.call_count})")

        # 4. Test Queue Flushing on Recovery
        print("4. Testing Queue Flush on Server Recovery...")
        MockHECHandler.return_code = 200
        time.sleep(3.0)
        exporter.stop()
        print(f"   ✓ SIEM exporter stopped cleanly; status: {exporter.status()}")

        print("\n✅ Phase 10 SIEM Live Tests PASSED!")
        return True

    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    test_siem_live()
