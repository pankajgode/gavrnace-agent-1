"""
Phase 5 — RAG Integration Live Tests
- RAG up -> query succeeds
- RAG down -> heuristic fallback fires
- RAG slow -> 2s timeout fires
- RAG 429 -> exponential backoff fires
"""

import sys
import time
import threading
from pathlib import Path
from flask import Flask, jsonify, request

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.llm.rag_client import RAGClient


def test_rag_integration():
    print("\n--- Phase 5: RAG Integration Live Tests ---")

    # 1. Mock Server to test RAG up, slow (timeout), and 429 backoff
    mock_app = Flask("mock_rag_server")
    state = {
        "call_count_429": 0,
        "slow_delay": 0.0,
    }

    @mock_app.route("/api/v1/rag/health", methods=["GET"])
    def mock_health():
        return jsonify({"status": "ok", "service": "guardian-rag"})

    @mock_app.route("/api/v1/rag/query", methods=["POST"])
    def mock_query():
        if state["slow_delay"] > 0:
            time.sleep(state["slow_delay"])
            return jsonify({"query": "slow", "similar_threats": []})

        if request.headers.get("X-Test-429"):
            state["call_count_429"] += 1
            if state["call_count_429"] < 3:
                return jsonify({"error": "rate_limited"}), 429
            return jsonify({
                "query": "recovered_after_429",
                "similar_threats": [{"id": "THREAT-01", "name": "Recovered Threat"}],
                "related_cves": [],
                "remediation_hint": "Fixed rate limit",
                "total_retrieved": 1,
                "similar_feedback": [],
            }), 200

        data = request.json or {}
        return jsonify({
            "query": "normal_query",
            "similar_threats": [
                {
                    "id": "THREAT-SQLI",
                    "name": "SQL Injection",
                    "severity": "critical",
                    "distance": 0.12,
                }
            ],
            "related_cves": ["CVE-2024-1234"],
            "remediation_hint": "Use parameterized queries",
            "total_retrieved": 1,
            "similar_feedback": [],
        }), 200

    server_thread = threading.Thread(
        target=lambda: mock_app.run(host="127.0.0.1", port=5092, debug=False, use_reloader=False),
        daemon=True,
    )
    server_thread.start()
    time.sleep(1.0)

    sample_event = {
        "agent_id": "test_gpt4",
        "sub_agent_name": "db_tool",
        "action_type": "write:database",
        "target": "SELECT * FROM users; DROP TABLE logs;",
    }

    # 1. RAG Up -> query succeeds
    print("1. Testing RAG Up (Query Succeeds)...")
    client = RAGClient(base_url="http://127.0.0.1:5092", timeout=2.0)
    res = client.query(sample_event)
    print(f"   Similar threats retrieved: {len(res.get('similar_threats', []))}")
    assert len(res.get("similar_threats", [])) > 0, "Expected retrieved threats"
    assert res.get("remediation_hint") == "Use parameterized queries"
    print("   ✓ RAG Up test passed")

    # 2. RAG Down -> heuristic fallback fires
    print("2. Testing RAG Down (Heuristic Fallback)...")
    dead_client = RAGClient(base_url="http://127.0.0.1:5099", timeout=1.0)  # dead port
    res_down = dead_client.query(sample_event)
    print(f"   Fallback response keys: {list(res_down.keys())}")
    assert res_down.get("total_retrieved") == 0
    assert "similar_threats" in res_down
    print("   ✓ RAG Down graceful degradation passed")

    # 3. RAG Slow -> 2s timeout fires gracefully
    print("3. Testing RAG Slow (Timeout Fires)...")
    state["slow_delay"] = 3.0  # longer than 1.0s timeout
    fast_timeout_client = RAGClient(base_url="http://127.0.0.1:5092", timeout=0.8)
    t0 = time.time()
    res_slow = fast_timeout_client.query(sample_event)
    elapsed = time.time() - t0
    state["slow_delay"] = 0.0
    print(f"   Elapsed: {elapsed:.2f}s, Response: {res_slow}")
    assert elapsed < 7.0, f"Expected timeout under 7s with retries, got {elapsed:.2f}s"
    assert res_slow.get("total_retrieved") == 0
    print("   ✓ 2s Timeout test passed")

    # 4. RAG 429 -> exponential backoff & retry
    print("4. Testing RAG 429 (Exponential Backoff & Retry)...")
    backoff_client = RAGClient(base_url="http://127.0.0.1:5092", timeout=3.0)
    backoff_client._session.headers.update({"X-Test-429": "true"})
    res_429 = backoff_client.query(sample_event)
    print(f"   Call count before success: {state['call_count_429']}, Res: {res_429.get('remediation_hint')}")
    assert state["call_count_429"] >= 3, "Expected at least 3 attempts with backoff"
    assert res_429.get("remediation_hint") == "Fixed rate limit"
    print("   ✓ 429 Backoff & Recovery test passed")

    print("\n✅ Phase 5 RAG Integration Live Tests PASSED!")
    return True


if __name__ == "__main__":
    test_rag_integration()
