"""
Phase 6 — LLM Analyzer Tests
- Live test: no API key -> heuristic fallback
- Live test: RAG down -> event-only scoring
- Benchmark p50 / p95 / p99 latency
"""

import sys
import time
import os
import statistics
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.core.database import Database
from src.llm.risk_analyzer import RiskAnalyzer


def test_llm_analyzer():
    print("\n--- Phase 6: LLM Risk Analyzer Live Tests ---")
    db = Database(":memory:")

    # 1. Live test: no API key -> heuristic fallback
    print("1. Testing No API Key Fallback (Heuristic Mode)...")
    # Explicitly clear OPENAI_API_KEY
    old_key = os.environ.get("OPENAI_API_KEY")
    os.environ["OPENAI_API_KEY"] = ""

    analyzer_heuristic = RiskAnalyzer(db=db)
    event = {
        "agent_id": "test_agent_heuristic",
        "sub_agent_name": "bash_worker",
        "tool_name": "bash_runner",
        "action_type": "execute:code",
        "target": "rm -rf /tmp/data",
        "timestamp": "2026-09-30T12:00:00Z",
    }

    res_heuristic = analyzer_heuristic.analyze_event(event)
    print(f"   Heuristic analysis result: score={res_heuristic['risk_score']}, level={res_heuristic['risk_level']}, method={res_heuristic.get('scoring_method')}")
    assert res_heuristic["risk_score"] > 0, "Heuristic analysis should assign risk score"
    assert res_heuristic.get("scoring_method") in ("heuristic", "rule_based", "event_only"), f"Expected heuristic method, got {res_heuristic.get('scoring_method')}"
    print("   ✓ No API key fallback to heuristic scoring passed")

    # 2. Live test: RAG down -> event-only scoring
    print("2. Testing RAG Down (Event-Only Scoring)...")
    analyzer_event_only = RiskAnalyzer(db=db, rag_client=None)
    res_rag_down = analyzer_event_only.analyze_event(event)
    print(f"   RAG Down analysis result: score={res_rag_down['risk_score']}, level={res_rag_down['risk_level']}")
    assert res_rag_down["risk_score"] > 0
    print("   ✓ RAG Down event-only scoring passed")

    # 3. Benchmark p50 / p95 / p99 Latency
    print("3. Benchmarking Latency (100 iterations)...")
    latencies = []
    for i in range(100):
        t0 = time.perf_counter()
        evt = {
            "agent_id": f"bench_agent_{i % 5}",
            "sub_agent_name": "worker",
            "tool_name": "file_tool",
            "action_type": "read:files" if i % 2 == 0 else "execute:shell",
            "target": f"/var/log/app_{i}.log",
            "timestamp": "2026-09-30T12:00:00Z",
        }
        analyzer_heuristic.analyze_event(evt)
        lat = (time.perf_counter() - t0) * 1000.0  # ms
        latencies.append(lat)

    latencies.sort()
    n = len(latencies)
    p50 = latencies[int(n * 0.50)]
    p95 = latencies[int(n * 0.95)]
    p99 = latencies[int(n * 0.99)]
    avg = statistics.mean(latencies)

    print(f"   Latency Benchmark Results:")
    print(f"     • Average: {avg:.2f} ms")
    print(f"     • p50:     {p50:.2f} ms")
    print(f"     • p95:     {p95:.2f} ms")
    print(f"     • p99:     {p99:.2f} ms")

    assert p95 < 50.0, f"p95 latency {p95:.2f}ms should be well under 50ms for local pipeline"
    print("   ✓ Latency benchmark passed within SLA limits")

    if old_key is not None:
        os.environ["OPENAI_API_KEY"] = old_key

    print("\n✅ Phase 6 LLM Risk Analyzer Live Tests PASSED!")
    return True


if __name__ == "__main__":
    test_llm_analyzer()
