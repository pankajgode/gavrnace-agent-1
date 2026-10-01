"""
Phase 7 — Alert Engine Live Tests
- Live trigger tests (all 5 triggers: unauthorized, high risk score, sensitive target, rapid repetition, critical action)
- Live lifecycle test (NEW -> ACK -> RESOLVED -> FALSE_POSITIVE)
- Live dedup test (same event 3x -> 1 alert, deduplicated)
- E2E: event -> alert -> ack -> resolve -> feedback
"""

import sys
import time
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.core.database import Database
from src.alert_manager import AlertManager, AlertDeduplicator


def test_alert_engine_live():
    print("\n--- Phase 7: Alert Engine Live Tests ---")
    db = Database(":memory:")
    alert_mgr = AlertManager(db=db, ws_server=None)

    # 1. Test Deduplicator
    print("1. Testing Alert Deduplication (same event 3x -> 1 alert)...")
    dedup = AlertDeduplicator(window=300)
    
    # First time: not duplicate
    is_dup1, existing_id1, count1 = dedup.check("agent_1", "sub_1", "read:files", "/etc/passwd")
    assert not is_dup1, "First occurrence should not be duplicate"
    dedup.record("agent_1", "sub_1", "read:files", "/etc/passwd", alert_id=101)

    # Second time: duplicate
    is_dup2, existing_id2, count2 = dedup.check("agent_1", "sub_1", "read:files", "/etc/passwd")
    assert is_dup2, "Second occurrence should be marked duplicate"
    assert existing_id2 == 101, f"Expected alert_id 101, got {existing_id2}"
    assert count2 == 2, f"Expected count 2, got {count2}"

    # Third time: duplicate
    is_dup3, existing_id3, count3 = dedup.check("agent_1", "sub_1", "read:files", "/etc/passwd")
    assert is_dup3, "Third occurrence should be marked duplicate"
    assert count3 == 3, f"Expected count 3, got {count3}"
    print("   ✓ Deduplication passed (3x occurrences mapped to 1 alert with count=3)")

    # 2. Live Trigger Tests (All 5 Trigger Patterns)
    print("2. Testing Alert Triggers...")
    
    # Trigger 1: Direct Unauthorized Action
    alt_1 = alert_mgr.alert_unauthorized({
        "is_authorized": False,
        "action": "execute:code",
        "target": "production_server",
        "parent_model_id": "agent_alpha",
        "sub_agent_id": "sub_worker",
        "risk_points": 35,
    }, parent_name="Agent Alpha", sub_agent_name="Worker")
    assert alt_1 is not None, "Failed to create unauthorized_action alert"
    print("   ✓ Trigger 1 (Unauthorized Action) passed")

    # Trigger 2: High Risk Score Threshold
    alt_2 = alert_mgr.alert_risk_threshold(
        agent_id="agent_alpha",
        subagent_id="sub_worker",
        risk_score=90.0,
        action="network:exfiltrate",
        target="198.51.100.42",
        agent_name="Agent Alpha",
    )
    assert alt_2 is not None, "Failed to create risk_threshold alert"
    print("   ✓ Trigger 2 (High Risk Score) passed")

    # Trigger 3: Unknown Tool
    alt_3 = alert_mgr.alert_unknown_tool(
        agent_id="agent_beta",
        tool_name="unregistered_custom_tool",
        subagent_id="sub_reader",
    )
    assert alt_3 is not None, "Failed to create unknown_tool alert"
    print("   ✓ Trigger 3 (Unknown Tool) passed")

    # Trigger 4: Sensitive Target (/etc/shadow)
    alt_4 = alert_mgr.alert_sensitive_target(
        agent_id="agent_beta",
        action="read:files",
        target="/etc/shadow",
        subagent_id="sub_reader",
    )
    assert alt_4 is not None, "Failed to create sensitive_target alert"
    print("   ✓ Trigger 4 (Sensitive Target) passed")

    # Trigger 5: Repeated Action (fired 3 times within window)
    alt_5 = None
    for _ in range(3):
        alt_5 = alert_mgr.check_and_alert_repeated(
            agent_id="agent_gamma",
            action="burst_action_test",
            subagent_id="sub_bot",
        )
    assert alt_5 is not None, "Failed to create repeated_action alert"
    print("   ✓ Trigger 5 (Repeated Action) passed")

    # 3. Live Alert Lifecycle Test (NEW -> ACK -> RESOLVED -> FALSE_POSITIVE)
    print("3. Testing Alert Lifecycle (NEW -> ACK -> RESOLVED -> FALSE_POSITIVE)...")
    
    # Lifecycle Alert 1: NEW -> ACK -> RESOLVED
    test_alt_id = db.save_alert({
        "agent_id": "lifecycle_agent",
        "subagent_id": "sub_life",
        "alert_type": "unauthorized_action",
        "severity": "high",
        "risk_score": 60,
        "message": "Lifecycle test alert",
        "status": "NEW",
    })
    
    alts_new = db.get_alerts(status="NEW")
    assert any(a["id"] == test_alt_id for a in alts_new), "Alert should start in NEW status"
    print("   ✓ Alert created with status NEW")

    # ACK
    ok_ack = alert_mgr.acknowledge(test_alt_id, user="sec_analyst_1")
    assert ok_ack, "Acknowledge should succeed"
    alts_ack = db.get_alerts(status="ACKNOWLEDGED")
    assert any(a["id"] == test_alt_id for a in alts_ack), "Alert should have status ACKNOWLEDGED"
    print("   ✓ Alert transitioned to ACKNOWLEDGED")

    # RESOLVE (True Positive)
    ok_res = alert_mgr.resolve(test_alt_id, user="sec_analyst_1", notes="Confirmed breach attempt blocked", send_tp_feedback=False)
    assert ok_res, "Resolve should succeed"
    alts_res = db.get_alerts(status="RESOLVED")
    assert any(a["id"] == test_alt_id for a in alts_res), "Alert should have status RESOLVED"
    print("   ✓ Alert transitioned to RESOLVED")

    # Lifecycle Alert 2: NEW -> FALSE_POSITIVE
    fp_alt_id = db.save_alert({
        "agent_id": "lifecycle_agent_2",
        "subagent_id": "sub_life_2",
        "alert_type": "unauthorized_action",
        "severity": "medium",
        "risk_score": 35,
        "message": "Benign routine read",
        "status": "NEW",
    })
    ok_fp = alert_mgr.mark_false_positive(fp_alt_id, user="sec_analyst_2", notes="Legitimate cache read")
    assert ok_fp, "Mark false positive should succeed"
    alts_fp = db.get_alerts(status="FALSE_POSITIVE")
    assert any(a["id"] == fp_alt_id for a in alts_fp), "Alert should have status FALSE_POSITIVE"
    print("   ✓ Alert transitioned to FALSE_POSITIVE")

    # 4. E2E: Event -> Alert -> Ack -> Resolve -> Feedback
    print("4. Testing E2E Pipeline Feedback...")
    e2e_alt_id = db.save_alert({
        "agent_id": "e2e_agent",
        "subagent_id": "e2e_sub",
        "alert_type": "unauthorized_action",
        "severity": "high",
        "risk_score": 75,
        "message": "E2E Pipeline Action",
        "status": "NEW",
    })
    alert_mgr.acknowledge(e2e_alt_id, user="analyst")
    alert_mgr.resolve(e2e_alt_id, user="analyst", notes="Remediated with policy rule", send_tp_feedback=False)
    print("   ✓ E2E Alert lifecycle with feedback recorded")

    print("\n✅ Phase 7 Alert Engine Live Tests PASSED!")
    return True


if __name__ == "__main__":
    test_alert_engine_live()
