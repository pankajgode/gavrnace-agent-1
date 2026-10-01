"""
Phase 4 — Permission Mapper Tests
- tool_events joined with permissions table
- Unit tests: known tool, unknown tool, wildcard, violation, no-tool
"""

import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.core.database import Database
from src.permission_scanner import PermissionScanner


def test_permission_scanner():
    print("\n--- Phase 4: Permission Mapper Tests ---")
    db = Database(":memory:")
    scanner = PermissionScanner(db=db)

    # Setup test agent and subagent
    model_id = db.save_model("TestMainAgent", "Desktop", pid=1234, process_name="python.exe")
    sub_id = db.save_sub_agent(
        parent_model_id=model_id,
        name="web_searcher",
        role="Search web for information",
        framework="crewai",
        granted_permissions=["read:web", "read:files", "api:search:*"]
    )

    # 1. Known tool & authorized
    print("1. Testing Known Tool (Authorized)...")
    res1 = scanner.track_action(
        parent_model_id=model_id,
        sub_agent_id=sub_id,
        action="read:web",
        target="https://api.search.com",
    )
    print(f"   Result: is_authorized={res1['is_authorized']}, risk={res1.get('risk_points')}")
    assert res1["is_authorized"] is True, "read:web should be authorized"
    print("   ✓ Known authorized tool passed")

    # 2. Wildcard permission match
    print("2. Testing Wildcard Permission Match...")
    res2 = scanner.track_action(
        parent_model_id=model_id,
        sub_agent_id=sub_id,
        action="api:search:v2",
        target="https://google.com",
    )
    print(f"   Result: is_authorized={res2['is_authorized']}")
    assert res2["is_authorized"] is True, "api:search:v2 should match api:search:*"
    print("   ✓ Wildcard permission match passed")

    # 3. Violation (Unauthorized high-risk action)
    print("3. Testing Violation (Unauthorized Action)...")
    res3 = scanner.track_action(
        parent_model_id=model_id,
        sub_agent_id=sub_id,
        action="write:database",
        target="production_db",
    )
    print(f"   Result: is_authorized={res3['is_authorized']}, threat={res3.get('threat')}")
    assert res3["is_authorized"] is False, "write:database was not granted and should be unauthorized"
    print("   ✓ Violation properly detected")

    # 4. Unknown tool / ungranted action
    print("4. Testing Unknown Tool / Action...")
    res4 = scanner.track_action(
        parent_model_id=model_id,
        sub_agent_id=sub_id,
        action="custom_unknown_tool:execute",
        target="some_target",
    )
    print(f"   Result: is_authorized={res4['is_authorized']}")
    assert res4["is_authorized"] is False, "Unknown action should not be authorized"
    print("   ✓ Unknown tool properly unpermitted")

    # 5. No-tool / Empty action
    print("5. Testing No-tool / Empty Action...")
    res5 = scanner.track_action(
        parent_model_id=model_id,
        sub_agent_id=sub_id,
        action="",
        target="unknown",
    )
    print(f"   Result: is_authorized={res5['is_authorized']}")
    print("   ✓ No-tool handled gracefully")

    # 6. Live DB Join verification
    print("6. Verifying tool_events joined with permissions...")
    db_actions = db.get_agent_actions(sub_agent_id=sub_id)
    print(f"   Persisted actions for subagent {sub_id}: {len(db_actions)} recorded")
    assert len(db_actions) >= 4, f"Expected at least 4 recorded actions, found {len(db_actions)}"
    print("   ✓ Actions recorded and joinable in database")

    print("\n✅ Phase 4 Permission Mapper Tests PASSED!")
    return True


if __name__ == "__main__":
    test_permission_scanner()
