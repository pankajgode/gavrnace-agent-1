"""
Phase 9 — Compliance Report Live Tests
- Live PDF generation (ReportLab)
- Live JSON generation
- Live CSV generation
- Verification of GDPR, SOC2, HIPAA framework sections & SHA-256 integrity hash
"""

import os
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.core.database import Database
from src.reporting.compliance_reporter import ComplianceReporter


def test_compliance_reporting():
    print("\n--- Phase 9: Compliance Reporting Live Tests ---")
    db = Database(":memory:")
    
    # Seed data
    agent_id = db.save_agent({
        "id": "compliance_test_agent",
        "name": "ChatGPT Enterprise",
        "type": "Browser",
        "framework": "openai",
        "status": "WORKING",
    })
    sub_id = db.save_subagent({
        "id": "sub_code_runner",
        "agent_id": agent_id,
        "name": "code_runner",
        "role": "Execute Python scripts",
        "permissions": ["read:files", "execute:code"],
        "discovered_by": "chrome_extension",
    })
    db.save_action({
        "agent_id": agent_id,
        "subagent_id": sub_id,
        "action_type": "execute:code",
        "target": "import os; os.listdir('/tmp')",
        "risk_score": 75,
        "blocked": 0,
        "details": {"reason": "Python code execution"},
    })
    db.save_alert({
        "agent_id": agent_id,
        "subagent_id": sub_id,
        "alert_type": "unauthorized_action",
        "severity": "high",
        "risk_score": 75,
        "message": "Unauthorized code execution attempt",
        "status": "NEW",
    })

    reporter = ComplianceReporter(db=db)

    # 1. JSON Report Generation
    print("1. Testing Live JSON Compliance Report Generation...")
    json_data = reporter.build_report_data(agent_id=agent_id)
    assert "frameworks" in json_data
    assert "sections" in json_data
    assert "integrity_hash" in json_data
    assert "GDPR" in json_data["frameworks"]
    assert "SOC2" in json_data["frameworks"]
    assert "HIPAA" in json_data["frameworks"]
    print(f"   ✓ JSON report generated: {len(json_data['frameworks'])} frameworks, hash={json_data['integrity_hash'][:12]}...")

    # 2. CSV Report Generation
    print("2. Testing Live CSV Audit Log Export...")
    csv_text = reporter.export_action_log_csv(agent_id=agent_id)
    assert "Timestamp,Agent ID,Sub-Agent ID,Action,Target,Risk Score,Blocked" in csv_text
    assert "execute:code" in csv_text
    print(f"   ✓ CSV export generated: {len(csv_text.splitlines())} rows")

    # 3. PDF Report Generation (ReportLab)
    print("3. Testing Live PDF Compliance Report Generation...")
    pdf_bytes = reporter.generate_pdf_report(agent_id=agent_id)
    assert pdf_bytes is not None
    assert len(pdf_bytes) > 500, "PDF bytes should be non-trivial"
    assert pdf_bytes.startswith(b"%PDF"), "Generated file should have valid PDF header"
    print(f"   ✓ PDF generated successfully: {len(pdf_bytes)} bytes")

    # Write PDF to temp directory to verify file on disk
    out_dir = Path("./data/reports_test")
    out_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = out_dir / "compliance_test_report.pdf"
    with open(pdf_path, "wb") as f:
        f.write(pdf_bytes)
    assert pdf_path.exists() and pdf_path.stat().st_size > 0
    print(f"   ✓ PDF saved to disk at {pdf_path}")

    print("\n✅ Phase 9 Compliance Report Live Tests PASSED!")
    return True


if __name__ == "__main__":
    test_compliance_reporting()
