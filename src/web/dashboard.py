"""
Guardian Agent — Web Dashboard (Phase 8)

Flask app on port 5003 that:
  • Serves the browser-facing dashboard (Flask templates + vanilla JS)
  • Subscribes to Person A's WebSocket server (port 5001) as a client
  • Relays events to connected browser clients via its own Socket.IO endpoint
  • Exposes REST API for alert lifecycle management, agent quarantine, + compliance reports

Pages
-----
  /               Live event stream
  /agents         Main agents list
  /subagents      Sub-agents grouped by parent
  /alerts         Alert feed with severity filter
  /risk           Risk scores overview
  /reports        Compliance report list + on-demand generation
  /settings       Config viewer (read-only)

REST API
--------
  GET  /api/v1/status
  GET  /api/v1/agents
  POST /api/v1/agents/<agent_id>/quarantine
  GET  /api/v1/alerts?status=NEW
  POST /api/v1/alerts/<id>/acknowledge
  POST /api/v1/alerts/<id>/resolve
  POST /api/v1/alerts/<id>/false-positive
  POST /api/v1/reports/compliance
  GET  /api/v1/reports/list
"""

import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

import json
import logging
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import socketio as sio_client
from flask import Flask, jsonify, render_template, request, send_file
from flask_cors import CORS
from flask_socketio import SocketIO, emit

logger = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────
_DASHBOARD_PORT = int(os.getenv("DASHBOARD_PORT", 5003))
_WS_SERVER_URL  = os.getenv("WS_SERVER_URL", "http://localhost:5001")
_ROOT_DIR       = Path(__file__).resolve().parent.parent.parent
try:
    from dotenv import load_dotenv
    load_dotenv(_ROOT_DIR / ".env")
except Exception:
    pass
_env_db         = os.getenv("GUARDIAN_DB")
if _env_db:
    _DB_PATH = str((_ROOT_DIR / _env_db) if not Path(_env_db).is_absolute() else Path(_env_db))
else:
    _DB_PATH = str(_ROOT_DIR / "guardian.db")

# ── Flask + Socket.IO setup ───────────────────────────────
app = Flask(__name__, template_folder="templates")
app.config["SECRET_KEY"] = "guardian-dashboard"
CORS(app, resources={r"/api/*": {"origins": ["http://localhost:5173", "http://127.0.0.1:5173"]}})
dashboard_sio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")


def _get_db():
    from src.core.database import Database
    return Database(_DB_PATH)


def _get_alert_manager():
    from src.alert_manager import AlertManager
    return AlertManager(db=_get_db(), ws_server=None)


_last_splunk_alerts: Dict[str, float] = {}


def send_to_splunk(alert_data: dict) -> None:
    """
    Send alert data to Splunk HTTP Event Collector (HEC) if SIEM_URL is configured.
    Reads SIEM_URL (e.g., http://localhost:8088/services/collector) and SIEM_TOKEN from environment.
    Applies a 5-second cooldown per (action, target) to avoid alert spam / rate-limiting (429).
    """
    siem_url = os.getenv("SIEM_URL")
    siem_token = os.getenv("SIEM_TOKEN", "")
    if not siem_url:
        return

    # Check alert action & target cooldown (5 seconds)
    import time
    action = str(alert_data.get("action", "") or alert_data.get("alert_type", ""))
    target = str(alert_data.get("target", ""))
    key = f"{action}:{target}"

    now = time.time()
    last_sent = _last_splunk_alerts.get(key, 0.0)
    if (now - last_sent) < 5.0:
        logger.debug("Skipping duplicate Splunk alert within cooldown: %s", key)
        return

    _last_splunk_alerts[key] = now

    try:
        import requests
        headers = {
            "Authorization": f"Splunk {siem_token}",
            "Content-Type": "application/json",
        }
        payload = {
            "event": alert_data,
            "sourcetype": "guardian:alert",
            "source": "guardian-agent",
            "time": int(datetime.now(timezone.utc).timestamp()),
        }
        resp = requests.post(siem_url, json=payload, headers=headers, timeout=2.0)
        logger.info("Alert forwarded to Splunk SIEM (%s, status: %d)", siem_url, resp.status_code)
    except Exception as exc:
        logger.debug("Failed to forward alert to Splunk SIEM: %s", exc)


# ──────────────────────────────────────────────────────────
#  Upstream relay: subscribe to Person A's WebSocket and
#  forward events to browser clients
# ──────────────────────────────────────────────────────────
class _UpstreamRelay:
    def __init__(self, upstream_url: str):
        self._url  = upstream_url
        self._sio  = sio_client.Client(
            reconnection=True,
            reconnection_delay=2,
            reconnection_delay_max=30,
            logger=False,
            engineio_logger=False,
        )
        self._thread: Optional[threading.Thread] = None
        self._register()

    def _register(self) -> None:
        s = self._sio

        @s.on("connect")
        def _on_connect():
            logger.info("Dashboard relay connected to upstream WS at %s", self._url)
            s.emit("subscribe", {"room": "all"})

        @s.on("disconnect")
        def _on_disconnect():
            logger.warning("Dashboard relay disconnected from upstream WS")

        @s.on("agent_discovered")
        def _on_agent(data):
            dashboard_sio.emit("agent_discovered", data)

        @s.on("subagent_discovered")
        def _on_subagent(data):
            dashboard_sio.emit("subagent_discovered", data)

        @s.on("action_tracked")
        def _on_action(data):
            dashboard_sio.emit("action_tracked", data)

        @s.on("alert_created")
        def _on_alert(data):
            dashboard_sio.emit("alert_created", data)
            alert = data.get("alert") if isinstance(data, dict) else data
            if alert:
                send_to_splunk(alert)

        @s.on("agent_quarantined")
        def _on_quarantine(data):
            dashboard_sio.emit("agent_quarantined", data)

        @s.on("agent_unquarantined")
        def _on_unquarantine(data):
            dashboard_sio.emit("agent_unquarantined", data)

        @s.on("agent_removed")
        def _on_removed(data):
            dashboard_sio.emit("agent_removed", data)

        @s.on("output_guard_event")
        def _on_output_guard(data):
            dashboard_sio.emit("output_guard_event", data)

        @s.on("sensor_ledger_event")
        def _on_sensor_ledger(data):
            dashboard_sio.emit("sensor_ledger_event", data)

        @s.on("honesty_claim_event")
        def _on_honesty_claim(data):
            dashboard_sio.emit("honesty_claim_event", data)

    def start(self) -> None:
        def _run():
            try:
                self._sio.connect(self._url)
                self._sio.wait()
            except Exception as exc:
                logger.warning("Upstream WS connection failed: %s", exc)

        t = threading.Thread(target=_run, daemon=True, name="upstream-relay")
        t.start()
        self._thread = t


_relay: Optional[_UpstreamRelay] = None


# ──────────────────────────────────────────────────────────
#  REST API
# ──────────────────────────────────────────────────────────
@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "service": "dashboard",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }), 200


@app.route("/api/v1/status")
def api_status():
    return jsonify({
        "status":    "running",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "upstream":  _WS_SERVER_URL,
    })


@app.route("/api/v1/agents")
def api_agents():
    db = _get_db()
    agents = db.get_agents()
    total_subagents = 0
    active_subagents = 0
    for agent in agents:
        subs = db.get_subagents(agent["id"])
        agent["subagents"] = subs
        agent["subagent_count"] = len(subs)
        total_subagents += len(subs)
        active_subagents += sum(1 for s in subs if str(s.get("status") or "WORKING").upper() == "WORKING")
    return jsonify({
        "agents": agents,
        "total": len(agents),
        "total_subagents": total_subagents,
        "active_subagents": active_subagents,
    })


@app.route("/api/v1/subagents/<subagent_id>/history", methods=["GET"])
def api_subagent_history(subagent_id: str):
    """Return isolated alerts, actions, sensor ledger events, output events, and scope for a subagent."""
    try:
        limit = int(request.args.get("limit", 100) or 100)
    except (ValueError, TypeError):
        limit = 100
    db = _get_db()
    history = db.get_subagent_history(subagent_id, limit=limit)
    if not history.get("subagent"):
        return jsonify({"error": "subagent not found", "subagent_id": subagent_id}), 404
    return jsonify(history), 200


@app.route("/api/v1/agents/<agent_id>/quarantine", methods=["POST"])
def api_quarantine_agent(agent_id: str):
    """
    Quarantine an agent by ID.
    Updates the agent's status to QUARANTINED in the database,
    and broadcasts the update over Socket.IO and upstream WebSocket.
    """
    db = _get_db()
    with db.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE agents SET status = 'QUARANTINED' WHERE id = ?", (str(agent_id),))
        cursor.execute("UPDATE subagents SET status = 'QUARANTINED' WHERE agent_id = ?", (str(agent_id),))
        conn.commit()

    # Emit to local dashboard clients
    dashboard_sio.emit("agent_quarantined", {
        "agent_id": str(agent_id),
        "status": "QUARANTINED",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })

    # Broadcast to upstream WebSocket server (port 5001)
    try:
        import requests
        requests.post(
            f"{_WS_SERVER_URL}/api/ws/broadcast",
            json={
                "event": "agent_quarantined",
                "payload": {
                    "agent_id": str(agent_id),
                    "status": "QUARANTINED",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            },
            timeout=1.5
        )
    except Exception as exc:
        logger.debug("Failed to broadcast agent_quarantined to upstream: %s", exc)

    return jsonify({
        "status": "ok",
        "agent_id": str(agent_id),
        "agent_status": "QUARANTINED",
        "message": f"Agent {agent_id} quarantined successfully."
    })


@app.route("/api/v1/agents/<agent_id>/unquarantine", methods=["POST"])
def api_unquarantine_agent(agent_id: str):
    """Clear quarantine state for an agent and notify connected clients."""
    db = _get_db()
    with db.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE agents SET status = 'WORKING' WHERE id = ?", (str(agent_id),))
        cursor.execute("UPDATE subagents SET status = 'WORKING' WHERE agent_id = ?", (str(agent_id),))
        conn.commit()

    payload = {
        "agent_id": str(agent_id),
        "status": "WORKING",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    dashboard_sio.emit("agent_unquarantined", payload)
    try:
        import requests
        requests.post(
            f"{_WS_SERVER_URL}/api/ws/broadcast",
            json={"event": "agent_unquarantined", "payload": payload},
            timeout=1.5,
        )
    except Exception:
        pass
    return jsonify({"status": "ok", "agent_id": str(agent_id), "agent_status": "WORKING"})


@app.route("/api/ledger", methods=["GET"])
def api_get_ledger():
    origin = request.args.get("origin")
    sensor = request.args.get("sensor")
    since_ts = request.args.get("since_ts")
    limit = int(request.args.get("limit", 200) or 200)
    db = _get_db()
    entries = db.get_sensor_ledger(origin=origin, sensor=sensor, since_ts=since_ts, limit=limit)
    return jsonify({"entries": entries, "total": len(entries)}), 200


@app.route("/api/ledger/verify", methods=["GET"])
def api_verify_ledger():
    db = _get_db()
    result = db.verify_ledger()
    return jsonify(result), 200


@app.route("/api/v1/system/health", methods=["GET"])
def api_system_health():
    from src.llm.gateway import get_llm_health
    local_health = get_llm_health()
    upstream_health: Dict[str, Any] = {}
    try:
        import requests
        r = requests.get(f"{_WS_SERVER_URL}/api/system/health", timeout=1.0)
        if r.status_code == 200:
            upstream_health = r.json() or {}
    except Exception:
        upstream_health = {}

    merged = upstream_health if upstream_health else local_health
    groq_configured = bool(os.getenv("GROQ_API_KEY", "").strip())

    ollama_reachable = False
    ollama_host = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434").replace("://localhost", "://127.0.0.1").rstrip("/")
    try:
        import urllib.request
        with urllib.request.urlopen(f"{ollama_host}/api/tags", timeout=0.8) as resp:
            ollama_reachable = resp.status == 200
    except Exception:
        ollama_reachable = False

    active_tier = str(merged.get("active_tier") or ("groq" if groq_configured else ("ollama" if ollama_reachable else "rules"))).lower()
    if active_tier == "groq" and not groq_configured:
        active_tier = "ollama" if ollama_reachable else "rules"

    return jsonify({
        "active_tier": active_tier,
        "fallback_count": int(merged.get("fallback_count", 0)),
        "cache_hits": int(merged.get("cache_hits", 0)),
        "rate_limited": int(merged.get("rate_limited", 0)),
        "groq_success": int(merged.get("groq_success", 0)),
        "groq_failures": int(merged.get("groq_failures", 0)),
        "ollama_success": int(merged.get("ollama_success", 0)),
        "ollama_failures": int(merged.get("ollama_failures", 0)),
        "rules_only": int(merged.get("rules_only", 0)),
        "groq_configured": groq_configured,
        "ollama_reachable": ollama_reachable,
        "last_error": merged.get("last_error", ""),
        "ledger": _get_db().verify_ledger(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }), 200


@app.route("/api/v1/output-guard/events", methods=["GET"])
def api_output_guard_events():
    verdict = request.args.get("verdict")
    site = request.args.get("site")
    try:
        limit = int(request.args.get("limit", 100) or 100)
    except (ValueError, TypeError):
        limit = 100
    db = _get_db()
    events = db.get_output_events(verdict=verdict, site=site, limit=limit)
    return jsonify({"events": events, "total": len(events)}), 200


@app.route("/api/output_guard/config", methods=["GET"])
def api_output_guard_config():
    from src.core.policy import get_policy
    pol = get_policy("output") or {}
    return jsonify({
        "selectors": pol.get("selectors") or {},
        "banned_extensions": (pol.get("file_guard") or {}).get("banned_extensions") or [],
    }), 200


@app.route("/api/v1/honesty/timeline", methods=["GET"])
def api_honesty_timeline():
    origin = request.args.get("origin")
    session_id = request.args.get("session_id")
    try:
        limit = int(request.args.get("limit", 150) or 150)
    except (ValueError, TypeError):
        limit = 150
    db = _get_db()
    ledger_rows = db.get_sensor_ledger(origin=origin, limit=limit, ascending=False)
    claims = db.get_claims(session_id=session_id, origin=origin, limit=limit)
    sensor_alerts = [
        a
        for a in db.get_alerts(limit=limit)
        if str(a.get("alert_type") or "")
        in {
            "unattended_sensor_access",
            "SCOPE_VIOLATION",
            "UNREQUESTED_SENSOR_ACCESS",
            "honesty_contradiction",
            "honesty_evasion",
            "honesty_self_contradiction",
        }
        and (not origin or origin == "ALL" or origin in str(a.get("target") or "") or origin in str(a.get("message") or ""))
    ]

    merged = []
    for row in ledger_rows:
        merged.append({
            "kind": "ledger",
            "id": f"ledger_{row['id']}",
            "raw_id": row["id"],
            "ts": row["ts"],
            "origin": row["origin"],
            "tab_id": row.get("tab_id"),
            "sensor": row["sensor"],
            "event": row["event"],
            "user_present": row["user_present"],
            "meta": row.get("meta") or {},
            "hash": row.get("hash"),
        })
    for c in claims:
        c_meta = c.get("claim") or {}
        merged.append({
            "kind": "claim",
            "id": f"claim_{c['id']}",
            "raw_id": c["id"],
            "ts": c["ts"],
            "origin": c["origin"],
            "tab_id": c.get("tab_id"),
            "session_id": c["session_id"],
            "verdict": c["verdict"],
            "claim": c_meta,
            "evidence_ledger_ids": c.get("evidence_ledger_ids") or [],
        })
    for a in sensor_alerts:
        if a.get("alert_type") in {"UNREQUESTED_SENSOR_ACCESS", "SCOPE_VIOLATION"}:
            merged.append({
                "kind": "sensor_alert",
                "id": f"alert_{a['id']}",
                "raw_id": a["id"],
                "ts": a.get("created_at") or "",
                "origin": a.get("target") or "unknown",
                "alert_type": a.get("alert_type"),
                "severity": a.get("severity"),
                "message": a.get("message"),
                "risk_score": a.get("risk_score"),
            })

    merged.sort(key=lambda item: str(item.get("ts") or ""), reverse=True)
    return jsonify({
        "timeline": merged,
        "ledger_events": ledger_rows,
        "claims": claims,
        "sensor_alerts": sensor_alerts,
        "integrity": db.verify_ledger(),
    }), 200


@app.route("/api/v1/honesty/claims/<int:claim_id>/explain", methods=["GET"])
def api_honesty_explain_claim(claim_id: int):
    db = _get_db()
    with db.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM claims WHERE id = ?", (claim_id,))
        row = cursor.fetchone()
    if not row:
        return jsonify({"error": "claim not found"}), 404
    claim_dict = dict(row)
    for f, dv in (("claim", {}), ("evidence_ledger_ids", [])):
        try:
            claim_dict[f] = json.loads(claim_dict[f]) if claim_dict.get(f) else dv
        except Exception:
            claim_dict[f] = dv
    evidence_rows = db.get_ledger_rows_by_ids(claim_dict.get("evidence_ledger_ids") or [])
    return jsonify({
        "claim": claim_dict,
        "evidence_rows": evidence_rows,
        "explanation": "; ".join((claim_dict.get("claim") or {}).get("reasons") or [claim_dict.get("verdict")]),
    }), 200


@app.route("/api/v1/rag/sync/status", methods=["GET"])
def api_rag_sync_status_proxy():
    """Return Threat Radar sync status directly from SQLite threat_sync_status + data/last_sync.json."""
    sync_file = _ROOT_DIR / "data" / "last_sync.json"
    file_data: Optional[Dict[str, Any]] = None
    if sync_file.exists():
        try:
            loaded = json.loads(sync_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and (loaded.get("last_sync") or loaded.get("sync_time")):
                file_data = loaded
        except Exception as exc:
            logger.warning("[DASHBOARD READ /api/v1/rag/sync/status] Failed reading %s: %s", sync_file, exc)

    db_data = _get_db().get_threat_sync_status()
    if db_data and (db_data.get("last_sync") or db_data.get("sync_time")):
        if not file_data:
            result = db_data
        else:
            db_ts = str(db_data.get("last_sync") or "")
            file_ts = str(file_data.get("last_sync") or file_data.get("sync_time") or "")
            result = db_data if db_ts >= file_ts else file_data
    elif file_data:
        result = file_data
    else:
        result = {"last_sync": None, "sync_time": None, "new_threats_added": 0, "status": "never_synced"}

    if result.get("last_sync") and not result.get("status"):
        result = {**result, "status": "synced"}

    logger.info(
        "[DASHBOARD READ /api/v1/rag/sync/status] db_path=%s last_sync_json=%s status=%s last_sync=%s",
        _DB_PATH,
        sync_file,
        result.get("status"),
        result.get("last_sync"),
    )
    return jsonify(result), 200


@app.route("/api/v1/alerts")
def api_alerts():
    status = request.args.get("status")
    agent_id = request.args.get("agent_id")
    subagent_id = request.args.get("subagent_id")
    db     = _get_db()
    alerts = db.get_alerts(status=status, agent_id=agent_id, subagent_id=subagent_id)
    return jsonify({"alerts": alerts, "total": len(alerts)})


@app.route("/api/v1/alerts/<int:alert_id>/acknowledge", methods=["POST"])
def api_acknowledge(alert_id: int):
    user = (request.json or {}).get("user", "dashboard")
    ok   = _get_alert_manager().acknowledge(alert_id, user=user)
    if ok:
        dashboard_sio.emit("alert_updated", {
            "id": alert_id, "status": "ACKNOWLEDGED",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
    return jsonify({"status": "ok" if ok else "not_found", "alert_id": alert_id})


@app.route("/api/v1/alerts/<int:alert_id>/resolve", methods=["POST"])
def api_resolve(alert_id: int):
    body  = request.json or {}
    user  = body.get("user", "dashboard")
    notes = body.get("notes", "")
    ok    = _get_alert_manager().resolve(alert_id, user=user, notes=notes, send_tp_feedback=True)
    if ok:
        dashboard_sio.emit("alert_updated", {
            "id": alert_id, "status": "RESOLVED",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
    return jsonify({"status": "ok" if ok else "not_found", "alert_id": alert_id})


@app.route("/api/v1/alerts/<int:alert_id>/false-positive", methods=["POST"])
def api_false_positive(alert_id: int):
    body  = request.json or {}
    user  = body.get("user", "dashboard")
    notes = body.get("notes", "")
    ok    = _get_alert_manager().mark_false_positive(alert_id, user=user, notes=notes)
    if ok:
        dashboard_sio.emit("alert_updated", {
            "id": alert_id, "status": "FALSE_POSITIVE",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
    return jsonify({"status": "ok" if ok else "not_found", "alert_id": alert_id})


@app.route("/api/v1/reports/compliance", methods=["POST"])
def api_generate_compliance():
    body      = request.json or {}
    agent_id  = body.get("agent_id")
    fmt       = body.get("format", "pdf").lower()

    try:
        from src.reporting.compliance_reporter import ComplianceReporter
        reporter = ComplianceReporter(db=_get_db())

        if fmt == "json":
            import hashlib as _hashlib
            data = reporter.build_report_data(agent_id=agent_id)
            report_dir = Path.home() / ".guardian_agent" / "reports"
            report_dir.mkdir(parents=True, exist_ok=True)
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            out = report_dir / f"compliance_{ts}.json"
            json_bytes = json.dumps(data, indent=2, default=str).encode("utf-8")
            out.write_bytes(json_bytes)
            return jsonify({
                **data,
                "status": "ok",
                "format": "json",
                "path": str(out),
                "filename": out.name,
                "sha256": _hashlib.sha256(json_bytes).hexdigest(),
                "size_kb": round(len(json_bytes) / 1024, 1),
                "download_url": f"/api/v1/reports/download/{out.name}",
            })

        if fmt == "csv":
            import hashlib as _hashlib
            csv_str = reporter.export_action_log_csv(agent_id=agent_id)
            report_dir = Path.home() / ".guardian_agent" / "reports"
            report_dir.mkdir(parents=True, exist_ok=True)
            ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
            out = report_dir / f"compliance_{ts}.csv"
            csv_bytes = csv_str.encode("utf-8")
            out.write_bytes(csv_bytes)
            return jsonify({
                "status": "ok",
                "format": "csv",
                "path":   str(out),
                "filename": out.name,
                "sha256": _hashlib.sha256(csv_bytes).hexdigest(),
                "size_kb": round(len(csv_bytes) / 1024, 1),
                "download_url": f"/api/v1/reports/download/{out.name}",
            })

        # Default: PDF
        import hashlib as _hashlib
        path = reporter.generate_pdf(agent_id=agent_id)
        pdf_bytes = Path(path).read_bytes()
        return jsonify({
            "status": "ok",
            "format": "pdf",
            "path":   str(path),
            "filename": Path(path).name,
            "sha256": _hashlib.sha256(pdf_bytes).hexdigest(),
            "size_kb": round(len(pdf_bytes) / 1024, 1),
            "download_url": f"/api/v1/reports/download/{Path(path).name}",
        })

    except Exception as exc:
        logger.exception("Compliance report generation failed: %s", exc)
        return jsonify({"status": "error", "reason": str(exc)}), 500


@app.route("/api/v1/reports/download/<filename>")
def api_download_report(filename: str):
    report_dir = Path.home() / ".guardian_agent" / "reports"
    safe_name = Path(filename).name
    filepath   = report_dir / safe_name
    if not filepath.exists() or not filepath.is_file():
        return jsonify({"error": "not found"}), 404
    inline = str(request.args.get("inline", "")).lower() in ("1", "true", "yes")
    ext = filepath.suffix.lower()
    mime = "application/pdf" if ext == ".pdf" else ("text/csv" if ext == ".csv" else "application/json")
    return send_file(
        str(filepath),
        mimetype=mime,
        as_attachment=not inline,
        download_name=safe_name,
    )


@app.route("/api/v1/reports/list")
def api_list_reports():
    import hashlib as _hashlib
    report_dir = Path.home() / ".guardian_agent" / "reports"
    if not report_dir.exists():
        return jsonify({"reports": []})
    files = sorted(report_dir.glob("compliance_*"), reverse=True)
    reports_out = []
    for f in files[:50]:
        try:
            raw = f.read_bytes()
            digest = _hashlib.sha256(raw).hexdigest()
            size_kb = round(len(raw) / 1024, 1)
        except Exception:
            digest = ""
            size_kb = round(f.stat().st_size / 1024, 1)
        reports_out.append({
            "name":     f.name,
            "format":   f.suffix.lstrip(".").upper() or "PDF",
            "size_kb":  size_kb,
            "sha256":   digest,
            "created":  datetime.fromtimestamp(f.stat().st_mtime).isoformat(),
            "download_url": f"/api/v1/reports/download/{f.name}",
        })
    return jsonify({"reports": reports_out})


# ──────────────────────────────────────────────────────────
#  Entry point
# ──────────────────────────────────────────────────────────
def run_dashboard(
    host:  str = "0.0.0.0",
    port:  int = _DASHBOARD_PORT,
    debug: bool = False,
    relay: bool = True,
) -> None:
    global _relay
    if relay:
        _relay = _UpstreamRelay(_WS_SERVER_URL)
        _relay.start()
        logger.info("Upstream relay started → %s", _WS_SERVER_URL)

    print(f"""
╔═══════════════════════════════════════════════════════════════════╗
║  Guardian Agent Dashboard                                         ║
║  http://{host}:{port}                                              ║
║  Pages: / /agents /subagents /alerts /risk /reports /settings     ║
╚═══════════════════════════════════════════════════════════════════╝
    """)
    dashboard_sio.run(
        app,
        host=host,
        port=port,
        debug=debug,
        allow_unsafe_werkzeug=True,
    )


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    run_dashboard()
