"""
Guardian Agent — Web Dashboard (Phase 8)

Flask app on port 5003 that:
  • Serves the browser-facing dashboard (Flask templates + vanilla JS)
  • Subscribes to Person A's WebSocket server (port 5001) as a client
  • Relays events to connected browser clients via its own Socket.IO endpoint
  • Exposes REST API for alert lifecycle management + compliance report download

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
_DB_PATH        = os.getenv(
    "GUARDIAN_DB",
    str(Path.home() / ".guardian_agent" / "guardian.db"),
)

# ── Flask + Socket.IO setup ───────────────────────────────
app = Flask(__name__, template_folder="templates")
app.config["SECRET_KEY"] = "guardian-dashboard"
CORS(app, resources={r"/*": {"origins": "*"}})
dashboard_sio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")


def _get_db():
    from src.core.database import Database
    return Database(_DB_PATH)


def _get_alert_manager():
    from src.alert_manager import AlertManager
    return AlertManager(db=_get_db(), ws_server=None)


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
            s.emit("get_snapshot")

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

        @s.on("snapshot")
        def _on_snapshot(data):
            dashboard_sio.emit("snapshot", data)

    def start(self) -> None:
        def _run():
            while True:
                try:
                    self._sio.connect(self._url, transports=["websocket"])
                    self._sio.wait()
                except Exception as exc:
                    logger.warning("Upstream relay disconnected (%s). Retrying…", exc)
                    import time; time.sleep(3)

        self._thread = threading.Thread(target=_run, daemon=True, name="dashboard-relay")
        self._thread.start()


_relay: Optional[_UpstreamRelay] = None


# ──────────────────────────────────────────────────────────
#  Dashboard Socket.IO events (browser → server)
# ──────────────────────────────────────────────────────────
@dashboard_sio.on("connect")
def _browser_connect():
    emit("connected", {"message": "Guardian Dashboard connected"})


# ──────────────────────────────────────────────────────────
#  HTML pages
# ──────────────────────────────────────────────────────────
@app.route("/")
def page_index():
    return render_template("index.html", page="live")

@app.route("/agents")
def page_agents():
    return render_template("index.html", page="agents")

@app.route("/subagents")
def page_subagents():
    return render_template("index.html", page="subagents")

@app.route("/alerts")
def page_alerts():
    return render_template("index.html", page="alerts")

@app.route("/risk")
def page_risk():
    return render_template("index.html", page="risk")

@app.route("/reports")
def page_reports():
    return render_template("index.html", page="reports")

@app.route("/settings")
def page_settings():
    return render_template("index.html", page="settings")


# ──────────────────────────────────────────────────────────
#  REST API
# ──────────────────────────────────────────────────────────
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
    for agent in agents:
        agent["subagents"] = db.get_subagents(agent["id"])
    return jsonify({"agents": agents, "total": len(agents)})


@app.route("/api/v1/alerts")
def api_alerts():
    status = request.args.get("status")
    db     = _get_db()
    alerts = db.get_alerts(status=status)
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
            data = reporter.build_report_data(agent_id=agent_id)
            return jsonify(data)

        if fmt == "csv":
            csv_str = reporter.export_action_log_csv(agent_id=agent_id)
            report_dir = Path.home() / ".guardian_agent" / "reports"
            report_dir.mkdir(parents=True, exist_ok=True)
            ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
            out = report_dir / f"compliance_{ts}.csv"
            out.write_text(csv_str, encoding="utf-8")
            return jsonify({
                "status": "ok",
                "format": "csv",
                "path":   str(out),
                "download_url": f"/api/v1/reports/download/{out.name}",
            })

        # Default: PDF
        path = reporter.generate_pdf(agent_id=agent_id)
        return jsonify({
            "status": "ok",
            "format": "pdf",
            "path":   str(path),
            "download_url": f"/api/v1/reports/download/{path.name}",
        })

    except Exception as exc:
        logger.exception("Compliance report generation failed: %s", exc)
        return jsonify({"status": "error", "reason": str(exc)}), 500


@app.route("/api/v1/reports/download/<filename>")
def api_download_report(filename: str):
    report_dir = Path.home() / ".guardian_agent" / "reports"
    filepath   = report_dir / filename
    if not filepath.exists() or not filepath.is_file():
        return jsonify({"error": "not found"}), 404
    return send_file(str(filepath), as_attachment=True)


@app.route("/api/v1/reports/list")
def api_list_reports():
    report_dir = Path.home() / ".guardian_agent" / "reports"
    if not report_dir.exists():
        return jsonify({"reports": []})
    files = sorted(report_dir.glob("compliance_*"), reverse=True)
    return jsonify({
        "reports": [
            {
                "name":     f.name,
                "size_kb":  round(f.stat().st_size / 1024, 1),
                "created":  datetime.fromtimestamp(f.stat().st_mtime).isoformat(),
                "download_url": f"/api/v1/reports/download/{f.name}",
            }
            for f in files[:50]
        ]
    })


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
