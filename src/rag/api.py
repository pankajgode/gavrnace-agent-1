"""
Flask API Blueprint for Guardian RAG Service.
Exposes semantic threat retrieval, CVE lookup, analyst feedback, and health/stats endpoints.
"""

import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

import logging
import time
from typing import Any, Dict, List, Optional

from flask import Blueprint, g, jsonify, request

logger = logging.getLogger(__name__)


def _feedback_mod():
    import src.rag.feedback as _fb
    return _fb


def _kb_cls():
    from src.rag.knowledge_base import KnowledgeBase
    return KnowledgeBase


def _retrieve_context(event: dict, top_k: int = 5):
    from src.rag.retriever import retrieve_context
    return retrieve_context(event, top_k=top_k)

rag_bp = Blueprint("rag", __name__, url_prefix="/api/v1/rag")

# In-memory rate limiting store: {ip: [timestamp, ...]}
_RATE_LIMIT_STORE: Dict[str, List[float]] = {}
RATE_LIMIT_MAX_REQUESTS = 100
RATE_LIMIT_WINDOW_SECONDS = 60.0

# In-memory response cache for /stats and /sync/status (60-second TTL)
_ENDPOINT_CACHE: Dict[str, Dict[str, Any]] = {}
ENDPOINT_CACHE_TTL_SECONDS = 60.0


def _get_client_ip() -> str:
    """Extract client IP from request headers or remote address."""
    x_forwarded = request.headers.get("X-Forwarded-For")
    if x_forwarded:
        return x_forwarded.split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


@rag_bp.before_request
def rate_limit_and_timing() -> Optional[Any]:
    """Enforce per-IP rate limiting (100 req/min) and record request start time."""
    g.start_time = time.time()
    client_ip = _get_client_ip()
    now = time.time()

    timestamps = _RATE_LIMIT_STORE.get(client_ip, [])
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    timestamps = [t for t in timestamps if t > cutoff]

    if len(timestamps) >= RATE_LIMIT_MAX_REQUESTS:
        _RATE_LIMIT_STORE[client_ip] = timestamps
        logger.warning("Rate limit exceeded for IP: %s", client_ip)
        return jsonify({"error": "rate_limited"}), 429

    timestamps.append(now)
    _RATE_LIMIT_STORE[client_ip] = timestamps
    return None


@rag_bp.after_request
def log_request(response: Any) -> Any:
    """Log HTTP request summary with elapsed latency."""
    start_time = getattr(g, "start_time", None)
    elapsed_ms = (time.time() - start_time) * 1000.0 if start_time else 0.0
    client_ip = _get_client_ip()

    logger.info(
        "%s %s %s status=%d elapsed=%.2fms",
        request.method,
        request.path,
        client_ip,
        response.status_code,
        elapsed_ms,
    )
    response.headers.setdefault("Access-Control-Allow-Origin", "*")
    response.headers.setdefault("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
    response.headers.setdefault("Access-Control-Allow-Headers", "Content-Type, Authorization")
    return response


@rag_bp.route("/query", methods=["POST"])
def query_rag() -> Any:
    """
    Query knowledge base for threat patterns and CVEs matching an agent event.
    Also returns similar historical analyst feedback.
    """
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or "event" not in data or not isinstance(data.get("event"), dict):
            return jsonify({"error": "missing event"}), 400

        event = data["event"]
        top_k = data.get("top_k", 5)
        try:
            top_k = int(top_k)
        except (ValueError, TypeError):
            top_k = 5
        top_k = max(1, min(top_k, 20))

        context = _retrieve_context(event, top_k=top_k)
        raw_feedback = _feedback_mod().find_similar_feedback(event, top_k=top_k)

        similar_feedback = [
            {
                "label": f.get("label", ""),
                "notes": f.get("notes", ""),
                "distance": f.get("distance", 0.0),
            }
            for f in raw_feedback
        ]

        response_payload = {
            "query": context.get("query", ""),
            "similar_threats": context.get("similar_threats", []),
            "related_cves": context.get("related_cves", []),
            "remediation_hint": context.get("remediation_hint", ""),
            "total_retrieved": context.get("total_retrieved", 0),
            "similar_feedback": similar_feedback,
        }
        return jsonify(response_payload), 200

    except Exception as exc:
        logger.error("Internal error processing RAG query: %s", exc, exc_info=True)
        return jsonify({"error": "internal_error"}), 500


@rag_bp.route("/feedback", methods=["POST"])
def submit_feedback() -> Any:
    """Record analyst feedback (TP/FP/uncertain) for an alert event."""
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "missing alert_id or event"}), 400

        alert_id = data.get("alert_id")
        event = data.get("event")
        label = data.get("label")
        notes = data.get("notes", "")

        if not alert_id or not event or not isinstance(event, dict):
            return jsonify({"error": "missing alert_id or event"}), 400

        fb = _feedback_mod()
        if label not in fb.VALID_LABELS:
            return jsonify({"error": "invalid_label"}), 400

        feedback_id = fb.record_feedback(
            alert_id=str(alert_id),
            event=event,
            label=str(label),
            notes=str(notes),
        )
        return jsonify({"status": "ok", "feedback_id": feedback_id}), 200

    except Exception as exc:
        logger.error("Internal error recording feedback: %s", exc, exc_info=True)
        return jsonify({"error": "internal_error"}), 500


@rag_bp.route("/stats", methods=["GET"])
def get_stats() -> Any:
    """Retrieve document count and feedback distribution statistics (60s cached)."""
    try:
        now = time.time()
        cached = _ENDPOINT_CACHE.get("stats")
        if cached and (now - cached["ts"]) < ENDPOINT_CACHE_TTL_SECONDS:
            return jsonify(cached["data"]), 200

        kb = _kb_cls()()
        total_documents = kb.count()
        feedback_counts = _feedback_mod().get_feedback_stats()
        stats_data = {
            "total_documents": total_documents,
            "feedback_counts": feedback_counts,
        }
        _ENDPOINT_CACHE["stats"] = {"ts": now, "data": stats_data}
        return jsonify(stats_data), 200
    except Exception as exc:
        logger.error("Internal error fetching RAG stats: %s", exc, exc_info=True)
        return jsonify({"error": "internal_error"}), 500


@rag_bp.route("/health", methods=["GET"])
def health_check() -> Any:
    """Service health check endpoint."""
    return (
        jsonify({"status": "ok", "service": "guardian-rag", "version": "1.0.0"}),
        200,
    )




@rag_bp.route("/sync", methods=["POST"])
def trigger_sync() -> Any:
    """Trigger an on-demand sync of new CVEs from NVD API into ChromaDB."""
    try:
        from src.rag.threat_sync import run_sync
        result = run_sync()
        _ENDPOINT_CACHE.pop("stats", None)
        _ENDPOINT_CACHE.pop("sync_status", None)
        return jsonify(result), 200
    except Exception as exc:
        logger.error("Internal error during threat sync: %s", exc, exc_info=True)
        return jsonify({"error": "internal_error", "message": str(exc)}), 500


@rag_bp.route("/sync/status", methods=["GET"])
def sync_status() -> Any:
    """Retrieve fresh status and timestamp of the last NVD threat sync."""
    try:
        from src.rag.threat_sync import get_sync_status, get_last_sync_path, _get_canonical_db_path
        status_data = get_sync_status()
        if status_data.get("last_sync") and not status_data.get("status"):
            status_data = {**status_data, "status": "synced"}
        logger.info(
            "[RAG API READ /api/v1/rag/sync/status] db_path=%s last_sync_json=%s status=%s last_sync=%s",
            _get_canonical_db_path(),
            get_last_sync_path(),
            status_data.get("status"),
            status_data.get("last_sync"),
        )
        return jsonify(status_data), 200
    except Exception as exc:
        logger.error("Internal error fetching sync status: %s", exc, exc_info=True)
        return jsonify({"error": "internal_error", "message": str(exc)}), 500


if __name__ == "__main__":
    import threading
    from flask import Flask
    from src.rag.register import register_rag

    logging.basicConfig(level=logging.INFO)
    app = Flask(__name__)
    try:
        from flask_cors import CORS
        CORS(app, resources={r"/*": {"origins": ["http://localhost:5173", "http://127.0.0.1:5173", "*"]}})
    except Exception:
        pass
    register_rag(app)

    @app.after_request
    def _rag_cors_headers(resp: Any) -> Any:
        resp.headers.setdefault("Access-Control-Allow-Origin", "*")
        resp.headers.setdefault("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        resp.headers.setdefault("Access-Control-Allow-Headers", "Content-Type, Authorization")
        return resp

    @app.route("/health", methods=["GET"])
    def root_health() -> Any:
        return jsonify({"status": "ok", "service": "rag"}), 200

    def _prewarm_rag() -> None:
        try:
            _kb_cls()()
        except Exception as exc:
            logger.debug("RAG background prewarm skipped: %s", exc)

    threading.Thread(target=_prewarm_rag, daemon=True, name="rag-prewarm").start()

    # Port 5002 — avoids collision with WebSocket server on 5001
    app.run(host="127.0.0.1", port=5002, debug=False, threaded=True)
