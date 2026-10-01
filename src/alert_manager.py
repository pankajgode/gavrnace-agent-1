"""
Guardian Agent — Alert Engine (Phase 7 — extended)

Changes from original:
  - Additional triggers: risk-score threshold, unknown-tool, sensitive-target,
    repeated-action (N times in M minutes)
  - Deduplication window: same (agent_id, sub_agent_id, action, target) in 5 min
    → increment count on existing alert instead of creating a new one
  - Extended lifecycle: NEW → ACKNOWLEDGED → RESOLVED | FALSE_POSITIVE
  - REST API: acknowledge / resolve / false-positive endpoints
  - Feedback loop: on FP or TP resolution, POST to RAGClient
  - WebSocket broadcast: broadcast_alert() called after every db.save_alert()
  - Original _default_console_alert() preserved
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple

from src.core.database import Database

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────
#  Constants
# ──────────────────────────────────────────────────────────
ALERT_STATUSES = ("NEW", "ACKNOWLEDGED", "RESOLVED", "FALSE_POSITIVE")

# Risk thresholds (mirrors risk_engine.py LEVEL_THRESHOLDS)
THRESHOLD_MEDIUM   = 25
THRESHOLD_HIGH     = 50
THRESHOLD_CRITICAL = 75

# Dedup: same key within this window → increment count, not new alert
DEDUP_WINDOW_SECONDS = 300

# Repeated-action trigger: N identical actions within M seconds
REPEATED_ACTION_COUNT   = 3
REPEATED_ACTION_WINDOW  = 60   # seconds

# Sensitive target fragments that trigger an alert regardless of risk score
_SENSITIVE_FRAGMENTS = [
    "/etc/", "/etc/passwd", "/etc/shadow",
    "~/.ssh", ".env", "credentials", "secrets",
    "c:\\windows\\system32", "id_rsa", "private_key",
    "access_token", "api_key",
]


AlertCallback = Callable[[Dict], None]


# ──────────────────────────────────────────────────────────
#  In-process dedup cache
# ──────────────────────────────────────────────────────────
class _DedupCache:
    """Track (agent, sub_agent, action, target) → (alert_id, last_seen, count)."""

    def __init__(self, window: int = DEDUP_WINDOW_SECONDS):
        self._window = window
        self._store: Dict[str, Tuple[int, float, int]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _key(agent_id, sub_agent_id, action: str, target: str) -> str:
        raw = f"{agent_id}|{sub_agent_id}|{action.lower()}|{target.lower()[:80]}"
        return hashlib.sha256(raw.encode()).hexdigest()

    def check(
        self, agent_id, sub_agent_id, action: str, target: str
    ) -> Tuple[bool, Optional[int], int]:
        """
        Returns (is_duplicate, existing_alert_id, new_count).
        is_duplicate=True means skip creating a new alert.
        """
        key = self._key(agent_id, sub_agent_id, action, target)
        now = time.time()
        with self._lock:
            if key in self._store:
                alert_id, last_seen, count = self._store[key]
                if now - last_seen <= self._window:
                    new_count = count + 1
                    self._store[key] = (alert_id, now, new_count)
                    return True, alert_id, new_count
            return False, None, 1

    def record(self, agent_id, sub_agent_id, action: str, target: str, alert_id: int) -> None:
        key = self._key(agent_id, sub_agent_id, action, target)
        with self._lock:
            self._store[key] = (alert_id, time.time(), 1)

    def evict_expired(self) -> None:
        now = time.time()
        with self._lock:
            expired = [k for k, (_, ts, _) in self._store.items()
                       if now - ts > self._window * 2]
            for k in expired:
                del self._store[k]


AlertDeduplicator = _DedupCache


# ──────────────────────────────────────────────────────────
#  Repeated-action tracker
# ──────────────────────────────────────────────────────────
class _RepeatTracker:
    """Track how many times (agent, sub_agent, action) has fired within a window."""

    def __init__(self, window: int = REPEATED_ACTION_WINDOW):
        self._window = window
        self._queues: Dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def record_and_check(self, agent_id, sub_agent_id, action: str) -> bool:
        """Return True if this action has fired >= REPEATED_ACTION_COUNT times."""
        key = f"{agent_id}|{sub_agent_id}|{action.lower()}"
        now = time.time()
        cutoff = now - self._window
        with self._lock:
            q = self._queues[key]
            while q and q[0] < cutoff:
                q.popleft()
            q.append(now)
            return len(q) >= REPEATED_ACTION_COUNT


# ──────────────────────────────────────────────────────────
#  AlertManager
# ──────────────────────────────────────────────────────────
class AlertManager:
    """
    Create, deduplicate, lifecycle-manage, and broadcast Guardian alerts.

    Trigger sources
    ---------------
    1. Unauthorized action (is_authorized=False from PermissionScanner)
    2. Risk score exceeds threshold (25 / 50 / 75)
    3. Unknown tool detected
    4. Sensitive target accessed
    5. Same action repeated N times in M seconds
    """

    def __init__(
        self,
        db: Optional[Database] = None,
        on_alert: Optional[AlertCallback] = None,
        ws_server: Optional[object] = None,   # WebSocketServer (optional)
        rag_client: Optional[object] = None,  # RAGClient (optional)
        siem_exporter: Optional[object] = None, # SIEMExporter (optional)
    ):
        self.db = db or Database()
        self.on_alert = on_alert or self._default_console_alert
        self._ws = ws_server
        self._rag: Optional[object] = rag_client
        self._siem = siem_exporter
        self._dedup = _DedupCache()
        self._repeat = _RepeatTracker()

    def create_alert(
        self,
        agent_id: str,
        subagent_id: str = "",
        alert_type: str = "security_violation",
        severity: str = "medium",
        risk_score: float = 50.0,
        message: str = "",
        action: str = "",
        target: str = "",
    ) -> Optional[Dict]:
        """Direct alert creation helper."""
        return self._fire_alert(
            agent_id=agent_id,
            subagent_id=subagent_id,
            alert_type=alert_type,
            severity=severity,
            risk_score=risk_score,
            message=message or f"{alert_type} detected for agent {agent_id}",
            action=action,
            target=target,
        )

    # ── RAG lazy init ─────────────────────────────────────
    def _get_rag(self) -> Optional[object]:
        if self._rag is None:
            try:
                from src.llm.rag_client import get_rag_client
                self._rag = get_rag_client()
            except Exception as exc:
                logger.warning("RAGClient unavailable in AlertManager: %s", exc)
        return self._rag

    # ── Primary entry: track_result from PermissionScanner ─
    def alert_unauthorized(
        self,
        track_result: Dict,
        parent_name: str = "",
        sub_agent_name: str = "",
    ) -> Optional[Dict]:
        """
        If the tracked action was unauthorized, create (or dedup) an alert.
        track_result is the dict returned by PermissionScanner.track_action().
        """
        if track_result.get("is_authorized", True):
            return None

        action     = track_result.get("action", "unknown")
        target     = track_result.get("target", "")
        parent_id  = track_result.get("parent_model_id")
        sub_id     = track_result.get("sub_agent_id")
        risk_pts   = float(track_result.get("risk_points", 0))

        risk_score = min(100.0, risk_pts * 2)
        severity   = self._score_to_level(risk_score)

        who          = sub_agent_name or (f"sub-agent#{sub_id}" if sub_id else "main agent")
        parent_label = parent_name or f"agent#{parent_id}"
        message = (
            f"UNAUTHORIZED: {who} under '{parent_label}' attempted "
            f"'{action}' on target '{target or 'n/a'}' "
            f"(risk={risk_score:.0f}, severity={severity})"
        )

        return self._fire_alert(
            agent_id       = str(parent_id or ""),
            subagent_id    = str(sub_id or ""),
            alert_type     = "unauthorized_action",
            severity       = severity,
            risk_score     = risk_score,
            message        = message,
            action         = action,
            target         = target,
            parent_name    = parent_label,
            sub_agent_name = who,
        )

    # ── Trigger 2: risk score threshold ───────────────────
    def alert_risk_threshold(
        self,
        agent_id: str,
        subagent_id: str = "",
        risk_score: float = 0.0,
        action: str = "risk_score",
        target: str = "",
        agent_name: str = "",
    ) -> Optional[Dict]:
        """Fire when a scored event crosses 25 / 50 / 75."""
        if risk_score < THRESHOLD_MEDIUM:
            return None
        severity = self._score_to_level(risk_score)
        message = (
            f"RISK {severity.upper()}: {agent_name or agent_id} "
            f"scored {risk_score:.0f}/100"
        )
        return self._fire_alert(
            agent_id    = agent_id,
            subagent_id = subagent_id,
            alert_type  = "risk_threshold",
            severity    = severity,
            risk_score  = risk_score,
            message     = message,
            action      = action,
            target      = target,
        )

    # ── Trigger 3: unknown tool ────────────────────────────
    def alert_unknown_tool(
        self,
        agent_id: str,
        tool_name: str,
        subagent_id: str = "",
    ) -> Optional[Dict]:
        message = f"UNKNOWN TOOL: '{tool_name}' used by agent {agent_id}"
        return self._fire_alert(
            agent_id    = agent_id,
            subagent_id = subagent_id,
            alert_type  = "unknown_tool",
            severity    = "medium",
            risk_score  = 30.0,
            message     = message,
            action      = f"tool:{tool_name}",
            target      = "",
        )

    # ── Trigger 4: sensitive target ────────────────────────
    def alert_sensitive_target(
        self,
        agent_id: str,
        action: str,
        target: str,
        subagent_id: str = "",
    ) -> Optional[Dict]:
        if not any(f in target.lower() for f in _SENSITIVE_FRAGMENTS):
            return None
        message = (
            f"SENSITIVE TARGET: agent {agent_id} accessed '{target[:80]}' "
            f"via '{action}'"
        )
        return self._fire_alert(
            agent_id    = agent_id,
            subagent_id = subagent_id,
            alert_type  = "sensitive_target",
            severity    = "high",
            risk_score  = 60.0,
            message     = message,
            action      = action,
            target      = target,
        )

    # ── Trigger 5: repeated action ─────────────────────────
    def check_and_alert_repeated(
        self,
        agent_id: str,
        action: str,
        subagent_id: str = "",
    ) -> Optional[Dict]:
        if not self._repeat.record_and_check(agent_id, subagent_id, action):
            return None
        message = (
            f"REPEATED ACTION: '{action}' fired {REPEATED_ACTION_COUNT}× "
            f"within {REPEATED_ACTION_WINDOW}s by agent {agent_id}"
        )
        return self._fire_alert(
            agent_id    = agent_id,
            subagent_id = subagent_id,
            alert_type  = "repeated_action",
            severity    = "medium",
            risk_score  = 40.0,
            message     = message,
            action      = action,
            target      = "",
        )

    # ── Core fire method ───────────────────────────────────
    def _fire_alert(
        self,
        agent_id: str,
        subagent_id: str,
        alert_type: str,
        severity: str,
        risk_score: float,
        message: str,
        action: str,
        target: str,
        parent_name: str = "",
        sub_agent_name: str = "",
    ) -> Optional[Dict]:

        # Deduplication check
        is_dup, existing_id, count = self._dedup.check(
            agent_id, subagent_id, action, target
        )
        if is_dup:
            logger.debug(
                "Alert deduplicated (count=%d): %s / %s / %s",
                count, agent_id, action, target[:40],
            )
            return None

        # Persist
        alert_id = self.db.save_alert({
            "agent_id":    agent_id,
            "subagent_id": subagent_id or None,
            "alert_type":  alert_type,
            "severity":    severity,
            "risk_score":  int(risk_score),
            "message":     message,
            "status":      "NEW",
        })

        self._dedup.record(agent_id, subagent_id, action, target, alert_id)

        alert = {
            "id":           alert_id,
            "agent_id":     agent_id,
            "subagent_id":  subagent_id,
            "alert_type":   alert_type,
            "message":      message,
            "action":       action,
            "target":       target,
            "risk_score":   risk_score,
            "severity":     severity,
            "status":       "NEW",
            "parent_name":  parent_name,
            "sub_agent_name": sub_agent_name,
            "created_at":   datetime.now(timezone.utc).isoformat(),
        }

        # WebSocket broadcast
        self._broadcast(alert)

        # SIEM forward
        if self._siem:
            try:
                self._siem.send(alert)
            except Exception as exc:
                logger.warning("SIEM send failed: %s", exc)
        else:
            try:
                from src.reports.siem import forward_alert
                forward_alert(alert)
            except Exception:
                pass

        # Console / custom callback
        try:
            self.on_alert(alert)
        except Exception as exc:
            logger.warning("on_alert callback failed: %s", exc)

        return alert

    # ── Lifecycle management ───────────────────────────────
    def acknowledge(self, alert_id: int, user: str = "system") -> bool:
        return self._transition(alert_id, "ACKNOWLEDGED", acknowledged_by=user)

    def resolve(
        self,
        alert_id: int,
        user: str = "system",
        notes: str = "",
        send_tp_feedback: bool = True,
    ) -> bool:
        ok = self._transition(alert_id, "RESOLVED", resolved_by=user, notes=notes)
        if ok and send_tp_feedback:
            self._send_feedback(alert_id, "true_positive", notes)
        return ok

    def mark_false_positive(
        self,
        alert_id: int,
        user: str = "system",
        notes: str = "",
    ) -> bool:
        ok = self._transition(alert_id, "FALSE_POSITIVE", resolved_by=user, notes=notes)
        if ok:
            self._send_feedback(alert_id, "false_positive", notes)
        return ok

    def _transition(self, alert_id: int, new_status: str, **kwargs) -> bool:
        """Write new status + metadata columns to the alerts table."""
        try:
            with self.db.get_connection() as conn:
                cursor = conn.cursor()
                # Build SET clause dynamically from kwargs
                sets = ["status = ?"]
                vals: List = [new_status]

                if "acknowledged_by" in kwargs:
                    sets.append("acknowledged_by = ?")
                    sets.append("acknowledged_at = CURRENT_TIMESTAMP")
                    vals.append(kwargs["acknowledged_by"])

                if "resolved_by" in kwargs:
                    sets.append("resolved_by = ?")
                    sets.append("resolved_at = CURRENT_TIMESTAMP")
                    vals.append(kwargs["resolved_by"])

                if "notes" in kwargs:
                    sets.append("resolution_notes = ?")
                    vals.append(kwargs["notes"])

                vals.append(alert_id)
                sql = f"UPDATE alerts SET {', '.join(sets)} WHERE id = ?"
                cursor.execute(sql, vals)
                return cursor.rowcount > 0
        except Exception as exc:
            logger.warning("Alert transition failed (id=%d → %s): %s", alert_id, new_status, exc)
            return False

    # ── Feedback to RAG ────────────────────────────────────
    def _send_feedback(self, alert_id: int, label: str, notes: str) -> None:
        def _bg():
            rag = self._get_rag()
            if rag is None:
                return
            try:
                # Build a minimal event from the alert record
                alerts = self.db.get_alerts()
                alert = next((a for a in alerts if a.get("id") == alert_id), None)
                if not alert:
                    return
                event = {
                    "agent_id":       alert.get("agent_id", ""),
                    "action_type":    alert.get("alert_type", ""),
                    "target":         "",
                }
                resp = rag.feedback(
                    alert_id=str(alert_id),
                    event=event,
                    label=label,
                    notes=notes,
                )
                logger.info(
                    "RAG feedback sent for alert %d (%s): %s",
                    alert_id, label, resp.get("feedback_id", "?"),
                )
            except Exception as exc:
                logger.warning("RAG feedback failed for alert %d: %s", alert_id, exc)

        threading.Thread(target=_bg, daemon=True, name=f"rag-feedback-{alert_id}").start()

    # ── Broadcast ──────────────────────────────────────────
    def _broadcast(self, alert: Dict) -> None:
        if self._ws is None:
            return
        try:
            self._ws.broadcast_alert(alert)
        except Exception as exc:
            logger.warning("WebSocket broadcast_alert failed: %s", exc)

    # ── Queries ────────────────────────────────────────────
    def get_pending_alerts(self, limit: int = 50) -> List[Dict]:
        return self.db.get_alerts(status="NEW")[:limit]

    def get_all_alerts(self, limit: int = 50) -> List[Dict]:
        return self.db.get_alerts()[:limit]

    # ── Batch processing ───────────────────────────────────
    def process_track_results(
        self,
        results: List[Dict],
        parent_name: str = "",
        sub_names: Optional[Dict] = None,
    ) -> List[Dict]:
        sub_names = sub_names or {}
        alerts = []
        for r in results:
            sub_id = r.get("sub_agent_id")
            alert = self.alert_unauthorized(
                r,
                parent_name=parent_name,
                sub_agent_name=sub_names.get(sub_id, ""),
            )
            if alert:
                alerts.append(alert)
        return alerts

    # ── Helpers ────────────────────────────────────────────
    @staticmethod
    def _score_to_level(score: float) -> str:
        if score >= THRESHOLD_CRITICAL:
            return "critical"
        if score >= THRESHOLD_HIGH:
            return "high"
        if score >= THRESHOLD_MEDIUM:
            return "medium"
        return "low"

    @staticmethod
    def _default_console_alert(alert: Dict) -> None:
        try:
            from rich.console import Console
            from rich.panel import Panel

            console = Console()
            severity = (alert.get("severity") or "medium").lower()
            style = {
                "critical": "bold red",
                "high":     "red",
                "medium":   "yellow",
                "low":      "cyan",
            }.get(severity, "yellow")
            console.print(
                Panel(
                    alert["message"],
                    title=f"ALERT [{severity.upper()}]",
                    border_style=style,
                )
            )
        except Exception:
            print(f"\n[ALERT] {alert.get('message')}\n")
