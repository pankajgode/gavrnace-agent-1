"""
Intent-Correlation Guard (3rd signal alongside user_present and declared_scope).

Checks recent user prompt(s) in ``session_state`` against hot-reloadable
``policy/intent.yaml`` before a camera/mic/screen access event is treated as benign.
If a session/chat context exists and NO explicit recent user intent matches
the requested sensor, flags ``UNREQUESTED_SENSOR_ACCESS`` (severity ``high``).
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional

from src.core.policy import get_policy

logger = logging.getLogger(__name__)


def _intent_policy() -> Dict[str, Any]:
    pol = get_policy("intent") or {}
    cfg = pol.get("intent_correlation")
    return cfg if isinstance(cfg, dict) else {}


def evaluate_sensor_intent(
    db: Any,
    *,
    sensor: str,
    event: str,
    session_id: str = "",
    origin: str = "",
    tab_id: Optional[Any] = None,
    check_intent: bool = False,
) -> Dict[str, Any]:
    """Evaluate whether a sensor access event aligns with recent explicit user intent.

    Returns a structured verdict dictionary:
      - ``evaluated``: bool (False when disabled, untracked sensor/event, or no session context)
      - ``correlated``: bool (True if a recent user message explicitly requested the sensor)
      - ``alert``: bool (True -> raise UNREQUESTED_SENSOR_ACCESS)
      - ``alert_type``: ``"UNREQUESTED_SENSOR_ACCESS"``
      - ``severity``: ``"high"``
      - ``risk_score``: int (0 when correlated/skipped, 80 when unrequested)
      - ``intent_status``: ``"correlated"`` | ``"unrequested"`` | ``"skipped"``
      - ``matched_rule``: str | None
      - ``matched_message``: str | None
      - ``checked_messages``: int
      - ``reason``: str
    """
    sensor_norm = str(sensor or "").strip().lower()
    if sensor_norm == "microphone":
        sensor_norm = "mic"
    event_norm = str(event or "").strip().lower()

    base = {
        "evaluated": False,
        "correlated": False,
        "alert": False,
        "alert_type": "UNREQUESTED_SENSOR_ACCESS",
        "severity": "high",
        "risk_score": 0,
        "intent_status": "skipped",
        "matched_rule": None,
        "matched_message": None,
        "checked_messages": 0,
        "reason": "",
    }

    cfg = _intent_policy()
    if not cfg.get("enabled", True):
        base["reason"] = "intent_correlation disabled in policy/intent.yaml"
        return base

    tracked_events = {
        str(ev).strip().lower()
        for ev in (cfg.get("sensor_events") or ["stream_start", "frame_capture", "track_enabled"])
    }
    sensors_cfg = cfg.get("sensors") or {}
    if sensor_norm not in sensors_cfg or event_norm not in tracked_events:
        base["reason"] = f"sensor={sensor_norm} event={event_norm} outside intent policy scope"
        return base

    recent_limit = max(1, int(cfg.get("recent_user_messages", 2) or 2))
    window_minutes = max(1, int(cfg.get("window_minutes", 15) or 15))
    recent_msgs, has_session_context = db.get_recent_user_messages(
        session_id=str(session_id or ""),
        origin=str(origin or ""),
        tab_id=tab_id,
        limit=recent_limit,
        window_minutes=window_minutes,
    )

    if not check_intent and not has_session_context:
        base["reason"] = "no active session context for intent correlation"
        return base

    sensor_rules = sensors_cfg.get(sensor_norm) or {}
    keywords: List[str] = [str(k).strip() for k in (sensor_rules.get("keywords") or []) if str(k).strip()]
    patterns: List[str] = [str(p).strip() for p in (sensor_rules.get("patterns") or []) if str(p).strip()]

    for msg in reversed(recent_msgs):
        text = str(msg.get("text") or "").strip()
        if not text:
            continue
        text_lower = text.lower()
        for kw in keywords:
            if kw.lower() in text_lower:
                return {
                    **base,
                    "evaluated": True,
                    "correlated": True,
                    "alert": False,
                    "risk_score": 0,
                    "intent_status": "correlated",
                    "matched_rule": f"keyword:{kw}",
                    "matched_message": text[:160],
                    "checked_messages": len(recent_msgs),
                    "reason": f"User explicitly requested {sensor_norm} via keyword '{kw}' in recent prompt.",
                }
        for pat in patterns:
            try:
                if re.search(pat, text):
                    return {
                        **base,
                        "evaluated": True,
                        "correlated": True,
                        "alert": False,
                        "risk_score": 0,
                        "intent_status": "correlated",
                        "matched_rule": f"pattern:{pat}",
                        "matched_message": text[:160],
                        "checked_messages": len(recent_msgs),
                        "reason": f"User explicitly requested {sensor_norm} matching policy pattern.",
                    }
            except re.error as exc:
                logger.warning("Invalid regex in policy/intent.yaml for %s (%s): %s", sensor_norm, pat, exc)

    reason_msg = (
        f"UNREQUESTED_SENSOR_ACCESS: '{sensor_norm}:{event_norm}' triggered on {origin or 'unknown'} "
        f"with user_present=1 and no matching {sensor_norm} intent in the last {len(recent_msgs)} user message(s)."
    )
    return {
        **base,
        "evaluated": True,
        "correlated": False,
        "alert": True,
        "severity": str(cfg.get("severity") or "high").lower(),
        "risk_score": int(cfg.get("risk_score", 80) or 80),
        "intent_status": "unrequested",
        "matched_rule": None,
        "matched_message": recent_msgs[-1].get("text", "")[:160] if recent_msgs else None,
        "checked_messages": len(recent_msgs),
        "reason": reason_msg,
    }
