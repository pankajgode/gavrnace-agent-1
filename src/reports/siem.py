"""
Guardian Agent — SIEM Exporter / Splunk HEC (Phase 10)

Forwards high/critical alerts to a Splunk HTTP Event Collector endpoint.
Entirely opt-in: does nothing if SIEM_ENABLED=false or SIEM_URL is empty.

Config (env or config/settings.json):
  SIEM_ENABLED   true | false   (default: false)
  SIEM_URL       https://splunk-host:8088/services/collector/event
  SIEM_TOKEN     Splunk HEC token
  SIEM_FORMAT    json (only format supported in MVP)
  SIEM_MIN_SEV   high | medium | low | critical (default: high)

Behaviour:
  - Builds a Splunk HEC JSON payload from every alert dict
  - Filters by minimum severity (default: high + critical only)
  - Retries on failure: 3 attempts, exponential backoff
  - Queues events when SIEM is down (bounded, max 1000)
  - Flushes queue on recovery
  - NEVER blocks the main alert pipeline — runs in a background thread
"""

from __future__ import annotations

import json
import logging
import os
import queue
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import requests
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────
#  Config
# ──────────────────────────────────────────────────────────
_SIEM_ENABLED  = os.getenv("SIEM_ENABLED", "false").lower() == "true"
_SIEM_URL      = os.getenv("SIEM_URL", "")
_SIEM_TOKEN    = os.getenv("SIEM_TOKEN", "")
_SIEM_FORMAT   = os.getenv("SIEM_FORMAT", "json").lower()
_SIEM_MIN_SEV  = os.getenv("SIEM_MIN_SEV", "high").lower()

_SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_MAX_QUEUE    = 1000
_MAX_RETRIES  = 3
_BACKOFF_BASE = 1.0   # seconds


# ──────────────────────────────────────────────────────────
#  Payload builder
# ──────────────────────────────────────────────────────────
def _build_hec_payload(alert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Build a Splunk HEC JSON payload from an alert dict.

    Splunk HEC envelope:
      {
        "time":       <unix float>,
        "host":       "guardian-agent",
        "source":     "guardian:alerts",
        "sourcetype": "guardian:alert",
        "index":      "guardian",
        "event":      { ...alert fields... }
      }
    """
    # Normalise timestamp to Unix float
    ts_raw = alert.get("created_at") or alert.get("timestamp", "")
    try:
        ts = datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00")).timestamp()
    except Exception:
        ts = time.time()

    event_body = {
        "alert_id":    alert.get("id"),
        "agent_id":    alert.get("agent_id", ""),
        "subagent_id": alert.get("subagent_id", ""),
        "alert_type":  alert.get("alert_type", ""),
        "severity":    alert.get("severity", ""),
        "risk_score":  alert.get("risk_score", 0),
        "message":     alert.get("message", ""),
        "action":      alert.get("action", ""),
        "target":      alert.get("target", ""),
        "status":      alert.get("status", "NEW"),
        "guardian_ts": ts_raw,
    }

    return {
        "time":       ts,
        "host":       "guardian-agent",
        "source":     "guardian:alerts",
        "sourcetype": "guardian:alert",
        "index":      "guardian",
        "event":      event_body,
    }


def _severity_passes(alert_sev: str, min_sev: str) -> bool:
    """Return True if alert_sev >= min_sev in the severity order."""
    a = _SEV_ORDER.get(alert_sev.lower(), 0)
    m = _SEV_ORDER.get(min_sev.lower(), 2)   # default: high
    return a >= m


# ──────────────────────────────────────────────────────────
#  SIEMExporter
# ──────────────────────────────────────────────────────────
class SIEMExporter:
    """
    Non-blocking SIEM exporter with internal queue and background worker.

    Usage
    -----
    exporter = SIEMExporter()
    exporter.start()
    exporter.send(alert_dict)   # called from alert engine — never blocks
    exporter.stop()
    """

    def __init__(
        self,
        url:      str = _SIEM_URL,
        token:    str = _SIEM_TOKEN,
        enabled:  bool = _SIEM_ENABLED,
        min_sev:  str = _SIEM_MIN_SEV,
        max_queue: int = _MAX_QUEUE,
    ):
        self.url      = url.rstrip("/") if url else ""
        self.token    = token
        self.enabled  = enabled and bool(url) and bool(token)
        self.min_sev  = min_sev
        self._queue: queue.Queue[Dict] = queue.Queue(maxsize=max_queue)
        self._stop    = threading.Event()
        self._worker  = threading.Thread(
            target=self._run,
            daemon=True,
            name="guardian-siem",
        )
        self._session = requests.Session()
        if self.token:
            self._session.headers.update({
                "Authorization": f"Splunk {self.token}",
                "Content-Type":  "application/json",
            })

        if not self.enabled:
            reason = "SIEM_ENABLED=false" if not _SIEM_ENABLED else "SIEM_URL/TOKEN missing"
            logger.info("SIEM exporter disabled (%s)", reason)

    # ── Public API ────────────────────────────────────────

    def start(self) -> None:
        if not self.enabled:
            return
        self._worker.start()
        logger.info("SIEM exporter started → %s (min_sev=%s)", self.url, self.min_sev)

    def stop(self) -> None:
        self._stop.set()
        # Flush remaining queue items (best-effort, 5s)
        deadline = time.time() + 5
        while not self._queue.empty() and time.time() < deadline:
            time.sleep(0.1)

    def send(self, alert: Dict[str, Any]) -> None:
        """
        Non-blocking enqueue.  Call from the alert engine.
        If SIEM is disabled or alert doesn't meet severity threshold, silently no-ops.
        """
        if not self.enabled:
            return
        sev = (alert.get("severity") or "low").lower()
        if not _severity_passes(sev, self.min_sev):
            return
        try:
            self._queue.put_nowait(alert)
        except queue.Full:
            logger.warning(
                "SIEM queue full (%d). Dropping oldest alert.", _MAX_QUEUE
            )
            try:
                self._queue.get_nowait()
            except queue.Empty:
                pass
            self._queue.put_nowait(alert)

    # ── Background worker ─────────────────────────────────

    def _run(self) -> None:
        logger.info("SIEM worker thread started")
        while not self._stop.is_set():
            try:
                alert = self._queue.get(timeout=1.0)
            except queue.Empty:
                continue
            try:
                self._dispatch(alert)
            except Exception as exc:
                logger.exception("SIEM dispatch error: %s", exc)
            finally:
                self._queue.task_done()

    def _dispatch(self, alert: Dict) -> None:
        payload = _build_hec_payload(alert)
        payload_bytes = json.dumps(payload).encode("utf-8")

        for attempt in range(1, _MAX_RETRIES + 1):
            try:
                resp = self._session.post(
                    self.url,
                    data=payload_bytes,
                    timeout=5,
                )
                if resp.status_code == 200:
                    logger.debug(
                        "SIEM: forwarded alert #%s (sev=%s)",
                        alert.get("id"), alert.get("severity"),
                    )
                    return
                elif resp.status_code in (429, 503):
                    backoff = _BACKOFF_BASE * (2 ** (attempt - 1))
                    logger.warning(
                        "SIEM rate-limited/unavailable (%d). Backoff %.1fs.",
                        resp.status_code, backoff,
                    )
                    if attempt < _MAX_RETRIES:
                        time.sleep(backoff)
                        continue
                else:
                    logger.warning(
                        "SIEM unexpected status %d for alert #%s",
                        resp.status_code, alert.get("id"),
                    )
                    return   # non-retriable

            except requests.ConnectionError:
                backoff = _BACKOFF_BASE * (2 ** (attempt - 1))
                logger.warning(
                    "SIEM unreachable (attempt %d/%d). Backoff %.1fs.",
                    attempt, _MAX_RETRIES, backoff,
                )
                if attempt < _MAX_RETRIES:
                    time.sleep(backoff)
            except requests.Timeout:
                logger.warning(
                    "SIEM request timeout (attempt %d/%d).", attempt, _MAX_RETRIES
                )
                if attempt < _MAX_RETRIES:
                    time.sleep(_BACKOFF_BASE * attempt)
            except Exception as exc:
                logger.warning("SIEM error (attempt %d/%d): %s", attempt, _MAX_RETRIES, exc)
                if attempt < _MAX_RETRIES:
                    time.sleep(_BACKOFF_BASE * attempt)

        logger.error(
            "SIEM: failed to forward alert #%s after %d attempts. Discarding.",
            alert.get("id"), _MAX_RETRIES,
        )

    # ── Diagnostics ───────────────────────────────────────
    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    def status(self) -> Dict[str, Any]:
        return {
            "enabled":     self.enabled,
            "url":         self.url,
            "min_severity": self.min_sev,
            "queue_depth": self.queue_depth,
        }


# ──────────────────────────────────────────────────────────
#  Module singleton
# ──────────────────────────────────────────────────────────
_default_exporter: Optional[SIEMExporter] = None
_exporter_lock = threading.Lock()


def get_siem_exporter() -> SIEMExporter:
    """Return (creating + starting if needed) the module-level SIEM exporter."""
    global _default_exporter
    if _default_exporter is None:
        with _exporter_lock:
            if _default_exporter is None:
                _default_exporter = SIEMExporter()
                _default_exporter.start()
    return _default_exporter


def forward_alert(alert: Dict[str, Any]) -> None:
    """Convenience function — call from alert engine, never blocks."""
    get_siem_exporter().send(alert)
