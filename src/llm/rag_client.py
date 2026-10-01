"""
Guardian Agent — RAG HTTP Client (Phase 5)

Thin wrapper around Person B's RAG API at http://localhost:5002.
Handles timeout, 429 backoff, graceful degradation when RAG is down,
latency logging, and health check.

Contract (frozen):
  POST /api/v1/rag/query   → {query, similar_threats, related_cves,
                               remediation_hint, total_retrieved, similar_feedback}
  POST /api/v1/rag/feedback → {status, feedback_id}
  GET  /api/v1/rag/stats   → {total_documents, feedback_counts}
  GET  /api/v1/rag/health  → {status}
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any, Dict, List, Optional

import requests
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────
#  Defaults (overridden by env / settings.json)
# ──────────────────────────────────────────────────────────
_DEFAULT_RAG_URL = os.getenv("RAG_API_URL", "http://localhost:5002")
_DEFAULT_TIMEOUT = 2.0          # seconds
_MAX_RETRIES = 3
_BACKOFF_BASE = 1.0             # seconds; doubles each retry

# Empty context returned when RAG is unavailable
_EMPTY_CONTEXT: Dict[str, Any] = {
    "query": "",
    "similar_threats": [],
    "related_cves": [],
    "remediation_hint": "",
    "total_retrieved": 0,
    "similar_feedback": [],
}

VALID_LABELS = {"true_positive", "false_positive", "uncertain"}


class RAGClient:
    """
    HTTP client for the Guardian RAG API.

    All methods degrade gracefully — callers never receive an exception,
    only an empty/fallback response with a logged warning.
    """

    def __init__(
        self,
        base_url: str = _DEFAULT_RAG_URL,
        timeout: float = _DEFAULT_TIMEOUT,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._session = requests.Session()
        self._session.headers.update({"Content-Type": "application/json"})
        self._available: Optional[bool] = None   # None = not yet probed

    # ── Public API ────────────────────────────────────────

    def query(
        self,
        event: Dict[str, Any],
        top_k: int = 5,
    ) -> Dict[str, Any]:
        """
        Query the RAG knowledge base for threat context matching an event.

        event shape expected by Person B's API:
          {
            "main_agent":  {"name": "...", "framework": "..."},
            "sub_agent":   {"name": "..."},
            "action":      {"tool": "...", "target": "..."}
          }

        If the incoming event dict lacks that nesting (e.g. it's a raw
        tool_event from the extension), we normalise it automatically.
        """
        normalised = self._normalise_event(event)
        payload = {"event": normalised, "top_k": max(1, min(top_k, 20))}

        result = self._post("/api/v1/rag/query", payload)
        if result is None:
            return dict(_EMPTY_CONTEXT)

        # Ensure all expected keys are present
        for k, v in _EMPTY_CONTEXT.items():
            result.setdefault(k, v)
        return result

    def feedback(
        self,
        alert_id: str,
        event: Dict[str, Any],
        label: str,
        notes: str = "",
    ) -> Dict[str, Any]:
        """
        Submit analyst feedback (TP/FP/uncertain) to the RAG feedback store.
        Returns {"status": "ok", "feedback_id": "..."} or {"status": "error"}.
        """
        if label not in VALID_LABELS:
            logger.warning(
                "Invalid RAG feedback label '%s'. Must be one of %s", label, VALID_LABELS
            )
            return {"status": "error", "reason": "invalid_label"}

        normalised = self._normalise_event(event)
        payload = {
            "alert_id": str(alert_id),
            "event": normalised,
            "label": label,
            "notes": str(notes)[:500],
        }
        result = self._post("/api/v1/rag/feedback", payload)
        if result is None:
            return {"status": "error", "reason": "rag_unavailable"}
        return result

    def stats(self) -> Dict[str, Any]:
        """Return RAG knowledge-base document counts and feedback stats."""
        result = self._get("/api/v1/rag/stats")
        return result or {"total_documents": 0, "feedback_counts": {}}

    def health_check(self) -> bool:
        """Return True if the RAG API is reachable and healthy."""
        result = self._get("/api/v1/rag/health")
        healthy = result is not None and result.get("status") == "ok"
        self._available = healthy
        if not healthy:
            logger.warning(
                "RAG API health check failed at %s/api/v1/rag/health", self.base_url
            )
        return healthy

    @property
    def is_available(self) -> bool:
        """Cached availability. Probe if not yet determined."""
        if self._available is None:
            self.health_check()
        return bool(self._available)

    def format_context_for_llm(self, rag_response: Dict[str, Any]) -> str:
        """
        Convert a RAG query response into a compact string for LLM prompt injection.
        Mirrors the retriever's format_for_llm but works on the HTTP response dict.
        """
        threats = rag_response.get("similar_threats") or []
        cves = rag_response.get("related_cves") or []
        hint = rag_response.get("remediation_hint") or ""

        if not threats and not cves and not hint:
            return ""

        sections: List[str] = []

        if threats:
            lines = ["Similar threats:"]
            for i, t in enumerate(threats, 1):
                src = t.get("source", "")
                tid = t.get("id", "")
                text = t.get("text", "").strip()
                prefix = f"({src}, {tid}) " if (src and tid) else f"({src or tid}) "
                lines.append(f"[{i}] {prefix}{text[:300]}")
            sections.append("\n".join(lines))

        if cves:
            lines = ["Related CVEs:"]
            for i, c in enumerate(cves, 1):
                cid = c.get("cve_id", "")
                sev = c.get("severity", "UNKNOWN")
                cvss = c.get("cvss", 0.0)
                text = c.get("text", "").strip()
                lines.append(f"[{i}] {cid} ({sev}, CVSS {cvss}): {text[:200]}")
            sections.append("\n".join(lines))

        if hint:
            sections.append(f"Remediation hint: {hint}")

        return "\n\n".join(sections)

    # ── Internal HTTP helpers ─────────────────────────────

    def _post(self, path: str, payload: Dict) -> Optional[Dict]:
        return self._request("POST", path, json=payload)

    def _get(self, path: str) -> Optional[Dict]:
        return self._request("GET", path)

    def _request(
        self,
        method: str,
        path: str,
        json: Optional[Dict] = None,
    ) -> Optional[Dict]:
        url = f"{self.base_url}{path}"
        for attempt in range(1, _MAX_RETRIES + 1):
            t0 = time.perf_counter()
            try:
                resp = self._session.request(
                    method,
                    url,
                    json=json,
                    timeout=self.timeout,
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000

                if resp.status_code == 429:
                    backoff = _BACKOFF_BASE * (2 ** (attempt - 1))
                    logger.warning(
                        "RAG API rate-limited (429) at %s. "
                        "Backoff %.1fs (attempt %d/%d).",
                        url, backoff, attempt, _MAX_RETRIES,
                    )
                    if attempt < _MAX_RETRIES:
                        time.sleep(backoff)
                        continue
                    self._available = False
                    return None

                resp.raise_for_status()
                data = resp.json()
                logger.debug(
                    "RAG %s %s → %d  %.1fms  retrieved=%s",
                    method, path, resp.status_code, elapsed_ms,
                    data.get("total_retrieved", "n/a"),
                )
                self._available = True
                return data

            except requests.Timeout:
                logger.warning(
                    "RAG API timeout (%.1fs) at %s (attempt %d/%d).",
                    self.timeout, url, attempt, _MAX_RETRIES,
                )
                if attempt < _MAX_RETRIES:
                    time.sleep(_BACKOFF_BASE * attempt)
            except requests.ConnectionError:
                logger.warning(
                    "RAG API unreachable at %s (attempt %d/%d).", url, attempt, _MAX_RETRIES
                )
                self._available = False
                return None           # no point retrying a connection error
            except Exception as exc:
                logger.warning("RAG API error at %s: %s", url, exc)
                if attempt < _MAX_RETRIES:
                    time.sleep(_BACKOFF_BASE * attempt)

        self._available = False
        return None

    # ── Event normalisation ───────────────────────────────

    @staticmethod
    def _normalise_event(event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Accepts either Person B's nested format OR a raw tool_event dict
        from the Chrome extension and returns the nested format.
        """
        if "main_agent" in event:
            # Already in the right shape
            return event

        # Raw tool_event shape:
        # {agent_id, sub_agent_name, tool_name, action_type, target, timestamp}
        agent_name = str(
            event.get("agent_id")
            or event.get("agent_name")
            or event.get("name")
            or "unknown"
        )
        framework = "browser" if "browser" in agent_name else "unknown"

        return {
            "main_agent": {"name": agent_name, "framework": framework},
            "sub_agent":  {"name": str(event.get("sub_agent_name", ""))},
            "action": {
                "tool":   str(event.get("tool_name", event.get("action_type", ""))),
                "type":   str(event.get("action_type", "")),
                "target": str(event.get("target", "")),
            },
        }


# ──────────────────────────────────────────────────────────
#  Module-level singleton
# ──────────────────────────────────────────────────────────
_default_client: Optional[RAGClient] = None


def get_rag_client(base_url: str = _DEFAULT_RAG_URL) -> RAGClient:
    """Return (creating if needed) the module-level default RAGClient."""
    global _default_client
    if _default_client is None:
        _default_client = RAGClient(base_url=base_url)
    return _default_client
