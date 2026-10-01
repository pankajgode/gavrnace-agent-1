"""
Guardian Agent — Event Processor (Phase 3)

Subscribes to Person A's Socket.IO WebSocket server, validates and deduplicates
incoming tool events, enriches them through the permission mapper and RAG client,
feeds the LLM risk analyzer, and routes scored events to the alert engine.

Transport: python-socketio[client]  (NOT raw websocket / websocket-client)
Server:    ws://localhost:5001  (Person A's WebSocketServer)
"""

from __future__ import annotations

import hashlib
import json
import logging
import queue
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import socketio

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────
#  Config
# ──────────────────────────────────────────────────────────
# NOTE: Socket.IO protocol requires an HTTP/HTTPS scheme (http://) for the initial
# handshake (engine.io negotiation / polling upgrade) before establishing the WebSocket
# transport. Using raw ws:// will fail during the handshake with python-socketio client.
_DEFAULT_WS_URL = "http://localhost:5001"
_RECONNECT_DELAYS = [1, 2, 4, 8, 16, 30]          # seconds, capped at 30
_BUFFER_MAX = 10_000                                # events buffered during disconnect
_DEDUP_CACHE_MAX = 10_000                           # sha256 hashes kept in memory


# ──────────────────────────────────────────────────────────
#  Internal event dataclass
# ──────────────────────────────────────────────────────────
@dataclass
class GuardianEvent:
    agent_id: str
    tool_name: str
    action_type: str
    timestamp: str
    sub_agent_name: str = ""
    target: str = "unknown"
    # Enriched fields (filled by pipeline)
    risk_score: float = 0.0
    risk_level: str = "low"
    is_authorized: bool = True
    permission_violations: List[str] = field(default_factory=list)
    rag_context: str = ""
    event_hash: str = ""
    received_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ──────────────────────────────────────────────────────────
#  Dedup cache (bounded LRU using OrderedDict)
# ──────────────────────────────────────────────────────────
class _DedupCache:
    def __init__(self, maxsize: int = _DEDUP_CACHE_MAX):
        self._cache: OrderedDict[str, None] = OrderedDict()
        self._maxsize = maxsize
        self._lock = threading.Lock()

    def seen(self, key: str) -> bool:
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return True
            if len(self._cache) >= self._maxsize:
                self._cache.popitem(last=False)
            self._cache[key] = None
            return False


def _make_event_hash(raw: Dict) -> str:
    """Stable sha256 of (agent_id, tool_name, action_type, target, timestamp)."""
    parts = (
        str(raw.get("agent_id", "")),
        str(raw.get("tool_name", "")),
        str(raw.get("action_type", "")),
        str(raw.get("target", "")),
        str(raw.get("timestamp", "")),
    )
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


# ──────────────────────────────────────────────────────────
#  Permission enrichment (inline — loads tool_permission_map.json)
# ──────────────────────────────────────────────────────────
_PERM_MAP: Optional[Dict] = None
_PERM_MAP_LOCK = threading.Lock()


def _load_perm_map() -> Dict:
    global _PERM_MAP
    if _PERM_MAP is not None:
        return _PERM_MAP
    with _PERM_MAP_LOCK:
        if _PERM_MAP is not None:
            return _PERM_MAP
        map_path = (
            Path(__file__).parent.parent.parent
            / "data" / "permissions" / "tool_permission_map.json"
        )
        if map_path.is_file():
            try:
                with open(map_path, "r", encoding="utf-8") as f:
                    _PERM_MAP = json.load(f)
                logger.info("Loaded tool permission map from %s", map_path)
            except Exception as exc:
                logger.warning("Could not load permission map: %s — using defaults", exc)
                _PERM_MAP = {}
        else:
            logger.warning("tool_permission_map.json not found at %s", map_path)
            _PERM_MAP = {}
        return _PERM_MAP


def _get_risk_points(action_type: str) -> int:
    pm = _load_perm_map()
    arpts = pm.get("action_risk_points", {})
    return arpts.get(action_type.lower(), pm.get("default_risk_points", 15))


def _is_sensitive_target(target: str) -> bool:
    pm = _load_perm_map()
    sensitive = pm.get("sensitive_targets", [])
    tl = target.lower()
    return any(s.lower() in tl for s in sensitive)


def _compute_permission_violations(event: GuardianEvent) -> List[str]:
    """
    Returns a list of violation strings for this event.
    Currently: flags sensitive targets and high-risk actions.
    The full granted-permission diff requires a live DB lookup,
    which the alert engine performs after enrichment.
    """
    violations: List[str] = []
    risk_pts = _get_risk_points(event.action_type)
    if risk_pts >= 40:
        violations.append(f"high_risk_action:{event.action_type}(pts={risk_pts})")
    if _is_sensitive_target(event.target):
        violations.append(f"sensitive_target:{event.target[:80]}")
    return violations


# ──────────────────────────────────────────────────────────
#  Main EventProcessor
# ──────────────────────────────────────────────────────────
class EventProcessor:
    """
    Subscribes to Guardian WebSocket, validates + deduplicates events,
    enriches through RAG + LLM, and dispatches scored events.

    Usage
    -----
    processor = EventProcessor()
    processor.on_scored_event(my_alert_engine_callback)
    processor.start()          # non-blocking, runs in background thread
    ...
    processor.stop()
    """

    def __init__(
        self,
        ws_url: str = _DEFAULT_WS_URL,
        on_scored_event: Optional[Callable[[GuardianEvent], None]] = None,
        rag_enabled: bool = True,
        llm_enabled: bool = True,
        db: Optional[Any] = None,
        alert_engine: Optional[Any] = None,
        ws_server: Optional[Any] = None,
        enable_upstream: bool = True,
    ):
        self.ws_url = ws_url
        self._scored_callbacks: List[Callable[[GuardianEvent], None]] = []
        if on_scored_event:
            self._scored_callbacks.append(on_scored_event)

        self.rag_enabled = rag_enabled
        self.llm_enabled = llm_enabled
        self.db = db
        self.alert_engine = alert_engine
        self.ws_server = ws_server
        self.enable_upstream = enable_upstream

        self._dedup = _DedupCache()
        self._buffer: queue.Queue[Dict] = queue.Queue(maxsize=_BUFFER_MAX)
        self._connected = threading.Event()
        self._stop_event = threading.Event()
        self._reconnect_attempt = 0

        # Lazy imports — avoid circular imports and missing-dep crashes
        self._rag_client: Any = None
        self._risk_analyzer: Any = None

        self._sio = socketio.Client(
            reconnection=True,
            reconnection_attempts=0,   # unlimited — we handle backoff ourselves
            reconnection_delay=1,
            reconnection_delay_max=30,
            logger=False,
            engineio_logger=False,
        )
        self._register_sio_handlers()

        # Worker thread drains the buffer and runs the pipeline
        self._worker = threading.Thread(
            target=self._pipeline_worker,
            daemon=True,
            name="guardian-event-pipeline",
        )

    # ── Public API ────────────────────────────────────────

    def process_event(self, raw: Dict) -> Optional[Dict]:
        """
        Synchronously process a raw event through dedup, permission check,
        RAG enrichment, scoring, and alert generation.
        """
        if not self._validate_raw(raw):
            return None

        h = _make_event_hash(raw)
        if self._dedup.seen(h):
            return None

        raw["_event_hash"] = h
        event = self._to_event(raw)
        event = self._enrich_permissions(event)
        event = self._enrich_rag(event)
        event = self._enrich_llm(event)
        self._dispatch(event)

        # Generate alert if unauthorized or high risk
        if not event.is_authorized or event.risk_score >= 40:
            if self.alert_engine:
                if event.risk_score >= 75:
                    sev = "critical"
                elif event.risk_score >= 50 or not event.is_authorized:
                    sev = "high"
                else:
                    sev = "medium"
                msg = f"Unauthorized action: {event.action_type} on {event.target} by {event.sub_agent_name or event.agent_id}"
                alert = self.alert_engine.create_alert(
                    agent_id=event.agent_id,
                    subagent_id=event.sub_agent_name,
                    alert_type="unauthorized_action" if not event.is_authorized else "high_risk_action",
                    severity=sev,
                    risk_score=event.risk_score,
                    message=msg,
                    action=event.action_type,
                    target=event.target,
                )
                return alert
        return None

    def on_scored_event(self, callback: Callable[[GuardianEvent], None]) -> None:
        """Register a callback that receives every fully-scored event."""
        self._scored_callbacks.append(callback)

    def start(self) -> None:
        """Start the event processor in a background thread."""
        self._worker.start()
        if self.enable_upstream:
            connect_thread = threading.Thread(
                target=self._connect_loop,
                daemon=True,
                name="guardian-ws-connect",
            )
            connect_thread.start()
            logger.info("EventProcessor started — connecting to %s", self.ws_url)
        else:
            logger.info("EventProcessor started in standalone mode")

    def stop(self) -> None:
        """Gracefully stop the processor."""
        self._stop_event.set()
        try:
            self._sio.disconnect()
        except Exception:
            pass
        logger.info("EventProcessor stopped")

    # ── Socket.IO connection management ──────────────────

    def _connect_loop(self) -> None:
        delay_idx = 0
        while not self._stop_event.is_set():
            try:
                logger.info(
                    "Connecting to WebSocket server at %s (attempt %d)…",
                    self.ws_url, self._reconnect_attempt + 1,
                )
                self._sio.connect(self.ws_url, transports=["websocket"])
                self._reconnect_attempt = 0
                delay_idx = 0
                # Block until disconnected
                self._sio.wait()
            except Exception as exc:
                if self._stop_event.is_set():
                    break
                delay = _RECONNECT_DELAYS[min(delay_idx, len(_RECONNECT_DELAYS) - 1)]
                self._reconnect_attempt += 1
                logger.warning(
                    "WebSocket connection failed (%s). Retry in %ds (attempt %d).",
                    exc, delay, self._reconnect_attempt,
                )
                self._connected.clear()
                time.sleep(delay)
                delay_idx += 1

    def _register_sio_handlers(self) -> None:
        sio = self._sio

        @sio.on("connect")
        def on_connect():
            logger.info("Connected to Guardian WebSocket server")
            self._connected.set()
            self._reconnect_attempt = 0
            # Join the broadcast room to receive all events
            sio.emit("subscribe", {"room": "all"})
            # Request snapshot to replay any missed state
            sio.emit("get_snapshot")

        @sio.on("disconnect")
        def on_disconnect():
            logger.warning("Disconnected from Guardian WebSocket server")
            self._connected.clear()

        @sio.on("connected")
        def on_server_hello(data):
            logger.debug("Server hello: %s", data.get("message", ""))

        @sio.on("subscribed")
        def on_subscribed(data):
            logger.info("Subscribed to room: %s", data.get("room"))

        @sio.on("agent_discovered")
        def on_agent_discovered(data):
            agent = data.get("agent") or {}
            agent_id = agent.get("id") or agent.get("name")
            if agent_id:
                # Subscribe to per-agent room for action_tracked events
                sio.emit("subscribe_agent", {"agent_id": agent_id})
                logger.info("Auto-subscribed to agent room: agent_%s", agent_id)

        @sio.on("subagent_discovered")
        def on_subagent_discovered(data):
            logger.debug("subagent_discovered: %s", data)

        @sio.on("action_tracked")
        def on_action_tracked(data):
            action = data.get("action") or {}
            self._enqueue_raw(action, source="action_tracked")

        @sio.on("alert_created")
        def on_alert_created(data):
            # Alerts from Person A — log, don't double-process
            logger.info(
                "alert_created received: severity=%s message=%s",
                (data.get("alert") or {}).get("severity", "?"),
                str((data.get("alert") or {}).get("message", ""))[:80],
            )

        @sio.on("snapshot")
        def on_snapshot(data):
            logger.info(
                "Snapshot received: %d agents, %d alerts",
                len(data.get("agents") or []),
                len(data.get("alerts") or []),
            )
            # Replay recent actions from snapshot
            for tree in data.get("trees") or []:
                for action in tree.get("recent_actions") or []:
                    self._enqueue_raw(action, source="snapshot_replay")

    # ── Raw event ingestion ───────────────────────────────

    def _enqueue_raw(self, raw: Dict, source: str = "ws") -> None:
        """Validate, deduplicate, then add to the processing queue."""
        if not self._validate_raw(raw):
            logger.debug("Malformed event dropped (source=%s): %s", source, str(raw)[:100])
            return

        h = _make_event_hash(raw)
        if self._dedup.seen(h):
            logger.debug("Duplicate event suppressed: hash=%s…", h[:12])
            return

        raw["_event_hash"] = h
        raw["_source"] = source
        try:
            self._buffer.put_nowait(raw)
        except queue.Full:
            logger.warning(
                "Event buffer full (%d). Dropping oldest + adding new.", _BUFFER_MAX
            )
            try:
                self._buffer.get_nowait()
            except queue.Empty:
                pass
            self._buffer.put_nowait(raw)

    @staticmethod
    def _validate_raw(raw: Dict) -> bool:
        """Reject events missing required fields."""
        if not isinstance(raw, dict):
            return False
        required = ("agent_id", "action_type")
        for f in required:
            if not raw.get(f):
                return False
        return True

    # ── Pipeline worker ───────────────────────────────────

    def _pipeline_worker(self) -> None:
        logger.info("Event pipeline worker started")
        while not self._stop_event.is_set():
            try:
                raw = self._buffer.get(timeout=1.0)
            except queue.Empty:
                continue
            try:
                event = self._to_event(raw)
                event = self._enrich_permissions(event)
                event = self._enrich_rag(event)
                event = self._enrich_llm(event)
                self._dispatch(event)
            except Exception as exc:
                logger.exception("Pipeline error processing event: %s", exc)
            finally:
                self._buffer.task_done()

    def _to_event(self, raw: Dict) -> GuardianEvent:
        return GuardianEvent(
            agent_id=str(raw.get("agent_id", "")),
            tool_name=str(raw.get("tool_name", raw.get("action_type", ""))),
            action_type=str(raw.get("action_type", "")),
            timestamp=str(raw.get("timestamp", datetime.now(timezone.utc).isoformat())),
            sub_agent_name=str(raw.get("sub_agent_name", "")),
            target=str(raw.get("target", "unknown")),
            event_hash=str(raw.get("_event_hash", "")),
        )

    def _enrich_permissions(self, event: GuardianEvent) -> GuardianEvent:
        violations = _compute_permission_violations(event)
        
        # Check database registered permissions if DB is available
        if self.db and event.agent_id:
            try:
                perms = self.db.get_permissions(event.agent_id)
                if perms:
                    allowed_resources = [p.get("resource") for p in perms if p.get("action") == "allow" or p.get("is_authorized")]
                    allowed_tools = [p.get("permission_type") for p in perms if p.get("action") == "allow" or p.get("is_authorized")]
                    all_allowed = set(allowed_resources + allowed_tools)
                    if "*" not in all_allowed and event.tool_name not in all_allowed and event.action_type not in all_allowed:
                        violations.append(f"unauthorized_tool:{event.tool_name or event.action_type}")
            except Exception as exc:
                logger.debug("DB permission lookup skipped: %s", exc)

        event.permission_violations = violations
        event.is_authorized = len(violations) == 0
        base_points = _get_risk_points(event.action_type)
        if not event.is_authorized:
            score = max(50.0, float(base_points) + 15.0 * len(violations))
        else:
            score = float(base_points)
        event.risk_score = min(100.0, score)
        return event

    def _enrich_rag(self, event: GuardianEvent) -> GuardianEvent:
        if not self.rag_enabled:
            return event
        if self._rag_client is None:
            try:
                from src.llm.rag_client import RAGClient
                self._rag_client = RAGClient()
            except Exception as exc:
                logger.warning("RAGClient unavailable: %s", exc)
                return event
        try:
            ctx = self._rag_client.query(event.to_dict())
            event.rag_context = ctx.get("remediation_hint", "")
        except Exception as exc:
            logger.warning("RAG enrichment failed (non-fatal): %s", exc)
        return event

    def _enrich_llm(self, event: GuardianEvent) -> GuardianEvent:
        """
        LLM scoring is driven by the alert engine after DB persistence.
        Here we just propagate the preliminary heuristic risk score.
        """
        return event

    def _dispatch(self, event: GuardianEvent) -> None:
        for cb in self._scored_callbacks:
            try:
                cb(event)
            except Exception as exc:
                logger.exception("Scored-event callback error: %s", exc)


# ──────────────────────────────────────────────────────────
#  Convenience runner (used by dashboard + main.py)
# ──────────────────────────────────────────────────────────
_default_processor: Optional[EventProcessor] = None


def get_processor(
    ws_url: str = _DEFAULT_WS_URL,
    rag_enabled: bool = True,
) -> EventProcessor:
    """Return (creating if needed) the module-level default processor."""
    global _default_processor
    if _default_processor is None:
        _default_processor = EventProcessor(ws_url=ws_url, rag_enabled=rag_enabled)
    return _default_processor
