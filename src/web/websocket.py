"""
Flask-SocketIO WebSocket server for real-time event broadcasting.

Broadcasts agent discoveries, actions, alerts, and sub-agent updates to subscribed clients.
Integrates incoming tool events with RAG knowledge retrieval to match MITRE ATLAS techniques.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set

# Ensure UTF-8 on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

# Set offline mode for local HF transformers cache
os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_socketio import SocketIO, emit, join_room, leave_room

from src.core.database import Database

_socketio: Optional[SocketIO] = None
_app: Optional[Flask] = None
logger = logging.getLogger(__name__)


def get_socketio() -> Optional[SocketIO]:
    return _socketio


_INTERNAL_GUARDIAN_SUBS = {
    'sub_sentinel', 'sentinel', 'sub_sensor_ledger', 'sensor_ledger',
    'sub_dom_scanner', 'dom_scanner', 'sub_os_process_monitor', 'os_cmd_monitor',
    'sub_os_file_sentinel', 'file_access_sentinel', 'sub_os_scope_creep', 'os_scope_creep',
    'sub_output_guard', 'output_guard', 'sub_honesty_checker', 'honesty_checker',
    'sub_scope_creep_detector', 'scope_creep_detector', 'sub_prompt_interceptor', 'prompt_interceptor',
}
_SUBAGENT_SPAWN_ACTIONS = {
    'subagent:register', 'subagent:spawn', 'tool:invoke', 'plugin:call',
    'code_interpreter:exec', 'subprocess:spawn', 'automation:step',
}


def _slugify_sub_part(val: Any, fallback: str = 'tool') -> str:
    import re as _re
    cleaned = _re.sub(r'[^a-zA-Z0-9_-]+', '_', str(val or '').strip()).strip('_').lower()
    return cleaned[:48] or fallback


class WebSocketServer:
    """Real-time event broadcaster with client subscription management and RAG enrichment."""

    def __init__(
        self,
        db: Optional[Database] = None,
        host: str = '0.0.0.0',
        port: int = 5001,
    ):
        global _socketio, _app
        # Load .env best-effort and align canonical DB path with dashboard.py & extension_server.py
        try:
            from dotenv import load_dotenv
            load_dotenv(Path(__file__).resolve().parent.parent.parent / ".env")
        except Exception:
            pass
        _root_dir = Path(__file__).resolve().parent.parent.parent
        _env_db = os.getenv("GUARDIAN_DB")
        if _env_db:
            _db_path = str((_root_dir / _env_db) if not Path(_env_db).is_absolute() else Path(_env_db))
        else:
            _db_path = str(_root_dir / "guardian.db")
        self.db = db or Database(_db_path)
        self.host = host
        self.port = port
        self._subscriptions: Dict[str, Set[str]] = {}  # sid -> rooms
        self._callbacks: List[Callable[[Dict], None]] = []
        self._fp_grace: Dict[str, float] = {}  # f"{tab_id}|{origin}" -> monotonic expiry

        _app = Flask(__name__)
        _app.config['SECRET_KEY'] = 'guardian-agent-ws'
        CORS(_app, resources={r"/api/*": {"origins": ["http://localhost:5173"]}})
        _socketio = SocketIO(_app, cors_allowed_origins='*', async_mode='threading')

        self.app = _app
        self.socketio = _socketio
        self._register_routes()
        self._register_events()

    def _register_routes(self) -> None:
        @self.app.route('/health', methods=['GET'])
        def health():
            return jsonify({
                'status': 'ok',
                'service': 'websocket',
                'timestamp': datetime.now().isoformat(),
            }), 200

        @self.app.route('/api/ledger', methods=['GET'])
        def get_ledger():
            origin = request.args.get('origin')
            sensor = request.args.get('sensor')
            since_ts = request.args.get('since_ts')
            try:
                limit = int(request.args.get('limit', 200) or 200)
            except (ValueError, TypeError):
                limit = 200
            entries = self.db.get_sensor_ledger(origin=origin, sensor=sensor, since_ts=since_ts, limit=limit)
            return jsonify({'entries': entries, 'total': len(entries)}), 200

        @self.app.route('/api/ledger/verify', methods=['GET'])
        def verify_ledger_route():
            return jsonify(self.db.verify_ledger()), 200

        @self.app.route('/api/system/health', methods=['GET'])
        def system_health_route():
            from src.llm.gateway import get_llm_health
            health = get_llm_health()
            return jsonify({
                **health,
                'ledger': self.db.verify_ledger(),
                'timestamp': datetime.now().isoformat(),
            }), 200

        @self.app.route('/api/ws/status')
        def ws_status():
            return jsonify({
                'status': 'running',
                'subscriptions': sum(len(v) for v in self._subscriptions.values()),
                'timestamp': datetime.now().isoformat(),
            })

        @self.app.route('/api/ws/broadcast', methods=['POST'])
        def manual_broadcast():
            data = request.json or {}
            event = data.get('event', 'platform_event')
            payload = data.get('payload', {})
            self.broadcast(event, payload, room=data.get('room'))
            return jsonify({'status': 'broadcast', 'event': event})

        @self.app.route('/api/v1/agents/<agent_id>/quarantine', methods=['POST'])
        def ws_quarantine_agent(agent_id: str):
            """Quarantine an agent by ID and broadcast to extension and connected clients."""
            try:
                with self.db.get_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute("UPDATE agents SET status = 'QUARANTINED' WHERE id = ?", (str(agent_id),))
                    cursor.execute("UPDATE subagents SET status = 'QUARANTINED' WHERE agent_id = ?", (str(agent_id),))
                    conn.commit()
            except Exception as e:
                logger.warning("DB update on quarantine failed: %s", e)

            quarantine_payload = {
                "agent_id": str(agent_id),
                "status": "QUARANTINED",
                "timestamp": datetime.now().isoformat()
            }
            self.broadcast('agent_quarantined', quarantine_payload)
            return jsonify({
                "status": "ok",
                "agent_id": str(agent_id),
                "agent_status": "QUARANTINED",
                "message": f"Agent {agent_id} quarantined successfully."
            })

        @self.app.route('/api/v1/agents/<agent_id>/unquarantine', methods=['POST'])
        def ws_unquarantine_agent(agent_id: str):
            """Explicitly clear quarantine state for an agent and broadcast unquarantine."""
            try:
                with self.db.get_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute("UPDATE agents SET status = 'WORKING' WHERE id = ?", (str(agent_id),))
                    cursor.execute("UPDATE subagents SET status = 'WORKING' WHERE agent_id = ?", (str(agent_id),))
                    conn.commit()
            except Exception as e:
                logger.warning("DB update on unquarantine failed: %s", e)

            payload = {
                "agent_id": str(agent_id),
                "status": "WORKING",
                "timestamp": datetime.now().isoformat(),
            }
            self.broadcast('agent_unquarantined', payload)
            return jsonify({"status": "ok", "agent_id": str(agent_id), "agent_status": "WORKING"}), 200

        def _resolve_subagent_context(data: Dict, agent_id: str, agent_name: str, action_type: str) -> Dict:
            raw_sub_id = str(data.get('subagent_id') or '').strip()
            raw_sub_name = str(data.get('sub_agent_name') or data.get('subagent_name') or '').strip()
            raw_tool = str(data.get('tool_name') or '').strip()
            explicit_sub_sess = str(data.get('subagent_session_id') or '').strip()
            act_lower = str(action_type or '').lower()

            is_explicit_spawn = act_lower in _SUBAGENT_SPAWN_ACTIONS
            has_custom_sub_id = bool(raw_sub_id and raw_sub_id.lower() not in _INTERNAL_GUARDIAN_SUBS)
            has_custom_sub_name = bool(raw_sub_name and raw_sub_name.lower() not in _INTERNAL_GUARDIAN_SUBS)
            has_custom_tool = bool(
                raw_tool
                and raw_tool.lower() not in {'inject.js', 'dom:prompt_input', 'psutil:open_files', 'shell_exec'}
                and (is_explicit_spawn or bool(explicit_sub_sess) or raw_tool.lower() in {'code_interpreter', 'plugin', 'browser_automation'})
            )

            has_subagent = is_explicit_spawn or has_custom_sub_id or has_custom_sub_name or bool(explicit_sub_sess) or has_custom_tool
            if not has_subagent:
                return {
                    'has_subagent': False,
                    'subagent_id': raw_sub_id or 'sub_sentinel',
                    'subagent_name': raw_sub_name or 'sentinel',
                    'session_id': str(data.get('session_id') or ''),
                    'declared_scope': str(data.get('declared_scope') or ''),
                    'record': None,
                }

            sub_name = raw_sub_name or (raw_tool if raw_tool else (act_lower.split(':')[0] or 'sub_tool'))
            sub_id = raw_sub_id if has_custom_sub_id else f"sub_{_slugify_sub_part(agent_id, 'agent')}_{_slugify_sub_part(sub_name, 'tool')}"
            existing = self.db.get_subagent_by_id(sub_id)
            eff_session = (
                explicit_sub_sess
                or (str(data.get('session_id') or '').strip() if is_explicit_spawn else '')
                or (str(existing.get('session_id') or '') if existing else '')
                or f"sess_sub_{_slugify_sub_part(agent_id, 'agent')}_{_slugify_sub_part(sub_id, 'sub')}"
            )
            eff_scope = str(data.get('declared_scope') or (existing.get('declared_scope') if existing else '') or '')
            perms = data.get('permissions')
            if perms is None:
                perms = list(existing.get('permissions') or []) if existing else []
                if str(action_type) not in ('subagent:register', 'subagent:spawn') and str(action_type) not in perms:
                    perms.append(str(action_type))
            pid_val = data.get('pid') if data.get('pid') is not None else (existing.get('pid') if existing else None)
            role_val = str(data.get('subagent_role') or data.get('role') or (existing.get('role') if existing else '') or f"Spawned Tool/Worker ({sub_name})")
            tool_type = str(data.get('tool_type') or (existing.get('tool_type') if existing else '') or raw_tool or act_lower.split(':')[0] or 'tool')
            sub_record = {
                'id': sub_id,
                'agent_id': str(agent_id),
                'agent_name': agent_name,
                'name': sub_name,
                'role': role_val,
                'permissions': perms,
                'confidence': float(data.get('confidence', 0.95) or 0.95),
                'discovered_by': str(data.get('discovered_by') or 'runtime_tracker'),
                'status': str(data.get('status') or (existing.get('status') if existing else 'WORKING') or 'WORKING'),
                'session_id': eff_session,
                'pid': pid_val,
                'declared_scope': eff_scope,
                'tool_type': tool_type,
                'origin': str(data.get('origin') or data.get('url') or 'local_os'),
            }
            self.db.save_subagent(sub_record)
            if not existing:
                self.broadcast('subagent_discovered', {'agent_id': str(agent_id), 'subagent': sub_record})
            return {
                'has_subagent': True,
                'subagent_id': sub_id,
                'subagent_name': sub_name,
                'session_id': eff_session,
                'declared_scope': eff_scope,
                'record': sub_record,
            }

        @self.app.route('/api/tool_event', methods=['POST'])
        def receive_tool_event():
            """
            Receive tool events from Chrome extension or OS Monitor.
            Enriches event with RAG MITRE ATLAS techniques, persists to DB,
            and broadcasts agent_discovered, subagent_discovered, action_tracked,
            and alert_created over WebSocket.
            """
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                return jsonify({'status': 'error', 'reason': 'Invalid JSON payload: expected a dictionary'}), 400

            # Validate required fields (accept action_type or action)
            action_type = data.get('action_type') or data.get('action')
            agent_id = data.get('agent_id')
            if not agent_id or not action_type:
                return jsonify({'status': 'error', 'reason': 'missing agent_id or action_type'}), 400

            agent_name = str(data.get('agent_name') or 'Browser/OS Agent')
            target = str(data.get('target', 'unknown_target'))
            now_iso = data.get('timestamp') or datetime.now().isoformat()

            sub_ctx = _resolve_subagent_context(data, str(agent_id), agent_name, str(action_type))
            sub_agent_name = sub_ctx['subagent_name']
            subagent_id = sub_ctx['subagent_id']

            # Fast path for explicit sub-agent / child tool registration
            if str(action_type) in ('subagent:register', 'subagent:spawn'):
                scope_rec = None
                ledger_id_val = None
                if sub_ctx['declared_scope']:
                    scope_rec = self.db.get_declared_scope(session_id=sub_ctx['session_id'], agent_id=str(agent_id))
                    primary_sensor = ((scope_rec or {}).get('granted_sensors') or [None])[0]
                    if primary_sensor in ('camera', 'mic', 'screen', 'clipboard', 'file'):
                        try:
                            g_row = self.db.append_sensor_ledger(
                                origin=str(data.get('origin') or data.get('url') or 'local_os'),
                                sensor=primary_sensor,
                                event='permission_granted',
                                tab_id=data.get('tab_id'),
                                user_present=1 if int(data.get('user_present', 1) or 0) else 0,
                                meta={
                                    'declared_scope': scope_rec['declared_scope'],
                                    'granted_sensors': scope_rec['granted_sensors'],
                                    'session_id': sub_ctx['session_id'],
                                    'agent_id': str(agent_id),
                                    'subagent_id': subagent_id,
                                    'subagent_name': sub_agent_name,
                                    'pid': data.get('pid'),
                                },
                                ts=now_iso,
                            )
                            ledger_id_val = g_row['id']
                        except Exception:
                            pass
                self.db.log_decision(
                    source='subagent_tracker',
                    decision='allow',
                    reasons=[f"Registered subagent '{subagent_id}' ({sub_agent_name}) session={sub_ctx['session_id']}"],
                    score=0,
                    layer='rules',
                    target=target[:200],
                    agent_id=str(agent_id),
                    meta={'subagent_id': subagent_id, 'session_id': sub_ctx['session_id'], 'declared_scope': sub_ctx['declared_scope'], 'ledger_id': ledger_id_val},
                )
                return jsonify({
                    'status': 'ok',
                    'subagent': sub_ctx['record'],
                    'subagent_id': subagent_id,
                    'session_id': sub_ctx['session_id'],
                    'scope': scope_rec,
                    'ledger_id': ledger_id_val,
                }), 200

            # Clear quarantine state on explicit Return to Safety / False Positive Override
            if str(action_type) == 'quarantine:clear':
                import time as _time
                tab_id_val = data.get('tab_id')
                origin_val = str(data.get('origin') or data.get('return_url') or '').strip()
                mode_val = str(data.get('mode') or 'return_to_safety').lower()
                try:
                    grace_sec = float(data.get('grace_seconds', 60.0))
                except (TypeError, ValueError):
                    grace_sec = 60.0

                ids_to_clear = {str(agent_id)}
                if tab_id_val is not None and str(tab_id_val).strip() != '':
                    ids_to_clear.add(f"agent_tab_{tab_id_val}")
                try:
                    with self.db.get_connection() as conn:
                        cur = conn.cursor()
                        for cid in ids_to_clear:
                            cur.execute("UPDATE agents SET status = 'WORKING' WHERE id = ?", (cid,))
                            cur.execute("UPDATE subagents SET status = 'WORKING' WHERE agent_id = ?", (cid,))
                        if tab_id_val is not None and str(tab_id_val).isdigit():
                            cur.execute("UPDATE agents SET status = 'WORKING' WHERE pid = ? AND type = 'Browser'", (int(tab_id_val),))
                        if mode_val == 'false_positive':
                            # Mark recent unresolved/blocked alerts for this agent as FALSE_POSITIVE so sync won't re-flag
                            for cid in ids_to_clear:
                                cur.execute(
                                    "UPDATE alerts SET status = 'FALSE_POSITIVE' WHERE agent_id = ? AND status IN ('NEW', 'BLOCKED')",
                                    (cid,),
                                )
                        conn.commit()
                except Exception as exc:
                    logger.warning("quarantine:clear DB update failed: %s", exc)

                if mode_val == 'false_positive':
                    exp = _time.monotonic() + grace_sec
                    if tab_id_val is not None:
                        self._fp_grace[f"tab:{tab_id_val}"] = exp
                    if origin_val:
                        from urllib.parse import urlparse
                        parsed_o = urlparse(origin_val)
                        norm_origin = f"{parsed_o.scheme}://{parsed_o.netloc}".lower() if parsed_o.netloc else origin_val.lower()
                        self._fp_grace[f"origin:{norm_origin}"] = exp

                self.db.log_decision(
                    source='false_positive_override' if mode_val == 'false_positive' else 'quarantine_clear',
                    decision='allow',
                    reasons=[f"Quarantine cleared ({mode_val}) for {agent_id} tab={tab_id_val}"],
                    score=0,
                    layer='rules',
                    target=origin_val[:200],
                    agent_id=str(agent_id),
                    meta={'mode': mode_val, 'tab_id': tab_id_val, 'grace_seconds': grace_sec if mode_val == 'false_positive' else 0},
                )
                for cid in ids_to_clear:
                    self.broadcast('agent_unquarantined', {'agent_id': cid, 'tab_id': tab_id_val, 'origin': origin_val, 'mode': mode_val, 'status': 'WORKING'})
                return jsonify({'status': 'ok', 'cleared': sorted(ids_to_clear), 'mode': mode_val, 'grace_seconds': grace_sec if mode_val == 'false_positive' else 0}), 200

            # Diagnostic telemetry (e.g. own-extension CSP diagnostics) MUST NEVER quarantine/block tabs
            if str(action_type) == 'diagnostic:csp':
                self.db.log_decision(
                    source='extension_csp_diagnostic',
                    decision='allow',
                    reasons=[str(data.get('reason') or target or 'Extension CSP diagnostic')],
                    score=0,
                    layer='rules',
                    target=target[:200],
                    agent_id=str(agent_id),
                    meta={'severity': 'info', 'quarantine': False},
                )
                return jsonify({'status': 'ok', 'diagnostic': True, 'quarantine': False}), 200

            # Fast path for declaring explicit tool/sensor scope for a session/agent (or subagent)
            if str(action_type) == 'scope:grant':
                declared_scope_val = data.get('declared_scope') or data.get('scope') or data.get('declared_purpose') or target
                session_id_val = str(data.get('session_id') or (sub_ctx['session_id'] if sub_ctx['has_subagent'] else '') or '')
                pid_val = data.get('pid')
                origin_val = str(data.get('origin') or data.get('url') or 'local_os')
                if not declared_scope_val:
                    return jsonify({'status': 'error', 'reason': 'declared_scope required'}), 400
                scope_rec = self.db.register_declared_scope(
                    declared_scope=declared_scope_val,
                    session_id=session_id_val,
                    agent_id=str(agent_id),
                    pid=int(pid_val) if pid_val is not None else None,
                    origin=origin_val,
                    declared_purpose=data.get('declared_purpose'),
                    ts=data.get('timestamp'),
                )
                if sub_ctx['has_subagent'] and sub_ctx['record']:
                    sub_rec_upd = {**sub_ctx['record'], 'declared_scope': str(declared_scope_val), 'session_id': session_id_val or sub_ctx['session_id']}
                    self.db.save_subagent(sub_rec_upd)
                ledger_id_val = None
                primary_sensor = (scope_rec.get('granted_sensors') or [None])[0]
                if primary_sensor in ('camera', 'mic', 'screen', 'clipboard', 'file'):
                    try:
                        grant_meta = {
                            'declared_scope': scope_rec['declared_scope'],
                            'granted_sensors': scope_rec['granted_sensors'],
                            'session_id': scope_rec['session_id'],
                            'agent_id': str(agent_id),
                            'pid': scope_rec.get('pid'),
                        }
                        if sub_ctx['has_subagent']:
                            grant_meta['subagent_id'] = subagent_id
                            grant_meta['subagent_name'] = sub_agent_name
                        grant_row = self.db.append_sensor_ledger(
                            origin=origin_val,
                            sensor=primary_sensor,
                            event='permission_granted',
                            tab_id=data.get('tab_id'),
                            user_present=1 if int(data.get('user_present', 1) or 0) else 0,
                            meta=grant_meta,
                            ts=data.get('timestamp'),
                        )
                        ledger_id_val = grant_row['id']
                    except Exception:
                        pass
                self.db.log_decision(
                    source='scope_grant',
                    decision='allow',
                    reasons=[f"Granted declared_scope='{scope_rec['declared_scope']}' allowed={scope_rec['granted_sensors']}"],
                    score=0,
                    layer='rules',
                    target=f"{origin_val} {scope_rec['declared_scope']}",
                    agent_id=str(agent_id),
                    meta={'scope': scope_rec, 'ledger_id': ledger_id_val, 'subagent_id': subagent_id if sub_ctx['has_subagent'] else None},
                )
                self.broadcast('scope_granted', {'scope': scope_rec, 'agent_id': str(agent_id), 'subagent_id': subagent_id if sub_ctx['has_subagent'] else None, 'ledger_id': ledger_id_val})
                return jsonify({'status': 'ok', 'scope': scope_rec, 'ledger_id': ledger_id_val, 'subagent_id': subagent_id if sub_ctx['has_subagent'] else None, 'session_id': scope_rec['session_id']}), 200

            # Fast path for tamper-evident hardware/sensor ledger events
            if str(action_type) == 'sensor:event':
                sensor_val = str(data.get('sensor') or data.get('target') or 'camera').split(':')[0].lower()
                if sensor_val == 'microphone':
                    sensor_val = 'mic'
                event_val = str(data.get('event') or 'stream_start').lower()
                origin_val = str(data.get('origin') or data.get('url') or 'unknown')
                tab_id_val = data.get('tab_id')
                user_present_raw = data.get('user_present', 1)
                user_present_int = 1 if int(user_present_raw if user_present_raw is not None else 1) else 0
                meta_val = dict(data.get('meta')) if isinstance(data.get('meta'), dict) else {}
                session_id_val = str(
                    data.get('session_id')
                    or meta_val.get('session_id')
                    or (sub_ctx['session_id'] if sub_ctx['has_subagent'] else '')
                    or ''
                )
                pid_val = data.get('pid') if data.get('pid') is not None else meta_val.get('pid')
                if session_id_val:
                    meta_val['session_id'] = session_id_val
                if agent_id:
                    meta_val['agent_id'] = str(agent_id)
                if sub_ctx['has_subagent']:
                    meta_val['subagent_id'] = subagent_id
                    meta_val['subagent_name'] = sub_agent_name
                if pid_val is not None:
                    meta_val['pid'] = pid_val
                if data.get('declared_scope') is not None:
                    meta_val['declared_scope'] = data.get('declared_scope')
                if event_val == 'permission_granted' and meta_val.get('declared_scope'):
                    try:
                        self.db.register_declared_scope(
                            declared_scope=meta_val['declared_scope'],
                            session_id=session_id_val,
                            agent_id=str(agent_id),
                            pid=int(pid_val) if pid_val is not None else None,
                            origin=origin_val,
                            ts=data.get('timestamp'),
                        )
                    except Exception:
                        pass

                scope_violation = self.db.detect_scope_violation(
                    actual_sensor=sensor_val,
                    actual_action=f"{sensor_val}:{event_val}",
                    session_id=session_id_val,
                    agent_id=str(agent_id),
                    pid=int(pid_val) if pid_val is not None else None,
                    origin=origin_val,
                    meta=meta_val,
                )

                from src.guards.intent import evaluate_sensor_intent
                intent_res = evaluate_sensor_intent(
                    self.db,
                    sensor=sensor_val,
                    event=event_val,
                    session_id=session_id_val,
                    origin=origin_val,
                    tab_id=tab_id_val,
                    check_intent=bool(data.get('check_intent')),
                )
                if intent_res.get('evaluated'):
                    meta_val['intent_status'] = intent_res['intent_status']
                    if intent_res.get('matched_rule'):
                        meta_val['intent_matched_rule'] = intent_res['matched_rule']
                    if intent_res.get('matched_message'):
                        meta_val['intent_matched_message'] = intent_res['matched_message']

                try:
                    ledger_row = self.db.append_sensor_ledger(
                        origin=origin_val,
                        sensor=sensor_val,
                        event=event_val,
                        tab_id=tab_id_val,
                        user_present=user_present_int,
                        meta=meta_val,
                        ts=data.get('timestamp'),
                    )
                except ValueError as verr:
                    return jsonify({'status': 'error', 'reason': str(verr)}), 400

                from src.guards.honesty import evaluate_proactive_sensor_rule
                proactive = evaluate_proactive_sensor_rule(ledger_row)

                trigger_unrequested = bool(not proactive['alert'] and not scope_violation and intent_res.get('alert'))
                decision_str = 'block' if proactive['blocked'] else ('warn' if (proactive['alert'] or scope_violation or trigger_unrequested) else ('correlated' if intent_res.get('correlated') else 'logged'))
                decision_reasons = (
                    [proactive['reason']]
                    if proactive['reason']
                    else (
                        [scope_violation['message']]
                        if scope_violation
                        else (
                            [intent_res['reason']]
                            if (trigger_unrequested or intent_res.get('correlated')) and intent_res.get('reason')
                            else [f"{sensor_val}:{event_val} user_present={user_present_int}"]
                        )
                    )
                )
                decision_score = (
                    int(proactive['risk_score'])
                    if proactive['alert']
                    else (
                        int(scope_violation['risk_score'])
                        if scope_violation
                        else (int(intent_res['risk_score']) if trigger_unrequested else (0 if user_present_int else 90))
                    )
                )

                self.db.log_decision(
                    source='intent_correlation' if (trigger_unrequested or intent_res.get('correlated')) and not proactive['alert'] and not scope_violation else 'sensor_ledger',
                    decision=decision_str,
                    reasons=decision_reasons,
                    score=decision_score,
                    layer='rules',
                    target=f"{origin_val} {sensor_val}:{event_val}",
                    agent_id=str(agent_id),
                    meta={
                        'ledger_id': ledger_row['id'],
                        'command': proactive.get('command'),
                        'scope_violation': bool(scope_violation),
                        'intent_status': intent_res.get('intent_status'),
                        'intent_matched_rule': intent_res.get('matched_rule'),
                    },
                )
                self.broadcast('sensor_ledger_event', {
                    'entry': ledger_row,
                    'agent_id': str(agent_id),
                    'proactive': proactive,
                    'scope_violation': scope_violation,
                    'intent_correlation': intent_res,
                })

                alert_payload = None
                if proactive['alert']:
                    try:
                        alert_dict = {
                            'agent_id': str(agent_id),
                            'subagent_id': subagent_id if sub_ctx['has_subagent'] else 'sub_sensor_ledger',
                            'alert_type': proactive['alert_type'],
                            'severity': proactive['severity'],
                            'risk_score': int(proactive['risk_score']),
                            'message': proactive['reason'],
                            'action': 'N/A - sensor event',
                            'target': f"{sensor_val}:{event_val} ({origin_val})",
                            'status': 'BLOCKED' if proactive['blocked'] else 'NEW',
                        }
                        aid = self.db.save_alert(alert_dict)
                        alert_payload = {
                            **alert_dict,
                            'id': aid,
                            'agent_name': agent_name,
                            'subagent_name': sub_agent_name if sub_ctx['has_subagent'] else 'sensor_ledger',
                            'ledger_id': ledger_row['id'],
                            'created_at': now_iso,
                        }
                        self.broadcast_alert(alert_payload)
                    except Exception as exc:
                        logger.debug("Proactive sensor alert save skipped: %s", exc)

                sv_alert_payload = None
                if scope_violation:
                    try:
                        sv_dict = {
                            'agent_id': str(agent_id),
                            'subagent_id': subagent_id if sub_ctx['has_subagent'] else 'sub_scope_creep_detector',
                            'alert_type': 'SCOPE_VIOLATION',
                            'severity': scope_violation['severity'],
                            'risk_score': int(scope_violation['risk_score']),
                            'message': scope_violation['message'],
                            'action': scope_violation['actual_action'],
                            'target': f"{scope_violation['actual_sensor']} ({origin_val})",
                            'status': 'NEW',
                        }
                        sv_aid = self.db.save_alert(sv_dict)
                        sv_alert_payload = {
                            **sv_dict,
                            'id': sv_aid,
                            'agent_name': agent_name,
                            'subagent_name': sub_agent_name if sub_ctx['has_subagent'] else 'scope_creep_detector',
                            'declared_scope': scope_violation['declared_scope'],
                            'actual_action': scope_violation['actual_action'],
                            'actual_sensor': scope_violation['actual_sensor'],
                            'user_present': user_present_int,
                            'ledger_id': ledger_row['id'],
                            'created_at': now_iso,
                        }
                        self.db.log_decision(
                            source='scope_creep_detector',
                            decision='alert',
                            reasons=[scope_violation['message']],
                            score=int(scope_violation['risk_score']),
                            layer='rules',
                            target=f"{origin_val} {scope_violation['actual_action']}",
                            agent_id=str(agent_id),
                            meta={
                                'ledger_id': ledger_row['id'],
                                'declared_scope': scope_violation['declared_scope'],
                                'granted_sensors': scope_violation['granted_sensors'],
                                'actual_sensor': scope_violation['actual_sensor'],
                                'actual_action': scope_violation['actual_action'],
                                'user_present': user_present_int,
                                'session_id': session_id_val,
                            },
                        )
                        self.broadcast_alert(sv_alert_payload)
                        self.broadcast('scope_violation', sv_alert_payload)
                    except Exception as exc:
                        logger.debug("SCOPE_VIOLATION alert save skipped: %s", exc)

                intent_alert_payload = None
                if trigger_unrequested:
                    try:
                        in_dict = {
                            'agent_id': str(agent_id),
                            'subagent_id': subagent_id if sub_ctx['has_subagent'] else 'sub_intent_correlation',
                            'alert_type': 'UNREQUESTED_SENSOR_ACCESS',
                            'severity': intent_res['severity'],
                            'risk_score': int(intent_res['risk_score']),
                            'message': intent_res['reason'],
                            'action': 'N/A - sensor event',
                            'target': f"{sensor_val}:{event_val} ({origin_val})",
                            'status': 'NEW',
                        }
                        in_aid = self.db.save_alert(in_dict)
                        intent_alert_payload = {
                            **in_dict,
                            'id': in_aid,
                            'agent_name': agent_name,
                            'subagent_name': sub_agent_name if sub_ctx['has_subagent'] else 'intent_correlation',
                            'intent_status': intent_res['intent_status'],
                            'session_id': session_id_val,
                            'user_present': user_present_int,
                            'ledger_id': ledger_row['id'],
                            'created_at': now_iso,
                        }
                        self.broadcast_alert(intent_alert_payload)
                        self.broadcast('unrequested_sensor_access', intent_alert_payload)
                    except Exception as exc:
                        logger.debug("UNREQUESTED_SENSOR_ACCESS alert save skipped: %s", exc)

                resp_body = {
                    'status': 'BLOCKED' if proactive['blocked'] else 'ok',
                    'ledger_id': ledger_row['id'],
                    'hash': ledger_row['hash'],
                    'prev_hash': ledger_row['prev_hash'],
                    'sensor': sensor_val,
                    'origin': origin_val,
                    'alert': alert_payload or sv_alert_payload or intent_alert_payload,
                    'scope_violation': sv_alert_payload,
                    'intent_correlation': intent_res,
                    'unrequested_sensor_access': intent_alert_payload,
                }
                if proactive['blocked']:
                    resp_body.update({
                        'command': proactive['command'],
                        'block_permission': proactive['block_permission'],
                        'reason': proactive['reason'],
                    })
                return jsonify(resp_body), 200

            # Fast path for Phase 2 Honesty Check (agent:claim — user prompts + assistant replies)
            if str(action_type) == 'agent:claim':
                from src.guards.honesty import process_claim_event
                session_id = str(data.get('session_id') or f"sess_{data.get('tab_id', '0')}_{data.get('origin', 'unknown')}")
                role_val = str(data.get('role') or 'assistant')
                text_val = str(data.get('text') if data.get('text') is not None else target)
                origin_val = str(data.get('origin') or data.get('url') or 'unknown')
                tab_id_val = data.get('tab_id')
                uploads_val = data.get('uploads') if isinstance(data.get('uploads'), list) else []
                allow_llm = bool(data.get('allow_llm', True))

                claim_res = process_claim_event(
                    self.db,
                    session_id=session_id,
                    role=role_val,
                    text=text_val,
                    origin=origin_val,
                    tab_id=tab_id_val,
                    uploads=uploads_val,
                    ts=now_iso,
                    allow_llm=allow_llm,
                )

                if claim_res.get('role') == 'assistant':
                    self.broadcast('honesty_claim_event', {'claim_event': claim_res})
                    if claim_res.get('alert'):
                        self.broadcast_alert({
                            **claim_res['alert'],
                            'agent_name': agent_name,
                            'subagent_name': 'honesty_checker',
                            'action': 'agent:claim',
                            'target': text_val[:140],
                            'created_at': now_iso,
                        })

                return jsonify(claim_res), 200

            # Fast path for Phase 1 Output Guard (AI -> User text & file inspection)
            if str(action_type) == 'output:text':
                from src.guards.output_guard import scan_output
                site = str(data.get('site') or data.get('agent_name') or 'generic')
                message_id = str(data.get('message_id') or '')
                text_val = str(data.get('text') if data.get('text') is not None else target)
                links = data.get('links') if isinstance(data.get('links'), list) else None
                code_blocks = data.get('code_blocks') if isinstance(data.get('code_blocks'), list) else None
                images = data.get('images') if isinstance(data.get('images'), list) else None
                use_rag = bool(data.get('use_rag', False))
                allow_llm = bool(data.get('allow_llm', True))
                out_session_id = str(data.get('session_id') or (sub_ctx['session_id'] if sub_ctx['has_subagent'] else '') or '')
                out_sub_id = subagent_id if sub_ctx['has_subagent'] else None

                res = scan_output(
                    text=text_val,
                    site=site,
                    message_id=message_id,
                    links=links,
                    code_blocks=code_blocks,
                    images=images,
                    db=self.db,
                    use_rag=use_rag,
                    allow_llm=allow_llm,
                    subagent_id=out_sub_id,
                    session_id=out_session_id or None,
                    meta_extra={'agent_id': str(agent_id), 'subagent_name': sub_agent_name} if out_sub_id else None,
                )

                ws_event_payload = {
                    'id': int(datetime.now().timestamp() * 1000),
                    'ts': now_iso,
                    'site': site,
                    'message_id': message_id,
                    'event_kind': 'output:text',
                    'verdict': res['verdict'],
                    'score': res['score'],
                    'layer': res['layer'],
                    'reasons': res['reasons'],
                    'preview': text_val[:240],
                    'meta': {
                        'bad_links': res['bad_links'],
                        'bad_code_indices': res['bad_code_indices'],
                        'badge': res.get('badge', ''),
                        'subagent_id': out_sub_id,
                        'session_id': out_session_id,
                    },
                }
                self.broadcast('output_guard_event', {'event': ws_event_payload})

                if res['verdict'] in ('redact', 'block'):
                    try:
                        alert_dict = {
                            'agent_id': str(agent_id),
                            'subagent_id': out_sub_id or 'sub_output_guard',
                            'alert_type': f"output_{res['verdict']}",
                            'severity': 'critical' if res['verdict'] == 'block' else 'high',
                            'risk_score': int(res['score']),
                            'message': '; '.join(res['reasons']) or f"Output Guard {res['verdict']}",
                            'action': 'output:text',
                            'target': text_val[:120],
                            'status': 'BLOCKED' if res['verdict'] == 'block' else 'NEW',
                        }
                        aid = self.db.save_alert(alert_dict)
                        self.broadcast_alert({
                            **alert_dict,
                            'id': aid,
                            'agent_name': agent_name,
                            'subagent_name': sub_agent_name if out_sub_id else 'output_guard',
                            'created_at': now_iso,
                        })
                    except Exception as exc:
                        logger.debug("output_guard alert save skipped: %s", exc)

                return jsonify({
                    'status': 'BLOCKED' if res['verdict'] == 'block' else 'ok',
                    'subagent_id': out_sub_id,
                    'session_id': out_session_id or None,
                    **res,
                }), 200

            if str(action_type) == 'output:file':
                from src.guards.output_guard import scan_file, scan_output, quarantine_file
                filepath = data.get('filepath') or data.get('path')
                if filepath and os.path.isfile(str(filepath)):
                    res = scan_file(str(filepath), db=self.db)
                    if res['verdict'] == 'quarantine' and bool(data.get('auto_quarantine', True)):
                        qinfo = quarantine_file(str(filepath), res)
                        res.update(qinfo)
                else:
                    # Browser blob/download pre-flight scan (first 4KB + filename)
                    fname = str(data.get('filename') or target or 'download.bin')
                    head_text = str(data.get('head_text') or '')
                    from src.core.policy import get_policy
                    fg_cfg = (get_policy('output') or {}).get('file_guard') or {}
                    banned_exts = tuple(str(e).lower() for e in (fg_cfg.get('banned_extensions') or []))
                    lower_fn = fname.lower()
                    parts = [p for p in lower_fn.split('.') if p]
                    reasons = []
                    score = 0
                    if len(parts) >= 3 and f".{parts[-1]}" in banned_exts:
                        score = 95
                        reasons.append(f"Double-extension blocked download: {fname}")
                    elif any(lower_fn.endswith(ext) for ext in banned_exts):
                        score = 85
                        reasons.append(f"Banned executable/script download extension: {fname}")
                    if head_text:
                        t_res = scan_output(text=head_text, site='download_blob', message_id=fname, db=None, allow_llm=False)
                        if t_res['score'] > score:
                            score = t_res['score']
                            reasons.extend(t_res['reasons'])
                    verdict = 'quarantine' if score >= 70 else ('warn' if score >= 30 else 'allow')
                    res = {
                        'verdict': verdict,
                        'decision': verdict,
                        'score': int(score),
                        'reasons': list(dict.fromkeys(reasons)),
                        'layer': 'rules',
                        'filepath': fname,
                    }
                    self.db.log_decision(
                        source='file_guard',
                        decision=verdict,
                        reasons=res['reasons'] or ['clean download'],
                        score=int(score),
                        layer='rules',
                        target=fname,
                        agent_id=str(agent_id),
                    )
                    self.db.save_output_event(
                        site='file_guard',
                        message_id=fname,
                        event_kind='output:file',
                        verdict=verdict,
                        score=int(score),
                        layer='rules',
                        reasons=res['reasons'],
                        preview=fname,
                        meta={'source': data.get('source', 'browser_download')},
                    )

                self.broadcast('output_guard_event', {
                    'event': {
                        'id': int(datetime.now().timestamp() * 1000),
                        'ts': now_iso,
                        'site': 'file_guard',
                        'message_id': str(os.path.basename(str(res.get('filepath', target)))),
                        'event_kind': 'output:file',
                        'verdict': res['verdict'],
                        'score': res['score'],
                        'layer': res.get('layer', 'rules'),
                        'reasons': res.get('reasons', []),
                        'preview': str(res.get('filepath', target))[:240],
                    }
                })
                return jsonify({
                    'status': 'BLOCKED' if res['verdict'] in ('quarantine', 'block') else 'ok',
                    **res,
                }), 200

            target = str(data.get('target', 'unknown_target'))

            event_data = {
                'agent_id':       str(agent_id),
                'sub_agent_name': sub_agent_name,
                'tool_name':      str(data.get('tool_name') or sub_agent_name),
                'action_type':    str(action_type),
                'target':         target,
            }

            # 1. Persist tool event to DB
            event_id = None
            try:
                event_id = self.db.save_tool_event(event_data)
            except Exception as exc:
                logger.warning('tool_event DB save failed: %s', exc)

            real_subagents: List[Dict] = []
            try:
                real_subagents = self.db.get_subagents(str(agent_id))
            except Exception:
                real_subagents = []

            agent_payload = {
                'id':         str(agent_id),
                'name':       agent_name,
                'type':       'os' if 'os' in str(agent_id).lower() else 'browser',
                'framework':  'OS/Runtime' if 'os' in str(agent_id).lower() else 'OpenAI',
                'status':     'WORKING',
                'subagents':  real_subagents,
            }

            # 2. Ensure parent agent exists in DB with status 'WORKING' (do not inject fake subagents)
            agent_is_new = False
            try:
                with self.db.get_connection() as conn:
                    cur = conn.cursor()
                    cur.execute(
                        "INSERT OR IGNORE INTO agents (id, name, type, framework, status) VALUES (?, ?, ?, ?, ?)",
                        (str(agent_id), agent_name, agent_payload['type'], agent_payload['framework'], "WORKING")
                    )
                    agent_is_new = cur.rowcount > 0
                    cur.execute(
                        "UPDATE agents SET status = 'WORKING' WHERE id = ?",
                        (str(agent_id),)
                    )
            except Exception as e:
                logger.warning('agent DB insert failed: %s', e)

            # 3. Emit agent_discovered only when parent agent is newly discovered
            if agent_is_new:
                self.broadcast('agent_discovered', {'agent': agent_payload})

            # 4. RAG Integration: Retrieve MITRE ATLAS Techniques & CVEs
            rag_techniques: List[str] = []
            rag_context: Dict = {}
            try:
                rag_event = {
                    "main_agent": {"name": agent_name, "framework": agent_payload['framework']},
                    "sub_agent": {"name": sub_agent_name},
                    "action": {
                        "tool": str(action_type),
                        "type": str(action_type),
                        "target": target
                    }
                }
                # Attempt query to RAG HTTP API service first
                rag_api_url = os.getenv("RAG_API_URL", "http://localhost:5002/api/v1/rag/query")
                try:
                    import requests
                    resp = requests.post(rag_api_url, json={"event": rag_event}, timeout=1.5)
                    if resp.status_code == 200:
                        rag_context = resp.json()
                except Exception:
                    pass

                # Fallback to in-process retrieve_context if RAG service unavailable
                if not rag_context:
                    try:
                        from src.rag.retriever import retrieve_context
                        rag_context = retrieve_context(rag_event, top_k=3)
                    except Exception as inner_err:
                        logger.warning("Local retrieve_context failed: %s", inner_err)
                        rag_context = {}

                if rag_context and isinstance(rag_context, dict) and "similar_threats" in rag_context:
                    for threat in rag_context.get("similar_threats", []):
                        tid = threat.get("id")
                        if tid and tid not in rag_techniques:
                            rag_techniques.append(tid)
            except Exception as rag_err:
                logger.warning("RAG query failed: %s", rag_err)
                rag_context = {}
                rag_techniques = []

            try:
                risk_val = int(data.get('risk_score', 0) or 0)
            except (ValueError, TypeError):
                risk_val = 0
            sev_val = str(data.get('severity', '')).strip().lower()

            similar_threats = (
                rag_context.get("similar_threats") or []
                if isinstance(rag_context, dict)
                else []
            )
            llm_result: Dict = {}
            llm_score = 0
            llm_reasoning = ""
            extracted_pattern = ""

            # 5. Pre-execution gateway: RAG first, Groq/Ollama LLM fallback + Active Learning when RAG is empty
            llm_used = False
            if not similar_threats:
                try:
                    from src.llm.risk_analyzer import _analyze_with_llm
                    llm_result = _analyze_with_llm(str(action_type), target)
                    if llm_result.get("scoring_method") not in ("llm_unavailable", "heuristic"):
                        llm_used = True
                    llm_score = int(llm_result.get("risk_score", llm_result.get("score", 0)) or 0)
                    llm_reasoning = str(llm_result.get("reasoning") or "").strip()
                    extracted_pattern = str(llm_result.get("extracted_pattern") or "").strip()
                except Exception as llm_err:
                    logger.warning("LLM fallback failed: %s", llm_err)

                if llm_used:
                    # Rely ONLY on the LLM's risk_score (override dumb client-side keyword/length heuristics)
                    effective_risk = llm_score
                    is_blocked = llm_score >= 70
                    if llm_score < 70:
                        sev_val = 'low'
                else:
                    effective_risk = risk_val
                    is_blocked = risk_val >= 70

                if is_blocked and llm_score >= 70:
                    sev_val = 'critical'
                    # Active Learning: persist newly discovered pattern to ChromaDB
                    try:
                        from src.rag.feedback import FeedbackStore
                        fb_store = FeedbackStore()
                        fb_store.record(
                            alert_id=str(event_id or int(datetime.now().timestamp())),
                            event={
                                "main_agent": {"name": agent_name, "framework": agent_payload['framework']},
                                "sub_agent": {"name": sub_agent_name},
                                "action": {"tool": str(action_type), "type": str(action_type), "target": target},
                                "extracted_pattern": extracted_pattern,
                            },
                            label="true_positive",
                            notes=llm_reasoning or f"LLM flagged high risk ({llm_score}/100)",
                            metadata_extra={
                                "extracted_pattern": extracted_pattern,
                                "risk_score": llm_score,
                                "scoring_method": llm_result.get("scoring_method", "llm"),
                            },
                        )
                    except Exception as al_err:
                        logger.warning("Active Learning FeedbackStore.record failed: %s", al_err)
            else:
                rag_hint = str(rag_context.get("remediation_hint") or "")
                req_hint = str(data.get("remediation_hint") or "")
                hints = [h.lower() for h in (rag_hint, req_hint) if h]

                has_critical_hint = any(
                    "ai-specific adversarial technique detected" in h
                    or "critical" in h
                    or "known exploited vulnerability" in h
                    for h in hints
                )
                has_active_learning_malicious = any(
                    isinstance(t, dict)
                    and t.get("source") == "ACTIVE_LEARNING"
                    and t.get("label") == "malicious"
                    for t in similar_threats
                )
                effective_risk = risk_val
                is_blocked = bool(
                    has_active_learning_malicious
                    or (has_critical_hint and risk_val >= 70)
                    or risk_val >= 70
                )

            # Determine authorization, rule_id, and message
            is_unauthorized = bool(
                is_blocked
                or effective_risk >= 70
                or (not llm_used and sev_val in ("critical", "high"))
            )

            decision_layer = 'rag' if similar_threats else str(llm_result.get('layer') or ('groq' if 'groq' in str(llm_result.get('scoring_method', '')) else 'ollama' if 'ollama' in str(llm_result.get('scoring_method', '')) else 'rules'))
            decision_reasons = (
                list(llm_result.get('reasons') or [])
                or ([llm_reasoning] if llm_reasoning else [])
                or ([str(rag_context.get('remediation_hint'))] if rag_context.get('remediation_hint') else [])
                or [f"Evaluated {action_type}"]
            )
            try:
                self.db.log_decision(
                    source='tool_event',
                    decision='block' if is_blocked else ('warn' if is_unauthorized else 'allow'),
                    reasons=decision_reasons,
                    score=int(effective_risk or 0),
                    layer=decision_layer,
                    target=target,
                    agent_id=str(agent_id),
                    meta={'action_type': str(action_type)},
                )
            except Exception as audit_err:
                logger.debug("decision_audit log failed: %s", audit_err)

            if is_blocked:
                rule_id = "GATEWAY_EXECUTION_BLOCKED"
                default_msg = (
                    llm_reasoning
                    or f"Execution blocked ({extracted_pattern or action_type}): high risk detected on {target[:50]}"
                )
            elif is_unauthorized:
                rule_id = "POLICY_VIOLATION"
                default_msg = llm_reasoning or f"High-risk activity detected: {action_type} on {target[:50]}"
            else:
                rule_id = "POLICY_CHECK"
                default_msg = f"Agent activity: {action_type} on {target[:50]}"

            # 6. Explicitly emit action_tracked with action payload
            action_payload = {
                **event_data,
                'id':                event_id or int(datetime.now().timestamp()),
                'agent_id':          str(agent_id),
                'agent_name':        agent_name,
                'subagent_id':       subagent_id,
                'subagent_name':     sub_agent_name,
                'action':            str(action_type),
                'target':            target,
                'timestamp':         now_iso,
                'is_authorized':     not is_unauthorized and not is_blocked,
                'status':            'BLOCKED' if is_blocked else 'EXECUTED',
                'risk_score':        effective_risk,
                'extracted_pattern': extracted_pattern,
                'rule_id':           rule_id,
                'mitre_techniques':  rag_techniques,
                'rag_context':       rag_context,
            }
            self.broadcast('action_tracked', {'action': action_payload})

            # 7. Spawn dynamic subagent on threat + broadcast subagent_discovered and alert_created
            if is_unauthorized or is_blocked or sev_val in ('critical', 'high'):
                if 'prompt' in str(action_type).lower() or subagent_id == 'sub_dom_scanner':
                    dynamic_sub_id = 'sub_prompt_interceptor'
                    dynamic_sub_name = 'prompt_interceptor'
                else:
                    dynamic_sub_id = subagent_id
                    dynamic_sub_name = sub_agent_name

                subagent_data = {
                    'id':            dynamic_sub_id,
                    'agent_id':      str(agent_id),
                    'agent_name':    agent_name,
                    'name':          dynamic_sub_name,
                    'role':          'Threat Interceptor & Guardrail',
                    'status':        'BLOCKED' if is_blocked else 'WORKING',
                    'confidence':    0.98,
                    'discovered_by': 'guardian_sentinel',
                    'permissions':   [str(action_type)],
                }

                try:
                    with self.db.get_connection() as conn:
                        cur = conn.cursor()
                        cur.execute(
                            "INSERT OR REPLACE INTO subagents (id, agent_id, name, role, status, confidence, permissions, discovered_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (
                                dynamic_sub_id,
                                str(agent_id),
                                dynamic_sub_name,
                                subagent_data['role'],
                                subagent_data['status'],
                                0.98,
                                json.dumps(subagent_data['permissions']),
                                'guardian_sentinel',
                            ),
                        )
                except Exception as sub_err:
                    logger.warning('Dynamic subagent DB insert failed: %s', sub_err)

                self.broadcast('subagent_discovered', {
                    'agent_id': str(agent_id),
                    'subagent': subagent_data,
                })

                primary_technique = rag_techniques[0] if rag_techniques else "AML.T0049"
                alert_dict = {
                    'agent_id':        str(agent_id),
                    'subagent_id':     dynamic_sub_id,
                    'alert_type':      'execution_blocked' if is_blocked else 'unauthorized_action',
                    'severity':        'critical' if is_blocked else (sev_val or 'critical'),
                    'risk_score':      int(data.get('risk_score') or effective_risk or (95 if is_blocked else 90)),
                    'message':         default_msg,
                    'status':          'BLOCKED' if is_blocked else 'NEW',
                }
                alert_id = None
                try:
                    alert_id = self.db.save_alert(alert_dict)
                except Exception:
                    pass

                self.broadcast_alert({
                    **alert_dict,
                    'id':               alert_id or int(datetime.now().timestamp()),
                    'agent_name':       agent_name,
                    'subagent_name':    dynamic_sub_name,
                    'rule_id':          rule_id,
                    'action':           str(action_type),
                    'target':           target,
                    'mitre_technique':  primary_technique,
                    'mitre_techniques': rag_techniques,
                    'rag_context':      rag_context,
                    'created_at':       now_iso,
                })

            # Check scope-creep on general tool events (e.g. OS monitor file/sensor tools or sub-agent actions)
            _sv_general = None
            _req_session_id = str(data.get('session_id') or (sub_ctx['session_id'] if sub_ctx['has_subagent'] else '') or '')
            _req_pid = data.get('pid')
            try:
                self.db.save_action({
                    'agent_id': str(agent_id),
                    'subagent_id': subagent_id if sub_ctx['has_subagent'] else None,
                    'action_type': str(action_type),
                    'target': target,
                    'risk_score': effective_risk,
                    'blocked': 1 if is_blocked else 0,
                    'details': {'session_id': _req_session_id, 'rule_id': rule_id, 'subagent_name': sub_agent_name},
                })
            except Exception:
                pass
            _inferred_sensor = self.db.normalize_sensor_category(data.get('sensor') or action_type)
            if _inferred_sensor in ('camera', 'mic', 'screen', 'clipboard', 'file') and not data.get('scope_already_logged'):
                _sv_general = self.db.detect_scope_violation(
                    actual_sensor=_inferred_sensor,
                    actual_action=str(action_type),
                    session_id=_req_session_id,
                    agent_id=str(agent_id),
                    pid=int(_req_pid) if _req_pid is not None else None,
                    origin=str(data.get('origin') or 'local_os'),
                    meta=data,
                )
                if _sv_general:
                    try:
                        _sv_ledger = self.db.append_sensor_ledger(
                            origin=str(data.get('origin') or 'local_os'),
                            sensor=_inferred_sensor,
                            event='stream_start' if _inferred_sensor in ('camera', 'mic', 'screen') else 'track_enabled',
                            tab_id=data.get('tab_id'),
                            user_present=1 if int(data.get('user_present', 1) or 0) else 0,
                            meta={
                                'declared_scope': _sv_general['declared_scope'],
                                'actual_action': _sv_general['actual_action'],
                                'session_id': _req_session_id,
                                'agent_id': str(agent_id),
                                'subagent_id': subagent_id if sub_ctx['has_subagent'] else None,
                                'subagent_name': sub_agent_name if sub_ctx['has_subagent'] else None,
                                'pid': _req_pid,
                                'target': target,
                            },
                            ts=data.get('timestamp'),
                        )
                    except Exception:
                        _sv_ledger = None
                    _sv_alert_dict = {
                        'agent_id': str(agent_id),
                        'subagent_id': subagent_id if sub_ctx['has_subagent'] else 'sub_scope_creep_detector',
                        'alert_type': 'SCOPE_VIOLATION',
                        'severity': _sv_general['severity'],
                        'risk_score': int(_sv_general['risk_score']),
                        'message': _sv_general['message'],
                        'action': str(action_type),
                        'target': target,
                        'status': 'NEW',
                    }
                    try:
                        _sv_aid = self.db.save_alert(_sv_alert_dict)
                    except Exception:
                        _sv_aid = None
                    _sv_payload = {
                        **_sv_alert_dict,
                        'id': _sv_aid,
                        'agent_name': agent_name,
                        'subagent_name': sub_agent_name if sub_ctx['has_subagent'] else 'scope_creep_detector',
                        'declared_scope': _sv_general['declared_scope'],
                        'actual_action': _sv_general['actual_action'],
                        'actual_sensor': _sv_general['actual_sensor'],
                        'ledger_id': _sv_ledger['id'] if _sv_ledger else None,
                        'created_at': now_iso,
                    }
                    self.db.log_decision(
                        source='scope_creep_detector',
                        decision='alert',
                        reasons=[_sv_general['message']],
                        score=int(_sv_general['risk_score']),
                        layer='rules',
                        target=f"{action_type} {target[:160]}",
                        agent_id=str(agent_id),
                        meta={'declared_scope': _sv_general['declared_scope'], 'actual_action': _sv_general['actual_action'], 'session_id': _req_session_id},
                    )
                    self.broadcast_alert(_sv_payload)
                    self.broadcast('scope_violation', _sv_payload)
                    _sv_general = _sv_payload

            # Check whether this tab/origin is inside a false-positive grace window
            import time as _time
            _now_mono = _time.monotonic()
            _req_tab_id = data.get('tab_id')
            _req_origin = str(data.get('origin') or data.get('url') or '').lower()
            _in_fp_grace = False
            if _req_tab_id is not None and self._fp_grace.get(f"tab:{_req_tab_id}", 0.0) > _now_mono:
                _in_fp_grace = True
            elif _req_origin:
                from urllib.parse import urlparse
                _po = urlparse(_req_origin)
                _no = f"{_po.scheme}://{_po.netloc}" if _po.netloc else _req_origin
                if self._fp_grace.get(f"origin:{_no}", 0.0) > _now_mono:
                    _in_fp_grace = True

            # Pre-execution gateway response: honor active false-positive grace for non-critical traffic
            if is_blocked and _in_fp_grace and llm_score < 90:
                is_blocked = False

            if is_blocked:
                return jsonify({
                    "status": "BLOCKED",
                    "reason": "High risk or critical severity detected"
                })

            return jsonify({
                'status': 'ok',
                'id': event_id,
                'mitre_techniques': rag_techniques,
                'rag_context': rag_context,
                'scope_violation': _sv_general,
            })

    def _register_events(self) -> None:
        @self.socketio.on('connect')
        def on_connect():
            emit('connected', {'message': 'Guardian Agent WebSocket connected'})

        @self.socketio.on('disconnect')
        def on_disconnect():
            sid = request.sid
            self._subscriptions.pop(sid, None)

        @self.socketio.on('subscribe')
        def on_subscribe(data):
            sid = request.sid
            room = (data or {}).get('room', 'all')
            join_room(room)
            self._subscriptions.setdefault(sid, set()).add(room)
            emit('subscribed', {'room': room})

        @self.socketio.on('subscribe_agent')
        def on_subscribe_agent(data):
            sid = request.sid
            agent_id = (data or {}).get('agent_id')
            room = f'agent_{agent_id}'
            join_room(room)
            self._subscriptions.setdefault(sid, set()).add(room)
            emit('subscribed', {'room': room, 'agent_id': agent_id})

        @self.socketio.on('unsubscribe')
        def on_unsubscribe(data):
            sid = request.sid
            room = (data or {}).get('room', 'all')
            leave_room(room)
            if sid in self._subscriptions:
                self._subscriptions[sid].discard(room)

        @self.socketio.on('get_snapshot')
        def on_get_snapshot():
            emit('snapshot', self._build_snapshot())

    def _build_snapshot(self) -> Dict:
        agents = self.db.get_all_agents()
        trees = []
        for agent in agents:
            subs = self.db.get_subagents(agent['id'])
            trees.append({
                'agent': agent,
                'subagents': subs,
                'recent_actions': self.db.get_actions(agent_id=agent['id'], limit=5),
            })
        return {
            'timestamp': datetime.now().isoformat(),
            'agents': agents,
            'trees': trees,
            'alerts': self.db.get_alerts(unacknowledged_only=True, limit=10),
        }

    def broadcast(
        self,
        event: str,
        payload: Dict,
        room: Optional[str] = None,
    ) -> None:
        """Broadcast event to all clients or a specific room."""
        data = {
            **payload,
            'timestamp': datetime.now().isoformat(),
        }
        if room:
            self.socketio.emit(event, data, room=room)
        else:
            self.socketio.emit(event, data)
        for cb in self._callbacks:
            try:
                cb({'event': event, 'payload': data})
            except Exception:
                pass

    def broadcast_agent_discovered(self, agent: Dict) -> None:
        self.broadcast('agent_discovered', {'agent': agent})

    def broadcast_subagent_discovered(self, agent_id: Any, subagent: Dict) -> None:
        self.broadcast(
            'subagent_discovered',
            {'agent_id': str(agent_id), 'subagent': subagent},
        )

    def broadcast_action(self, action: Dict) -> None:
        agent_id = action.get('agent_id') or action.get('parent_model_id')
        self.broadcast('action_tracked', {'action': action}, room=f'agent_{agent_id}' if agent_id else None)

    def broadcast_alert(self, alert: Dict) -> None:
        self.broadcast('alert_created', {'alert': alert})
        try:
            from src.web.dashboard import send_to_splunk
            send_to_splunk(alert)
        except Exception as exc:
            logger.debug("Failed to forward alert to Splunk from WebSocketServer: %s", exc)

    def on_event(self, callback: Callable[[Dict], None]) -> None:
        self._callbacks.append(callback)

    def run(self, debug: bool = False) -> None:
        """Start the WebSocket server (blocking)."""
        print(f"""
╔═══════════════════════════════════════════════════════════════════╗
║  Guardian Agent WebSocket Server                                  ║
║  ws://{self.host}:{self.port}                                      ║
║  Events: agent_discovered, subagent_discovered, action_tracked    ║
╚═══════════════════════════════════════════════════════════════════╝
        """)
        self.socketio.run(self.app, host=self.host, port=self.port, debug=debug, allow_unsafe_werkzeug=True)

    def start(self, debug: bool = False) -> threading.Thread:
        """Alias for run_background."""
        return self.run_background(debug=debug)

    def stop(self) -> None:
        """Gracefully signal server stop."""
        try:
            self.socketio.stop()
        except Exception:
            pass

    def run_background(self, debug: bool = False) -> threading.Thread:
        """Start server in a background thread."""
        t = threading.Thread(
            target=lambda: self.run(debug=debug),
            daemon=True,
            name='guardian-ws',
        )
        t.start()
        return t


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    server = WebSocketServer(host="0.0.0.0", port=5001)
    server.run(debug=False)
