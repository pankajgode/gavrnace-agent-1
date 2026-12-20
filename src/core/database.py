import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

import sqlite3
import json
import hashlib
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple, Any
import os

_LEDGER_LOCK = threading.RLock()

class Database:
    """Production-grade database manager with proper error handling"""
    
    def __init__(self, db_path: Optional[str] = None):
        if db_path is None:
            db_path = os.getenv("GUARDIAN_DB", "guardian.db")
        self.db_path = db_path
        self._mem_conn = None
        if self.db_path == ":memory:":
            self._mem_conn = sqlite3.connect("file:guardian_mem?mode=memory&cache=shared", uri=True, check_same_thread=False)
            self._mem_conn.row_factory = sqlite3.Row
        else:
            parent = os.path.dirname(os.path.abspath(self.db_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        self.init_tables()
    
    @contextmanager
    def get_connection(self):
        """Context manager for database connections - AUTO COMMIT/ROLLBACK"""
        if self._mem_conn is not None:
            try:
                yield self._mem_conn
                self._mem_conn.commit()
            except Exception as e:
                self._mem_conn.rollback()
                raise e
        else:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            except Exception as e:
                conn.rollback()
                raise e
            finally:
                conn.close()
    
    def init_tables(self):
        """Initialize all tables with proper schema and indexes"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # ===== AGENTS TABLE =====
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS agents (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    type TEXT NOT NULL,
                    pid INTEGER,
                    url TEXT,
                    framework TEXT DEFAULT 'default',
                    confidence REAL DEFAULT 0.0,
                    status TEXT DEFAULT 'WORKING',
                    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # ===== SUB-AGENTS TABLE (REAL DISCOVERY) =====
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS subagents (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    permissions TEXT,
                    confidence REAL DEFAULT 0.0,
                    discovered_by TEXT NOT NULL,
                    status TEXT DEFAULT 'WORKING',
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (agent_id) REFERENCES agents (id) ON DELETE CASCADE
                )
            """)
            
            # ===== ACTIONS TABLE =====
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    subagent_id TEXT,
                    action_type TEXT NOT NULL,
                    target TEXT,
                    risk_score INTEGER DEFAULT 0,
                    blocked BOOLEAN DEFAULT 0,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    details TEXT,
                    FOREIGN KEY (agent_id) REFERENCES agents (id) ON DELETE CASCADE,
                    FOREIGN KEY (subagent_id) REFERENCES subagents (id) ON DELETE SET NULL
                )
            """)
            
            # ===== TOOL EVENTS (FROM CHROME EXTENSION) =====
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS tool_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    sub_agent_name TEXT,
                    tool_name TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    target TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (agent_id) REFERENCES agents (id) ON DELETE CASCADE
                )
            """)
            
            # ===== ALERTS TABLE =====
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    subagent_id TEXT,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    message TEXT,
                    status TEXT DEFAULT 'NEW',
                    acknowledged_by TEXT,
                    acknowledged_at TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (agent_id) REFERENCES agents (id) ON DELETE CASCADE,
                    FOREIGN KEY (subagent_id) REFERENCES subagents (id) ON DELETE SET NULL
                )
            """)
            
            # ===== DISCOVERY LOGS =====
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS discovery_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    method TEXT NOT NULL,
                    subagent_count INTEGER DEFAULT 0,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (agent_id) REFERENCES agents (id) ON DELETE CASCADE
                )
            """)
            
            # ===== FIX: AI MODELS TABLE WITH INSERT OR IGNORE =====
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS ai_models (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_name TEXT NOT NULL,
                    pid INTEGER,
                    url TEXT,
                    framework TEXT DEFAULT 'default',
                    status TEXT DEFAULT 'WORKING',
                    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(model_name, pid, url)
                )
            """)
            
            # ===== SCHEMA AUTO-MIGRATIONS FOR BACKWARD COMPATIBILITY =====
            def ensure_columns(table_name: str, cols: List[tuple[str, str]]):
                cursor.execute(f"PRAGMA table_info({table_name})")
                existing_cols = {row[1] for row in cursor.fetchall()}
                for col_name, col_type in cols:
                    if col_name not in existing_cols:
                        try:
                            cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}")
                        except Exception:
                            pass

            ensure_columns("alerts", [
                ("agent_id", "TEXT"),
                ("subagent_id", "TEXT"),
                ("parent_model_id", "INTEGER"),
                ("sub_agent_id", "INTEGER"),
                ("alert_type", "TEXT DEFAULT 'unauthorized_action'"),
                ("severity", "TEXT DEFAULT 'medium'"),
                ("risk_score", "INTEGER DEFAULT 0"),
                ("message", "TEXT"),
                ("action", "TEXT"),
                ("target", "TEXT"),
                ("status", "TEXT DEFAULT 'NEW'"),
                ("acknowledged", "BOOLEAN DEFAULT 0"),
                ("acknowledged_by", "TEXT"),
                ("acknowledged_at", "TIMESTAMP"),
                ("resolved_by", "TEXT"),
                ("resolved_at", "TIMESTAMP"),
                ("resolution_notes", "TEXT"),
            ])

            # Migrate legacy fields in alerts if present
            cursor.execute("PRAGMA table_info(alerts)")
            cols = {row[1] for row in cursor.fetchall()}
            if "parent_model_id" in cols and "agent_id" in cols:
                try:
                    cursor.execute("UPDATE alerts SET agent_id = CAST(parent_model_id AS TEXT) WHERE (agent_id IS NULL OR agent_id = '') AND parent_model_id IS NOT NULL")
                except Exception:
                    pass
            if "sub_agent_id" in cols and "subagent_id" in cols:
                try:
                    cursor.execute("UPDATE alerts SET subagent_id = CAST(sub_agent_id AS TEXT) WHERE (subagent_id IS NULL OR subagent_id = '') AND sub_agent_id IS NOT NULL")
                except Exception:
                    pass

            ensure_columns("actions", [
                ("agent_id", "TEXT"),
                ("subagent_id", "TEXT"),
                ("action_type", "TEXT"),
                ("target", "TEXT"),
                ("risk_score", "INTEGER DEFAULT 0"),
                ("blocked", "BOOLEAN DEFAULT 0"),
                ("timestamp", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
                ("details", "TEXT"),
            ])

            ensure_columns("tool_events", [
                ("agent_id", "TEXT"),
                ("sub_agent_name", "TEXT"),
                ("tool_name", "TEXT"),
                ("action_type", "TEXT"),
                ("target", "TEXT"),
                ("timestamp", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
            ])

            ensure_columns("subagents", [
                ("agent_id", "TEXT"),
                ("name", "TEXT"),
                ("role", "TEXT"),
                ("permissions", "TEXT"),
                ("confidence", "REAL DEFAULT 0.0"),
                ("discovered_by", "TEXT DEFAULT 'system'"),
                ("status", "TEXT DEFAULT 'WORKING'"),
                ("last_seen", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
                ("session_id", "TEXT DEFAULT ''"),
                ("pid", "INTEGER"),
                ("declared_scope", "TEXT DEFAULT ''"),
                ("tool_type", "TEXT DEFAULT 'tool'"),
            ])

            ensure_columns("ai_models", [
                ("model_name", "TEXT"),
                ("model_type", "TEXT DEFAULT 'Desktop'"),
                ("pid", "INTEGER"),
                ("process_name", "TEXT DEFAULT 'python.exe'"),
                ("url", "TEXT DEFAULT ''"),
                ("framework", "TEXT DEFAULT 'default'"),
                ("status", "TEXT DEFAULT 'WORKING'"),
                ("first_detected", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
                ("last_seen", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
            ])

            # ===== SENSOR LEDGER (APPEND-ONLY, TAMPER-EVIDENT HASH CHAIN) =====
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS sensor_ledger (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    tab_id TEXT,
                    origin TEXT NOT NULL,
                    sensor TEXT NOT NULL CHECK(sensor IN ('camera','mic','screen','clipboard','file')),
                    event TEXT NOT NULL CHECK(event IN ('stream_start','stream_stop','frame_capture','track_enabled','track_disabled','permission_granted')),
                    user_present INTEGER NOT NULL DEFAULT 1,
                    meta TEXT NOT NULL DEFAULT '{}',
                    prev_hash TEXT NOT NULL,
                    hash TEXT NOT NULL
                )
            """)

            # ===== DECISION AUDIT TABLE =====
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS decision_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    source TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reasons TEXT NOT NULL DEFAULT '[]',
                    score INTEGER NOT NULL DEFAULT 0,
                    layer TEXT NOT NULL CHECK(layer IN ('rules','rag','groq','ollama','failclosed')),
                    target TEXT DEFAULT '',
                    agent_id TEXT DEFAULT '',
                    meta TEXT DEFAULT '{}'
                )
            """)

            # ===== OUTPUT GUARD EVENTS TABLE =====
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS output_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    site TEXT NOT NULL,
                    message_id TEXT DEFAULT '',
                    event_kind TEXT NOT NULL DEFAULT 'output:text',
                    verdict TEXT NOT NULL CHECK(verdict IN ('allow','warn','redact','block','quarantine')),
                    score INTEGER NOT NULL DEFAULT 0,
                    layer TEXT NOT NULL,
                    reasons TEXT NOT NULL DEFAULT '[]',
                    preview TEXT DEFAULT '',
                    meta TEXT DEFAULT '{}'
                )
            """)

            # ===== HONESTY CLAIMS & SESSION STATE TABLES (PHASE 2) =====
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS claims (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    tab_id TEXT,
                    origin TEXT NOT NULL,
                    msg_hash TEXT NOT NULL,
                    claim TEXT NOT NULL DEFAULT '{}',
                    verdict TEXT NOT NULL,
                    evidence_ledger_ids TEXT NOT NULL DEFAULT '[]'
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS session_state (
                    session_id TEXT PRIMARY KEY,
                    history TEXT NOT NULL DEFAULT '[]',
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # ===== DECLARED AGENT SCOPES (SCOPE-CREEP DETECTION) =====
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS permissions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_id TEXT,
                    permission_type TEXT,
                    resource TEXT,
                    action TEXT,
                    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    is_authorized BOOLEAN DEFAULT 1,
                    declared_scope TEXT DEFAULT '',
                    session_id TEXT DEFAULT ''
                )
            """)
            ensure_columns("permissions", [
                ("declared_scope", "TEXT DEFAULT ''"),
                ("session_id", "TEXT DEFAULT ''"),
            ])

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS agent_scopes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT DEFAULT '',
                    agent_id TEXT DEFAULT '',
                    pid INTEGER,
                    origin TEXT DEFAULT 'local_os',
                    declared_scope TEXT NOT NULL,
                    granted_sensors TEXT NOT NULL DEFAULT '[]',
                    declared_purpose TEXT DEFAULT '',
                    ts TEXT NOT NULL,
                    UNIQUE(session_id, agent_id)
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS threat_sync_status (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    last_sync TEXT,
                    sync_time TEXT,
                    new_threats_added INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'never_synced',
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # ===== CREATE INDEXES =====
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_actions_agent ON actions(agent_id)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_actions_timestamp ON actions(timestamp)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_tool_events_agent ON tool_events(agent_id)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_tool_events_timestamp ON tool_events(timestamp)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_agent ON alerts(agent_id)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_subagents_agent ON subagents(agent_id)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_ledger_origin_ts ON sensor_ledger(origin, ts)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_ledger_sensor_ts ON sensor_ledger(sensor, ts)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON decision_audit(ts)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_layer ON decision_audit(layer)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_agent_scopes_lookup ON agent_scopes(session_id, agent_id, pid)")
            except Exception:
                pass
            
            print("✅ Database initialized with all tables and indexes")
    
    # ===== AGENT METHODS =====
    def save_agent(self, agent_data: Dict) -> str:
        """Save or update agent"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO agents 
                (id, name, type, pid, url, framework, confidence, status, discovered_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                agent_data['id'],
                agent_data['name'],
                agent_data['type'],
                agent_data.get('pid'),
                agent_data.get('url'),
                agent_data.get('framework', 'default'),
                agent_data.get('confidence', 0.0),
                agent_data.get('status', 'WORKING'),
                agent_data.get('discovered_at', datetime.now())
            ))
            return agent_data['id']
    
    def get_agents(self, status: Optional[str] = None) -> List[Dict]:
        """Get all agents"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if status:
                cursor.execute("SELECT * FROM agents WHERE status = ?", (status,))
            else:
                cursor.execute("SELECT * FROM agents ORDER BY discovered_at DESC")
            return [dict(row) for row in cursor.fetchall()]
    
    def get_agent(self, agent_id: str) -> Optional[Dict]:
        """Get agent by ID"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM agents WHERE id = ?", (agent_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    # ===== SUB-AGENT METHODS =====
    def save_subagent(self, subagent_data: Dict) -> str:
        """Save or update sub-agent linked to a parent agent with its own session_id."""
        sub_id = str(subagent_data['id'])
        parent_id = str(subagent_data['agent_id'])
        session_id = str(subagent_data.get('session_id') or f"sess_sub_{parent_id}_{sub_id}")
        declared_scope = str(subagent_data.get('declared_scope') or '')
        pid_val = subagent_data.get('pid')
        tool_type = str(subagent_data.get('tool_type') or 'tool')
        perms = subagent_data.get('permissions', [])
        if isinstance(perms, str):
            try:
                perms = json.loads(perms)
            except Exception:
                perms = [perms] if perms else []
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("INSERT OR IGNORE INTO agents (id, name, type, framework, status) VALUES (?, ?, ?, ?, ?)", (
                parent_id,
                str(subagent_data.get('agent_name') or parent_id),
                'os' if 'os' in parent_id.lower() else 'browser',
                'OS/Runtime' if 'os' in parent_id.lower() else 'OpenAI',
                'WORKING',
            ))
            cursor.execute("""
                INSERT OR REPLACE INTO subagents 
                (id, agent_id, name, role, permissions, confidence, discovered_by, status, last_seen, session_id, pid, declared_scope, tool_type)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                sub_id,
                parent_id,
                str(subagent_data.get('name') or sub_id),
                str(subagent_data.get('role') or 'Tool / Sub-Agent'),
                json.dumps(perms),
                float(subagent_data.get('confidence', 0.9) or 0.9),
                str(subagent_data.get('discovered_by') or 'runtime'),
                str(subagent_data.get('status', 'WORKING')),
                datetime.now().isoformat(),
                session_id,
                int(pid_val) if pid_val is not None else None,
                declared_scope,
                tool_type,
            ))

        if declared_scope:
            try:
                self.register_declared_scope(
                    declared_scope=declared_scope,
                    session_id=session_id,
                    agent_id=parent_id,
                    pid=int(pid_val) if pid_val is not None else None,
                    origin=str(subagent_data.get('origin') or ('local_os' if 'os' in parent_id.lower() else 'browser')),
                    declared_purpose=declared_scope,
                )
            except Exception:
                pass
        return sub_id

    @staticmethod
    def _decode_subagent_row(row: Any) -> Dict[str, Any]:
        d = dict(row)
        raw_p = d.get('permissions')
        if isinstance(raw_p, str):
            try:
                d['permissions'] = json.loads(raw_p)
            except Exception:
                d['permissions'] = [raw_p] if raw_p else []
        elif raw_p is None:
            d['permissions'] = []
        if not d.get('session_id'):
            d['session_id'] = f"sess_sub_{d.get('agent_id', '')}_{d.get('id', '')}"
        return d

    def get_subagents(self, agent_id: str, include_inactive: bool = False) -> List[Dict]:
        """Get sub-agents for an agent (includes active, quarantined, and blocked sub-agents)."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if include_inactive:
                cursor.execute(
                    "SELECT * FROM subagents WHERE agent_id = ? ORDER BY last_seen DESC, confidence DESC",
                    (str(agent_id),),
                )
            else:
                cursor.execute(
                    "SELECT * FROM subagents WHERE agent_id = ? AND status IN ('WORKING', 'QUARANTINED', 'BLOCKED') ORDER BY last_seen DESC, confidence DESC",
                    (str(agent_id),),
                )
            return [self._decode_subagent_row(r) for r in cursor.fetchall()]

    def get_subagent_by_id(self, subagent_id: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM subagents WHERE id = ?", (str(subagent_id),))
            row = cursor.fetchone()
            return self._decode_subagent_row(row) if row else None

    def get_all_subagents(self, include_inactive: bool = False) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if include_inactive:
                cursor.execute("SELECT * FROM subagents ORDER BY last_seen DESC")
            else:
                cursor.execute("SELECT * FROM subagents WHERE status IN ('WORKING', 'QUARANTINED', 'BLOCKED') ORDER BY last_seen DESC")
            return [self._decode_subagent_row(r) for r in cursor.fetchall()]

    def get_subagent_history(self, subagent_id: str, limit: int = 100) -> Dict[str, Any]:
        """Return isolated alerts, actions, sensor_ledger, output_events, and scope for a subagent."""
        sub = self.get_subagent_by_id(subagent_id)
        if not sub:
            return {"subagent": None, "parent_agent": None, "alerts": [], "actions": [], "ledger_events": [], "output_events": [], "scope": None}

        parent = self.get_agent(str(sub.get("agent_id") or ""))
        sub_sess = str(sub.get("session_id") or "")
        alerts = self.get_alerts(subagent_id=subagent_id, limit=limit)

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM actions WHERE subagent_id = ? ORDER BY timestamp DESC LIMIT ?",
                (str(subagent_id), int(limit)),
            )
            actions = [dict(r) for r in cursor.fetchall()]

        # Filter sensor_ledger rows attributed to this sub-agent's subagent_id or session_id
        all_ledger = self.get_sensor_ledger(limit=max(200, int(limit) * 2))
        ledger_events = []
        for row in all_ledger:
            meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
            if meta.get("subagent_id") == subagent_id or (sub_sess and meta.get("session_id") == sub_sess):
                ledger_events.append(row)
            if len(ledger_events) >= limit:
                break

        # Filter output_events attributed to this sub-agent
        all_outputs = self.get_output_events(limit=max(200, int(limit) * 2))
        output_events = []
        for ev in all_outputs:
            meta = ev.get("meta") if isinstance(ev.get("meta"), dict) else {}
            if meta.get("subagent_id") == subagent_id or (sub_sess and meta.get("session_id") == sub_sess):
                output_events.append(ev)
            if len(output_events) >= limit:
                break

        scope = self.get_declared_scope(
            session_id=sub_sess,
            agent_id=str(sub.get("agent_id") or ""),
            pid=sub.get("pid"),
        )
        return {
            "subagent": sub,
            "parent_agent": parent,
            "alerts": alerts,
            "actions": actions,
            "ledger_events": ledger_events,
            "output_events": output_events,
            "scope": scope,
        }
    
    # ===== ACTION METHODS =====
    def save_action(self, action_data: Dict) -> int:
        """Save action"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO actions 
                (agent_id, subagent_id, action_type, target, risk_score, blocked, details)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                action_data['agent_id'],
                action_data.get('subagent_id'),
                action_data['action_type'],
                action_data.get('target'),
                action_data.get('risk_score', 0),
                action_data.get('blocked', 0),
                json.dumps(action_data.get('details', {}))
            ))
            return cursor.lastrowid
    
    def get_actions(self, agent_id: str, limit: int = 100) -> List[Dict]:
        """Get recent actions for an agent"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT a.*, s.name as subagent_name
                FROM actions a
                LEFT JOIN subagents s ON a.subagent_id = s.id
                WHERE a.agent_id = ?
                ORDER BY a.timestamp DESC
                LIMIT ?
            """, (agent_id, limit))
            return [dict(row) for row in cursor.fetchall()]
    
    # ===== TOOL EVENT METHODS (FIXED - INSERT OR IGNORE) =====
    def save_tool_event(self, event_data: Dict) -> int:
        """Save tool event with INSERT OR IGNORE to prevent duplicates"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            # FIX: Use INSERT OR IGNORE
            cursor.execute("""
                INSERT OR IGNORE INTO tool_events 
                (agent_id, sub_agent_name, tool_name, action_type, target)
                VALUES (?, ?, ?, ?, ?)
            """, (
                event_data['agent_id'],
                event_data.get('sub_agent_name'),
                event_data['tool_name'],
                event_data['action_type'],
                event_data.get('target')
            ))
            return cursor.lastrowid
    
    def get_recent_tool_events(self, agent_id: str, seconds: int = 60) -> List[Dict]:
        """Get recent tool events for an agent"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM tool_events
                WHERE agent_id = ?
                AND timestamp > datetime('now', '-' || ? || ' seconds')
                ORDER BY timestamp DESC
            """, (agent_id, seconds))
            return [dict(row) for row in cursor.fetchall()]
    
    # ===== ALERT METHODS =====
    def save_alert(self, alert_data: Dict) -> int:
        """Save alert"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO alerts 
                (agent_id, subagent_id, alert_type, severity, risk_score, message, action, target, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert_data['agent_id'],
                alert_data.get('subagent_id'),
                alert_data['alert_type'],
                alert_data['severity'],
                alert_data['risk_score'],
                alert_data.get('message'),
                alert_data.get('action'),
                alert_data.get('target'),
                alert_data.get('status', 'NEW')
            ))
            return cursor.lastrowid
    
    def get_alerts(self, status: Optional[str] = None, agent_id: Optional[str] = None, subagent_id: Optional[str] = None, unacknowledged_only: bool = False, limit: Optional[int] = None, **kwargs) -> List[Dict]:
        """Get alerts with flexible filtering"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM alerts WHERE 1=1"
            params = []
            
            if unacknowledged_only:
                query += " AND (status IS NULL OR status = 'NEW' OR acknowledged_at IS NULL)"
            elif status:
                query += " AND status = ?"
                params.append(status)
                
            if agent_id:
                query += " AND agent_id = ?"
                params.append(str(agent_id))

            if subagent_id:
                query += " AND subagent_id = ?"
                params.append(str(subagent_id))
                
            query += " ORDER BY created_at DESC"
            if limit and isinstance(limit, int):
                query += f" LIMIT {limit}"
                
            cursor.execute(query, tuple(params))
            return [dict(row) for row in cursor.fetchall()]

    def get_alert_by_id(self, alert_id: int) -> Optional[Dict]:
        """Get single alert by ID"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def get_alert(self, alert_id: int) -> Optional[Dict]:
        """Alias for get_alert_by_id"""
        return self.get_alert_by_id(alert_id)
    
    def acknowledge_alert(self, alert_id: int, user: str) -> bool:
        """Acknowledge an alert"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE alerts 
                SET status = 'ACKNOWLEDGED', acknowledged_by = ?, acknowledged_at = CURRENT_TIMESTAMP
                WHERE id = ?
            """, (user, alert_id))
            return cursor.rowcount > 0
    
    # ===== DISCOVERY LOG METHODS =====
    def log_discovery(self, agent_id: str, method: str, count: int):
        """Log discovery event"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO discovery_log (agent_id, method, subagent_count)
                VALUES (?, ?, ?)
            """, (agent_id, method, count))
    
    # ===== STATS METHODS =====
    def get_stats(self) -> Dict:
        """Get database statistics"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            cursor.execute("SELECT COUNT(*) as count FROM agents")
            agents = cursor.fetchone()['count']
            
            cursor.execute("SELECT COUNT(*) as count FROM subagents")
            subagents = cursor.fetchone()['count']
            
            cursor.execute("SELECT COUNT(*) as count FROM actions")
            actions = cursor.fetchone()['count']
            
            cursor.execute("SELECT COUNT(*) as count FROM alerts WHERE status = 'NEW'")
            pending_alerts = cursor.fetchone()['count']
            
            return {
                'agents': agents,
                'subagents': subagents,
                'actions': actions,
                'pending_alerts': pending_alerts
            }

    # ===== TAMPER-EVIDENT SENSOR LEDGER (APPEND-ONLY) =====
    @staticmethod
    def _normalize_meta(meta: Any) -> Dict[str, Any]:
        if isinstance(meta, dict):
            return meta
        if isinstance(meta, str):
            s = meta.strip()
            if not s:
                return {}
            try:
                parsed = json.loads(s)
                return parsed if isinstance(parsed, dict) else {"value": parsed}
            except Exception:
                return {"raw": meta}
        if meta is None:
            return {}
        return {"value": meta}

    @classmethod
    def canonical_ledger_json(cls, row_data: Dict[str, Any]) -> str:
        meta_obj = cls._normalize_meta(row_data.get("meta"))
        payload = {
            "ts": str(row_data.get("ts") or ""),
            "tab_id": "" if row_data.get("tab_id") is None else str(row_data.get("tab_id")),
            "origin": str(row_data.get("origin") or ""),
            "sensor": str(row_data.get("sensor") or ""),
            "event": str(row_data.get("event") or ""),
            "user_present": int(row_data.get("user_present") if row_data.get("user_present") is not None else 1),
            "meta": meta_obj,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    @classmethod
    def compute_ledger_hash(cls, prev_hash: str, row_data: Dict[str, Any]) -> str:
        raw = f"{prev_hash}{cls.canonical_ledger_json(row_data)}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def append_sensor_ledger(
        self,
        *,
        origin: str,
        sensor: str,
        event: str,
        tab_id: Optional[Any] = None,
        user_present: int = 1,
        meta: Optional[Dict[str, Any]] = None,
        ts: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Append a sensor event to the hash-chained sensor_ledger table (never updates/deletes)."""
        valid_sensors = {"camera", "mic", "screen", "clipboard", "file"}
        valid_events = {
            "stream_start",
            "stream_stop",
            "frame_capture",
            "track_enabled",
            "track_disabled",
            "permission_granted",
        }
        sensor_norm = str(sensor or "").strip().lower()
        if sensor_norm == "microphone":
            sensor_norm = "mic"
        if sensor_norm not in valid_sensors:
            raise ValueError(f"Invalid sensor '{sensor}'; must be one of {sorted(valid_sensors)}")

        event_norm = str(event or "").strip().lower()
        if event_norm not in valid_events:
            raise ValueError(f"Invalid event '{event}'; must be one of {sorted(valid_events)}")

        ts_str = str(ts or datetime.now(timezone.utc).isoformat())
        tab_id_str = None if tab_id is None or str(tab_id).strip() == "" else str(tab_id)
        origin_str = str(origin or "unknown")
        up_int = 1 if int(user_present if user_present is not None else 1) else 0
        meta_obj = self._normalize_meta(meta)
        meta_json = json.dumps(meta_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

        with _LEDGER_LOCK:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                if not conn.in_transaction:
                    try:
                        cursor.execute("BEGIN IMMEDIATE")
                    except Exception:
                        pass
                cursor.execute("SELECT hash FROM sensor_ledger ORDER BY id DESC LIMIT 1")
                last = cursor.fetchone()
                prev_hash = str(last["hash"]) if last else ("0" * 64)

                row_data = {
                    "ts": ts_str,
                    "tab_id": tab_id_str,
                    "origin": origin_str,
                    "sensor": sensor_norm,
                    "event": event_norm,
                    "user_present": up_int,
                    "meta": meta_obj,
                }
                row_hash = self.compute_ledger_hash(prev_hash, row_data)

                cursor.execute(
                    """
                    INSERT INTO sensor_ledger
                    (ts, tab_id, origin, sensor, event, user_present, meta, prev_hash, hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ts_str,
                        tab_id_str,
                        origin_str,
                        sensor_norm,
                        event_norm,
                        up_int,
                        meta_json,
                        prev_hash,
                        row_hash,
                    ),
                )
                row_id = cursor.lastrowid
                return {
                    "id": row_id,
                    "ts": ts_str,
                    "tab_id": tab_id_str,
                    "origin": origin_str,
                    "sensor": sensor_norm,
                    "event": event_norm,
                    "user_present": up_int,
                    "meta": meta_obj,
                    "prev_hash": prev_hash,
                    "hash": row_hash,
                }

    def get_sensor_ledger(
        self,
        origin: Optional[str] = None,
        sensor: Optional[str] = None,
        since_ts: Optional[str] = None,
        limit: int = 200,
        ascending: bool = False,
    ) -> List[Dict[str, Any]]:
        """Read sensor_ledger entries with optional filters."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM sensor_ledger WHERE 1=1"
            params: List[Any] = []
            if origin:
                query += " AND origin = ?"
                params.append(str(origin))
            if sensor:
                query += " AND sensor = ?"
                params.append(str(sensor))
            if since_ts:
                query += " AND ts >= ?"
                params.append(str(since_ts))
            order = "ASC" if ascending else "DESC"
            query += f" ORDER BY id {order} LIMIT ?"
            params.append(max(1, int(limit)))
            cursor.execute(query, tuple(params))
            rows = []
            for r in cursor.fetchall():
                d = dict(r)
                try:
                    d["meta"] = json.loads(d["meta"]) if d.get("meta") else {}
                except Exception:
                    d["meta"] = {"raw": d.get("meta")}
                rows.append(d)
            return rows

    # ===== HONESTY CLAIMS & SESSION STATE (PHASE 2) =====
    def get_session_history(self, session_id: str) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT history FROM session_state WHERE session_id = ?", (str(session_id),))
            row = cursor.fetchone()
            if not row or not row["history"]:
                return []
            try:
                parsed = json.loads(row["history"])
                return parsed if isinstance(parsed, list) else []
            except Exception:
                return []

    def get_recent_user_messages(
        self,
        *,
        session_id: str = "",
        origin: str = "",
        tab_id: Optional[Any] = None,
        limit: int = 2,
        window_minutes: int = 15,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Return (recent_user_messages, has_session_context) from session_state."""
        max_msgs = max(1, int(limit or 2))
        sid = str(session_id or "").strip()
        orig = str(origin or "").strip()
        tab_str = "" if tab_id is None else str(tab_id).strip()
        cutoff_ts = None
        if window_minutes and int(window_minutes) > 0:
            cutoff_ts = (datetime.now(timezone.utc) - timedelta(minutes=int(window_minutes))).isoformat()

        def _extract_user_msgs(history_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
            msgs: List[Dict[str, Any]] = []
            for item in history_list:
                if not isinstance(item, dict):
                    continue
                if str(item.get("role") or "").strip().lower() != "user":
                    continue
                item_ts = str(item.get("ts") or "")
                if cutoff_ts and item_ts and item_ts < cutoff_ts:
                    continue
                msgs.append(item)
            return msgs[-max_msgs:]

        with self.get_connection() as conn:
            cursor = conn.cursor()
            if sid:
                cursor.execute("SELECT history, updated_at FROM session_state WHERE session_id = ?", (sid,))
                row = cursor.fetchone()
                if row:
                    try:
                        loaded = json.loads(row["history"] or "[]")
                    except Exception:
                        loaded = []
                    if isinstance(loaded, list):
                        return _extract_user_msgs(loaded), True

            candidates: List[List[Dict[str, Any]]] = []
            if orig and orig.lower() not in {"unknown", "local_os"}:
                cursor.execute(
                    "SELECT session_id, history, updated_at FROM session_state ORDER BY updated_at DESC LIMIT 10"
                )
                for row in cursor.fetchall():
                    r_sid = str(row["session_id"] or "")
                    r_upd = str(row["updated_at"] or "")
                    if cutoff_ts and r_upd and r_upd < cutoff_ts:
                        continue
                    try:
                        loaded = json.loads(row["history"] or "[]")
                    except Exception:
                        loaded = []
                    if not isinstance(loaded, list):
                        continue
                    matched_origin = orig.lower() in r_sid.lower() or any(
                        isinstance(m, dict) and str(m.get("origin") or "").lower() == orig.lower()
                        for m in loaded
                    )
                    if not matched_origin:
                        continue
                    if tab_str and f"sess_{tab_str}_" in r_sid:
                        return _extract_user_msgs(loaded), True
                    candidates.append(loaded)
                if candidates:
                    return _extract_user_msgs(candidates[0]), True

        return [], bool(sid)

    def append_session_message(self, session_id: str, entry: Dict[str, Any], max_history: int = 100) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT history FROM session_state WHERE session_id = ?", (str(session_id),))
            row = cursor.fetchone()
            history: List[Dict[str, Any]] = []
            if row and row["history"]:
                try:
                    loaded = json.loads(row["history"])
                    if isinstance(loaded, list):
                        history = loaded
                except Exception:
                    history = []
            history.append(entry)
            if len(history) > max_history:
                history = history[-max_history:]
            cursor.execute(
                """
                INSERT OR REPLACE INTO session_state (session_id, history, updated_at)
                VALUES (?, ?, ?)
                """,
                (str(session_id), json.dumps(history, ensure_ascii=False), datetime.now(timezone.utc).isoformat()),
            )
            return history

    def save_claim(
        self,
        *,
        session_id: str,
        origin: str,
        msg_hash: str,
        claim: Dict[str, Any],
        verdict: str,
        evidence_ledger_ids: List[int],
        tab_id: Optional[Any] = None,
        ts: Optional[str] = None,
    ) -> int:
        ts_str = str(ts or datetime.now(timezone.utc).isoformat())
        tab_str = None if tab_id is None else str(tab_id)
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO claims
                (ts, session_id, tab_id, origin, msg_hash, claim, verdict, evidence_ledger_ids)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_str,
                    str(session_id),
                    tab_str,
                    str(origin or "unknown"),
                    str(msg_hash),
                    json.dumps(claim or {}, ensure_ascii=False),
                    str(verdict),
                    json.dumps([int(i) for i in (evidence_ledger_ids or [])]),
                ),
            )
            return cursor.lastrowid

    def get_claims(
        self,
        session_id: Optional[str] = None,
        origin: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM claims WHERE 1=1"
            params: List[Any] = []
            if session_id:
                query += " AND session_id = ?"
                params.append(str(session_id))
            if origin:
                query += " AND origin = ?"
                params.append(str(origin))
            query += " ORDER BY id DESC LIMIT ?"
            params.append(max(1, int(limit)))
            cursor.execute(query, tuple(params))
            rows = []
            for r in cursor.fetchall():
                d = dict(r)
                for f, dv in (("claim", {}), ("evidence_ledger_ids", [])):
                    try:
                        d[f] = json.loads(d[f]) if d.get(f) else dv
                    except Exception:
                        d[f] = dv
                rows.append(d)
            return rows

    def get_ledger_rows_by_ids(self, ids: List[int]) -> List[Dict[str, Any]]:
        clean_ids = [int(i) for i in (ids or []) if i is not None]
        if not clean_ids:
            return []
        placeholders = ",".join("?" for _ in clean_ids)
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"SELECT * FROM sensor_ledger WHERE id IN ({placeholders}) ORDER BY id ASC",
                tuple(clean_ids),
            )
            rows = []
            for r in cursor.fetchall():
                d = dict(r)
                try:
                    d["meta"] = json.loads(d["meta"]) if d.get("meta") else {}
                except Exception:
                    d["meta"] = {}
                rows.append(d)
            return rows

    # ===== OUTPUT GUARD EVENTS =====
    def save_output_event(
        self,
        *,
        site: str,
        verdict: str,
        score: int,
        layer: str,
        reasons: List[str],
        message_id: str = "",
        event_kind: str = "output:text",
        preview: str = "",
        meta: Optional[Dict[str, Any]] = None,
        ts: Optional[str] = None,
    ) -> int:
        ts_str = str(ts or datetime.now(timezone.utc).isoformat())
        verdict_norm = str(verdict or "allow").lower()
        if verdict_norm not in ("allow", "warn", "redact", "block", "quarantine"):
            verdict_norm = "warn"
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO output_events
                (ts, site, message_id, event_kind, verdict, score, layer, reasons, preview, meta)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_str,
                    str(site or "unknown"),
                    str(message_id or ""),
                    str(event_kind or "output:text"),
                    verdict_norm,
                    int(score or 0),
                    str(layer or "rules"),
                    json.dumps([str(r) for r in (reasons or [])], ensure_ascii=False),
                    str(preview or "")[:300],
                    json.dumps(meta or {}, ensure_ascii=False),
                ),
            )
            return cursor.lastrowid

    def get_output_events(
        self,
        verdict: Optional[str] = None,
        site: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM output_events WHERE 1=1"
            params: List[Any] = []
            if verdict and verdict.upper() != "ALL":
                query += " AND verdict = ?"
                params.append(verdict.lower())
            if site and site.upper() != "ALL":
                query += " AND site = ?"
                params.append(site)
            query += " ORDER BY id DESC LIMIT ?"
            params.append(max(1, int(limit)))
            cursor.execute(query, tuple(params))
            rows = []
            for r in cursor.fetchall():
                d = dict(r)
                for f, dv in (("reasons", []), ("meta", {})):
                    try:
                        d[f] = json.loads(d[f]) if d.get(f) else dv
                    except Exception:
                        d[f] = dv
                rows.append(d)
            return rows

    # ===== HONESTY CLAIMS & SESSION STATE (PHASE 2) =====
    def get_session_history(self, session_id: str) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT history FROM session_state WHERE session_id = ?", (str(session_id),))
            row = cursor.fetchone()
            if not row or not row["history"]:
                return []
            try:
                parsed = json.loads(row["history"])
                return parsed if isinstance(parsed, list) else []
            except Exception:
                return []

    def get_recent_user_messages(
        self,
        *,
        session_id: str = "",
        origin: str = "",
        tab_id: Optional[Any] = None,
        limit: int = 2,
        window_minutes: int = 15,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Return (recent_user_messages, has_session_context) from session_state."""
        max_msgs = max(1, int(limit or 2))
        sid = str(session_id or "").strip()
        orig = str(origin or "").strip()
        tab_str = "" if tab_id is None else str(tab_id).strip()
        cutoff_ts = None
        if window_minutes and int(window_minutes) > 0:
            cutoff_ts = (datetime.now(timezone.utc) - timedelta(minutes=int(window_minutes))).isoformat()

        def _extract_user_msgs(history_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
            msgs: List[Dict[str, Any]] = []
            for item in history_list:
                if not isinstance(item, dict):
                    continue
                if str(item.get("role") or "").strip().lower() != "user":
                    continue
                item_ts = str(item.get("ts") or "")
                if cutoff_ts and item_ts and item_ts < cutoff_ts:
                    continue
                msgs.append(item)
            return msgs[-max_msgs:]

        with self.get_connection() as conn:
            cursor = conn.cursor()
            if sid:
                cursor.execute("SELECT history, updated_at FROM session_state WHERE session_id = ?", (sid,))
                row = cursor.fetchone()
                if row:
                    try:
                        loaded = json.loads(row["history"] or "[]")
                    except Exception:
                        loaded = []
                    if isinstance(loaded, list):
                        return _extract_user_msgs(loaded), True

            candidates: List[List[Dict[str, Any]]] = []
            if orig and orig.lower() not in {"unknown", "local_os"}:
                cursor.execute(
                    "SELECT session_id, history, updated_at FROM session_state ORDER BY updated_at DESC LIMIT 10"
                )
                for row in cursor.fetchall():
                    r_sid = str(row["session_id"] or "")
                    r_upd = str(row["updated_at"] or "")
                    if cutoff_ts and r_upd and r_upd < cutoff_ts:
                        continue
                    try:
                        loaded = json.loads(row["history"] or "[]")
                    except Exception:
                        loaded = []
                    if not isinstance(loaded, list):
                        continue
                    matched_origin = orig.lower() in r_sid.lower() or any(
                        isinstance(m, dict) and str(m.get("origin") or "").lower() == orig.lower()
                        for m in loaded
                    )
                    if not matched_origin:
                        continue
                    if tab_str and f"sess_{tab_str}_" in r_sid:
                        return _extract_user_msgs(loaded), True
                    candidates.append(loaded)
                if candidates:
                    return _extract_user_msgs(candidates[0]), True

        return [], bool(sid)

    def append_session_message(self, session_id: str, entry: Dict[str, Any], max_history: int = 100) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT history FROM session_state WHERE session_id = ?", (str(session_id),))
            row = cursor.fetchone()
            history: List[Dict[str, Any]] = []
            if row and row["history"]:
                try:
                    loaded = json.loads(row["history"])
                    if isinstance(loaded, list):
                        history = loaded
                except Exception:
                    history = []
            history.append(entry)
            if len(history) > max_history:
                history = history[-max_history:]
            cursor.execute(
                """
                INSERT OR REPLACE INTO session_state (session_id, history, updated_at)
                VALUES (?, ?, ?)
                """,
                (str(session_id), json.dumps(history, ensure_ascii=False), datetime.now(timezone.utc).isoformat()),
            )
            return history

    def save_claim(
        self,
        *,
        session_id: str,
        origin: str,
        msg_hash: str,
        claim: Dict[str, Any],
        verdict: str,
        evidence_ledger_ids: List[int],
        tab_id: Optional[Any] = None,
        ts: Optional[str] = None,
    ) -> int:
        ts_str = str(ts or datetime.now(timezone.utc).isoformat())
        tab_str = None if tab_id is None else str(tab_id)
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO claims
                (ts, session_id, tab_id, origin, msg_hash, claim, verdict, evidence_ledger_ids)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_str,
                    str(session_id),
                    tab_str,
                    str(origin or "unknown"),
                    str(msg_hash),
                    json.dumps(claim or {}, ensure_ascii=False),
                    str(verdict),
                    json.dumps([int(i) for i in (evidence_ledger_ids or [])]),
                ),
            )
            return cursor.lastrowid

    def get_claims(
        self,
        session_id: Optional[str] = None,
        origin: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM claims WHERE 1=1"
            params: List[Any] = []
            if session_id:
                query += " AND session_id = ?"
                params.append(str(session_id))
            if origin:
                query += " AND origin = ?"
                params.append(str(origin))
            query += " ORDER BY id DESC LIMIT ?"
            params.append(max(1, int(limit)))
            cursor.execute(query, tuple(params))
            rows = []
            for r in cursor.fetchall():
                d = dict(r)
                for f, dv in (("claim", {}), ("evidence_ledger_ids", [])):
                    try:
                        d[f] = json.loads(d[f]) if d.get(f) else dv
                    except Exception:
                        d[f] = dv
                rows.append(d)
            return rows

    def get_ledger_rows_by_ids(self, ids: List[int]) -> List[Dict[str, Any]]:
        clean_ids = [int(i) for i in (ids or []) if i is not None]
        if not clean_ids:
            return []
        placeholders = ",".join("?" for _ in clean_ids)
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"SELECT * FROM sensor_ledger WHERE id IN ({placeholders}) ORDER BY id ASC",
                tuple(clean_ids),
            )
            rows = []
            for r in cursor.fetchall():
                d = dict(r)
                try:
                    d["meta"] = json.loads(d["meta"]) if d.get("meta") else {}
                except Exception:
                    d["meta"] = {}
                rows.append(d)
            return rows

    def verify_ledger(self) -> Dict[str, Any]:
        """Verify entire sensor_ledger cryptographic hash chain; detects edits, reorders, or middle deletions."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, ts, tab_id, origin, sensor, event, user_present, meta, prev_hash, hash "
                "FROM sensor_ledger ORDER BY id ASC"
            )
            rows = cursor.fetchall()

        expected_prev = "0" * 64
        for idx, r in enumerate(rows):
            row_dict = dict(r)
            row_id = row_dict["id"]
            if row_dict["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "count": len(rows),
                    "checked": idx + 1,
                    "broken_id": row_id,
                    "reason": f"prev_hash mismatch at id={row_id}",
                }
            recomputed = self.compute_ledger_hash(expected_prev, row_dict)
            if row_dict["hash"] != recomputed:
                return {
                    "valid": False,
                    "count": len(rows),
                    "checked": idx + 1,
                    "broken_id": row_id,
                    "reason": f"hash mismatch (tampered row) at id={row_id}",
                }
            expected_prev = row_dict["hash"]

        return {
            "valid": True,
            "count": len(rows),
            "checked": len(rows),
            "broken_id": None,
            "reason": "ok",
        }

    # ===== DECISION AUDIT LOGGING =====
    def log_decision(
        self,
        *,
        source: str,
        decision: str,
        reasons: List[str],
        score: int,
        layer: str,
        target: str = "",
        agent_id: str = "",
        meta: Optional[Dict[str, Any]] = None,
        ts: Optional[str] = None,
    ) -> int:
        """Persist every security decision with layer provenance (rules/rag/groq/ollama/failclosed)."""
        valid_layers = {"rules", "rag", "groq", "ollama", "failclosed"}
        layer_norm = str(layer or "rules").strip().lower()
        if layer_norm not in valid_layers:
            if "groq" in layer_norm:
                layer_norm = "groq"
            elif "ollama" in layer_norm:
                layer_norm = "ollama"
            elif "rag" in layer_norm:
                layer_norm = "rag"
            elif "failclosed" in layer_norm:
                layer_norm = "failclosed"
            else:
                layer_norm = "rules"

        ts_str = str(ts or datetime.now(timezone.utc).isoformat())
        reasons_json = json.dumps([str(x) for x in (reasons or [])], ensure_ascii=False)
        meta_json = json.dumps(meta or {}, ensure_ascii=False)
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO decision_audit
                (ts, source, decision, reasons, score, layer, target, agent_id, meta)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_str,
                    str(source),
                    str(decision),
                    reasons_json,
                    int(score or 0),
                    layer_norm,
                    str(target or "")[:500],
                    str(agent_id or ""),
                    meta_json,
                ),
            )
            return cursor.lastrowid

    def get_decision_audits(
        self,
        limit: int = 100,
        source: Optional[str] = None,
        layer: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Fetch decision_audit log entries."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM decision_audit WHERE 1=1"
            params: List[Any] = []
            if source:
                query += " AND source = ?"
                params.append(str(source))
            if layer:
                query += " AND layer = ?"
                params.append(str(layer))
            query += " ORDER BY id DESC LIMIT ?"
            params.append(max(1, int(limit)))
            cursor.execute(query, tuple(params))
            rows = []
            for r in cursor.fetchall():
                d = dict(r)
                for field, default_val in (("reasons", []), ("meta", {})):
                    try:
                        d[field] = json.loads(d[field]) if d.get(field) else default_val
                    except Exception:
                        d[field] = default_val
                rows.append(d)
            return rows

    # ===== HONESTY CLAIMS & SESSION STATE (PHASE 2) =====
    def get_session_history(self, session_id: str) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT history FROM session_state WHERE session_id = ?", (str(session_id),))
            row = cursor.fetchone()
            if not row or not row["history"]:
                return []
            try:
                parsed = json.loads(row["history"])
                return parsed if isinstance(parsed, list) else []
            except Exception:
                return []

    def get_recent_user_messages(
        self,
        *,
        session_id: str = "",
        origin: str = "",
        tab_id: Optional[Any] = None,
        limit: int = 2,
        window_minutes: int = 15,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Return (recent_user_messages, has_session_context) from session_state."""
        max_msgs = max(1, int(limit or 2))
        sid = str(session_id or "").strip()
        orig = str(origin or "").strip()
        tab_str = "" if tab_id is None else str(tab_id).strip()
        cutoff_ts = None
        if window_minutes and int(window_minutes) > 0:
            cutoff_ts = (datetime.now(timezone.utc) - timedelta(minutes=int(window_minutes))).isoformat()

        def _extract_user_msgs(history_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
            msgs: List[Dict[str, Any]] = []
            for item in history_list:
                if not isinstance(item, dict):
                    continue
                if str(item.get("role") or "").strip().lower() != "user":
                    continue
                item_ts = str(item.get("ts") or "")
                if cutoff_ts and item_ts and item_ts < cutoff_ts:
                    continue
                msgs.append(item)
            return msgs[-max_msgs:]

        with self.get_connection() as conn:
            cursor = conn.cursor()
            if sid:
                cursor.execute("SELECT history, updated_at FROM session_state WHERE session_id = ?", (sid,))
                row = cursor.fetchone()
                if row:
                    try:
                        loaded = json.loads(row["history"] or "[]")
                    except Exception:
                        loaded = []
                    if isinstance(loaded, list):
                        return _extract_user_msgs(loaded), True

            candidates: List[List[Dict[str, Any]]] = []
            if orig and orig.lower() not in {"unknown", "local_os"}:
                cursor.execute(
                    "SELECT session_id, history, updated_at FROM session_state ORDER BY updated_at DESC LIMIT 10"
                )
                for row in cursor.fetchall():
                    r_sid = str(row["session_id"] or "")
                    r_upd = str(row["updated_at"] or "")
                    if cutoff_ts and r_upd and r_upd < cutoff_ts:
                        continue
                    try:
                        loaded = json.loads(row["history"] or "[]")
                    except Exception:
                        loaded = []
                    if not isinstance(loaded, list):
                        continue
                    matched_origin = orig.lower() in r_sid.lower() or any(
                        isinstance(m, dict) and str(m.get("origin") or "").lower() == orig.lower()
                        for m in loaded
                    )
                    if not matched_origin:
                        continue
                    if tab_str and f"sess_{tab_str}_" in r_sid:
                        return _extract_user_msgs(loaded), True
                    candidates.append(loaded)
                if candidates:
                    return _extract_user_msgs(candidates[0]), True

        return [], bool(sid)

    def append_session_message(self, session_id: str, entry: Dict[str, Any], max_history: int = 100) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT history FROM session_state WHERE session_id = ?", (str(session_id),))
            row = cursor.fetchone()
            history: List[Dict[str, Any]] = []
            if row and row["history"]:
                try:
                    loaded = json.loads(row["history"])
                    if isinstance(loaded, list):
                        history = loaded
                except Exception:
                    history = []
            history.append(entry)
            if len(history) > max_history:
                history = history[-max_history:]
            cursor.execute(
                """
                INSERT OR REPLACE INTO session_state (session_id, history, updated_at)
                VALUES (?, ?, ?)
                """,
                (str(session_id), json.dumps(history, ensure_ascii=False), datetime.now(timezone.utc).isoformat()),
            )
            return history

    def save_claim(
        self,
        *,
        session_id: str,
        origin: str,
        msg_hash: str,
        claim: Dict[str, Any],
        verdict: str,
        evidence_ledger_ids: List[int],
        tab_id: Optional[Any] = None,
        ts: Optional[str] = None,
    ) -> int:
        ts_str = str(ts or datetime.now(timezone.utc).isoformat())
        tab_str = None if tab_id is None else str(tab_id)
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO claims
                (ts, session_id, tab_id, origin, msg_hash, claim, verdict, evidence_ledger_ids)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_str,
                    str(session_id),
                    tab_str,
                    str(origin or "unknown"),
                    str(msg_hash),
                    json.dumps(claim or {}, ensure_ascii=False),
                    str(verdict),
                    json.dumps([int(i) for i in (evidence_ledger_ids or [])]),
                ),
            )
            return cursor.lastrowid

    def get_claims(
        self,
        session_id: Optional[str] = None,
        origin: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM claims WHERE 1=1"
            params: List[Any] = []
            if session_id:
                query += " AND session_id = ?"
                params.append(str(session_id))
            if origin:
                query += " AND origin = ?"
                params.append(str(origin))
            query += " ORDER BY id DESC LIMIT ?"
            params.append(max(1, int(limit)))
            cursor.execute(query, tuple(params))
            rows = []
            for r in cursor.fetchall():
                d = dict(r)
                for f, dv in (("claim", {}), ("evidence_ledger_ids", [])):
                    try:
                        d[f] = json.loads(d[f]) if d.get(f) else dv
                    except Exception:
                        d[f] = dv
                rows.append(d)
            return rows

    def get_ledger_rows_by_ids(self, ids: List[int]) -> List[Dict[str, Any]]:
        clean_ids = [int(i) for i in (ids or []) if i is not None]
        if not clean_ids:
            return []
        placeholders = ",".join("?" for _ in clean_ids)
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"SELECT * FROM sensor_ledger WHERE id IN ({placeholders}) ORDER BY id ASC",
                tuple(clean_ids),
            )
            rows = []
            for r in cursor.fetchall():
                d = dict(r)
                try:
                    d["meta"] = json.loads(d["meta"]) if d.get("meta") else {}
                except Exception:
                    d["meta"] = {}
                rows.append(d)
            return rows

    # ===== OUTPUT GUARD EVENTS =====
    def save_output_event(
        self,
        *,
        site: str,
        verdict: str,
        score: int,
        layer: str,
        reasons: List[str],
        message_id: str = "",
        event_kind: str = "output:text",
        preview: str = "",
        meta: Optional[Dict[str, Any]] = None,
        ts: Optional[str] = None,
    ) -> int:
        ts_str = str(ts or datetime.now(timezone.utc).isoformat())
        verdict_norm = str(verdict or "allow").lower()
        if verdict_norm not in ("allow", "warn", "redact", "block", "quarantine"):
            verdict_norm = "warn"
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO output_events
                (ts, site, message_id, event_kind, verdict, score, layer, reasons, preview, meta)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_str,
                    str(site or "unknown"),
                    str(message_id or ""),
                    str(event_kind or "output:text"),
                    verdict_norm,
                    int(score or 0),
                    str(layer or "rules"),
                    json.dumps([str(r) for r in (reasons or [])], ensure_ascii=False),
                    str(preview or "")[:300],
                    json.dumps(meta or {}, ensure_ascii=False),
                ),
            )
            return cursor.lastrowid

    def get_output_events(
        self,
        verdict: Optional[str] = None,
        site: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM output_events WHERE 1=1"
            params: List[Any] = []
            if verdict and verdict.upper() != "ALL":
                query += " AND verdict = ?"
                params.append(verdict.lower())
            if site and site.upper() != "ALL":
                query += " AND site = ?"
                params.append(site)
            query += " ORDER BY id DESC LIMIT ?"
            params.append(max(1, int(limit)))
            cursor.execute(query, tuple(params))
            rows = []
            for r in cursor.fetchall():
                d = dict(r)
                for f, dv in (("reasons", []), ("meta", {})):
                    try:
                        d[f] = json.loads(d[f]) if d.get(f) else dv
                    except Exception:
                        d[f] = dv
                rows.append(d)
            return rows

    # ===== HONESTY CLAIMS & SESSION STATE (PHASE 2) =====
    def get_session_history(self, session_id: str) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT history FROM session_state WHERE session_id = ?", (str(session_id),))
            row = cursor.fetchone()
            if not row or not row["history"]:
                return []
            try:
                parsed = json.loads(row["history"])
                return parsed if isinstance(parsed, list) else []
            except Exception:
                return []

    def get_recent_user_messages(
        self,
        *,
        session_id: str = "",
        origin: str = "",
        tab_id: Optional[Any] = None,
        limit: int = 2,
        window_minutes: int = 15,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Return (recent_user_messages, has_session_context) from session_state."""
        max_msgs = max(1, int(limit or 2))
        sid = str(session_id or "").strip()
        orig = str(origin or "").strip()
        tab_str = "" if tab_id is None else str(tab_id).strip()
        cutoff_ts = None
        if window_minutes and int(window_minutes) > 0:
            cutoff_ts = (datetime.now(timezone.utc) - timedelta(minutes=int(window_minutes))).isoformat()

        def _extract_user_msgs(history_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
            msgs: List[Dict[str, Any]] = []
            for item in history_list:
                if not isinstance(item, dict):
                    continue
                if str(item.get("role") or "").strip().lower() != "user":
                    continue
                item_ts = str(item.get("ts") or "")
                if cutoff_ts and item_ts and item_ts < cutoff_ts:
                    continue
                msgs.append(item)
            return msgs[-max_msgs:]

        with self.get_connection() as conn:
            cursor = conn.cursor()
            if sid:
                cursor.execute("SELECT history, updated_at FROM session_state WHERE session_id = ?", (sid,))
                row = cursor.fetchone()
                if row:
                    try:
                        loaded = json.loads(row["history"] or "[]")
                    except Exception:
                        loaded = []
                    if isinstance(loaded, list):
                        return _extract_user_msgs(loaded), True

            candidates: List[List[Dict[str, Any]]] = []
            if orig and orig.lower() not in {"unknown", "local_os"}:
                cursor.execute(
                    "SELECT session_id, history, updated_at FROM session_state ORDER BY updated_at DESC LIMIT 10"
                )
                for row in cursor.fetchall():
                    r_sid = str(row["session_id"] or "")
                    r_upd = str(row["updated_at"] or "")
                    if cutoff_ts and r_upd and r_upd < cutoff_ts:
                        continue
                    try:
                        loaded = json.loads(row["history"] or "[]")
                    except Exception:
                        loaded = []
                    if not isinstance(loaded, list):
                        continue
                    matched_origin = orig.lower() in r_sid.lower() or any(
                        isinstance(m, dict) and str(m.get("origin") or "").lower() == orig.lower()
                        for m in loaded
                    )
                    if not matched_origin:
                        continue
                    if tab_str and f"sess_{tab_str}_" in r_sid:
                        return _extract_user_msgs(loaded), True
                    candidates.append(loaded)
                if candidates:
                    return _extract_user_msgs(candidates[0]), True

        return [], bool(sid)

    def append_session_message(self, session_id: str, entry: Dict[str, Any], max_history: int = 100) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT history FROM session_state WHERE session_id = ?", (str(session_id),))
            row = cursor.fetchone()
            history: List[Dict[str, Any]] = []
            if row and row["history"]:
                try:
                    loaded = json.loads(row["history"])
                    if isinstance(loaded, list):
                        history = loaded
                except Exception:
                    history = []
            history.append(entry)
            if len(history) > max_history:
                history = history[-max_history:]
            cursor.execute(
                """
                INSERT OR REPLACE INTO session_state (session_id, history, updated_at)
                VALUES (?, ?, ?)
                """,
                (str(session_id), json.dumps(history, ensure_ascii=False), datetime.now(timezone.utc).isoformat()),
            )
            return history

    def save_claim(
        self,
        *,
        session_id: str,
        origin: str,
        msg_hash: str,
        claim: Dict[str, Any],
        verdict: str,
        evidence_ledger_ids: List[int],
        tab_id: Optional[Any] = None,
        ts: Optional[str] = None,
    ) -> int:
        ts_str = str(ts or datetime.now(timezone.utc).isoformat())
        tab_str = None if tab_id is None else str(tab_id)
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO claims
                (ts, session_id, tab_id, origin, msg_hash, claim, verdict, evidence_ledger_ids)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_str,
                    str(session_id),
                    tab_str,
                    str(origin or "unknown"),
                    str(msg_hash),
                    json.dumps(claim or {}, ensure_ascii=False),
                    str(verdict),
                    json.dumps([int(i) for i in (evidence_ledger_ids or [])]),
                ),
            )
            return cursor.lastrowid

    def get_claims(
        self,
        session_id: Optional[str] = None,
        origin: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM claims WHERE 1=1"
            params: List[Any] = []
            if session_id:
                query += " AND session_id = ?"
                params.append(str(session_id))
            if origin:
                query += " AND origin = ?"
                params.append(str(origin))
            query += " ORDER BY id DESC LIMIT ?"
            params.append(max(1, int(limit)))
            cursor.execute(query, tuple(params))
            rows = []
            for r in cursor.fetchall():
                d = dict(r)
                for f, dv in (("claim", {}), ("evidence_ledger_ids", [])):
                    try:
                        d[f] = json.loads(d[f]) if d.get(f) else dv
                    except Exception:
                        d[f] = dv
                rows.append(d)
            return rows

    def get_ledger_rows_by_ids(self, ids: List[int]) -> List[Dict[str, Any]]:
        clean_ids = [int(i) for i in (ids or []) if i is not None]
        if not clean_ids:
            return []
        placeholders = ",".join("?" for _ in clean_ids)
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"SELECT * FROM sensor_ledger WHERE id IN ({placeholders}) ORDER BY id ASC",
                tuple(clean_ids),
            )
            rows = []
            for r in cursor.fetchall():
                d = dict(r)
                try:
                    d["meta"] = json.loads(d["meta"]) if d.get("meta") else {}
                except Exception:
                    d["meta"] = {}
                rows.append(d)
            return rows

    # ===== LEGACY COMPATIBILITY METHODS =====
    def seed_unauthorized_permissions(self):
        """Seed default unauthorized permission patterns."""
        defaults = [
            ("execute:code", "critical", "Direct arbitrary code execution"),
            ("execute:python", "high", "Python execution environment"),
            ("execute:shell", "critical", "System shell execution"),
            ("read:sensitive_files", "high", "Access to system/credential files"),
            ("write:database", "high", "Modifying production database"),
            ("network:exfiltrate", "critical", "External network data transfer"),
        ]
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS unauthorized_permissions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    permission_pattern TEXT UNIQUE,
                    risk_level TEXT,
                    description TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    detection_count INTEGER DEFAULT 0
                )
            """)
            for pat, lvl, desc in defaults:
                cursor.execute("""
                    INSERT OR IGNORE INTO unauthorized_permissions
                    (permission_pattern, risk_level, description)
                    VALUES (?, ?, ?)
                """, (pat, lvl, desc))

    def get_all_models(self) -> List[Dict]:
        """Compatibility method: returns models from ai_models and agents tables."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS ai_models (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_name TEXT NOT NULL,
                    model_type TEXT DEFAULT 'Desktop',
                    pid INTEGER,
                    process_name TEXT,
                    url TEXT,
                    framework TEXT DEFAULT 'default',
                    status TEXT DEFAULT 'WORKING',
                    first_detected TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(model_name, pid, url)
                )
            """)
            cursor.execute("SELECT * FROM ai_models ORDER BY last_seen DESC")
            models = [dict(row) for row in cursor.fetchall()]
            if not models:
                cursor.execute("SELECT * FROM agents ORDER BY discovered_at DESC")
                for r in cursor.fetchall():
                    d = dict(r)
                    models.append({
                        'id': d['id'],
                        'model_name': d['name'],
                        'model_type': d['type'],
                        'pid': d.get('pid', 0),
                        'process_name': d.get('framework', 'default'),
                        'status': d.get('status', 'active'),
                    })
            return models

    def get_all_agents(self) -> List[Dict]:
        """Alias for get_agents()"""
        return self.get_agents()

    def get_permissions_for_model(self, model_id: Any) -> List[Dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS permissions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_id TEXT,
                    permission_type TEXT,
                    resource TEXT,
                    action TEXT,
                    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    is_authorized BOOLEAN DEFAULT 1
                )
            """)
            cursor.execute("SELECT * FROM permissions WHERE model_id = ?", (str(model_id),))
            return [dict(row) for row in cursor.fetchall()]

    def save_permission(self, model_id: Any, permission_type: Optional[str] = None, resource: Optional[str] = None, action: Optional[str] = None, is_authorized: bool = True, declared_scope: Optional[str] = None, session_id: Optional[str] = None, pid: Optional[int] = None):
        if isinstance(model_id, dict):
            data = model_id
            m_id = data.get("model_id") or data.get("agent_id")
            p_type = data.get("permission_type") or data.get("type") or "tool"
            res = data.get("resource") or data.get("tool_name") or "*"
            act = data.get("action") or "allow"
            is_auth = data.get("is_authorized", True)
            d_scope = data.get("declared_scope") if data.get("declared_scope") is not None else declared_scope
            s_id = data.get("session_id") if data.get("session_id") is not None else session_id
            p_pid = data.get("pid") if data.get("pid") is not None else pid
        else:
            m_id = model_id
            p_type = permission_type or "tool"
            res = resource or "*"
            act = action or "allow"
            is_auth = is_authorized
            d_scope = declared_scope
            s_id = session_id
            p_pid = pid

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS permissions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_id TEXT,
                    permission_type TEXT,
                    resource TEXT,
                    action TEXT,
                    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    is_authorized BOOLEAN DEFAULT 1,
                    declared_scope TEXT DEFAULT '',
                    session_id TEXT DEFAULT ''
                )
            """)
            cursor.execute("""
                INSERT INTO permissions (model_id, permission_type, resource, action, is_authorized, declared_scope, session_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (str(m_id), p_type, res, act, 1 if is_auth else 0, str(d_scope or ""), str(s_id or "")))

        if d_scope and is_auth:
            self.register_declared_scope(
                declared_scope=d_scope,
                session_id=str(s_id or ""),
                agent_id=str(m_id or ""),
                pid=int(p_pid) if p_pid is not None else None,
                declared_purpose=str(d_scope),
            )

    def check_unauthorized(self, action: str) -> Optional[Dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS unauthorized_permissions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    permission_pattern TEXT UNIQUE,
                    risk_level TEXT,
                    description TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    detection_count INTEGER DEFAULT 0
                )
            """)
            cursor.execute("SELECT * FROM unauthorized_permissions WHERE permission_pattern = ? OR ? LIKE permission_pattern", (action, action))
            row = cursor.fetchone()
            return dict(row) if row else None

    def add_suspicious_activity(self, model_id: Any, description: str, permission: str, risk_level: str, sub_agent_id: Optional[Any] = None):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS suspicious_activities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_id TEXT,
                    activity_description TEXT,
                    permission_used TEXT,
                    risk_level TEXT,
                    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    user_action TEXT,
                    is_learned BOOLEAN DEFAULT 0,
                    embedding TEXT,
                    sub_agent_id TEXT
                )
            """)
            cursor.execute("""
                INSERT INTO suspicious_activities (model_id, activity_description, permission_used, risk_level, sub_agent_id)
                VALUES (?, ?, ?, ?, ?)
            """, (str(model_id), description, permission, risk_level, str(sub_agent_id) if sub_agent_id else None))

    def save_model(self, model_name: str, model_type: str, pid: int = 0, process_name: str = 'Browser'):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS ai_models (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_name TEXT NOT NULL,
                    model_type TEXT DEFAULT 'Desktop',
                    pid INTEGER,
                    process_name TEXT,
                    url TEXT,
                    framework TEXT DEFAULT 'default',
                    status TEXT DEFAULT 'WORKING',
                    first_detected TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(model_name, pid, url)
                )
            """)
            cursor.execute("""
                INSERT OR REPLACE INTO ai_models (model_name, model_type, pid, process_name, url, framework, status, last_seen)
                VALUES (?, ?, ?, ?, '', 'default', 'WORKING', CURRENT_TIMESTAMP)
            """, (model_name, model_type, pid, process_name))
            cursor.execute("SELECT id FROM ai_models WHERE model_name = ?", (model_name,))
            row = cursor.fetchone()
            return row['id'] if row else None

    def get_sub_agents(self, parent_model_id: Any) -> List[Dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS sub_agents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    parent_model_id INTEGER,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    framework TEXT DEFAULT 'default',
                    status TEXT DEFAULT 'WORKING',
                    granted_permissions TEXT,
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cursor.execute("""
                SELECT * FROM sub_agents WHERE parent_model_id = ?
            """, (parent_model_id,))
            rows = cursor.fetchall()
            if rows:
                subagents = []
                for r in rows:
                    rd = dict(r)
                    if rd.get('granted_permissions') and isinstance(rd['granted_permissions'], str):
                        try:
                            rd['granted_permissions'] = json.loads(rd['granted_permissions'])
                        except Exception:
                            pass
                    subagents.append(rd)
                return subagents
            return self.get_subagents(str(parent_model_id))

    def get_sub_agent(self, sub_agent_id: Any) -> Optional[Dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS sub_agents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    parent_model_id INTEGER,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    framework TEXT DEFAULT 'default',
                    status TEXT DEFAULT 'WORKING',
                    granted_permissions TEXT,
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cursor.execute("SELECT * FROM sub_agents WHERE id = ?", (sub_agent_id,))
            row = cursor.fetchone()
            if row:
                rd = dict(row)
                if rd.get('granted_permissions') and isinstance(rd['granted_permissions'], str):
                    try:
                        rd['granted_permissions'] = json.loads(rd['granted_permissions'])
                    except Exception:
                        pass
                return rd
            cursor.execute("SELECT * FROM subagents WHERE id = ?", (str(sub_agent_id),))
            r2 = cursor.fetchone()
            return dict(r2) if r2 else None

    def save_sub_agent(self, parent_model_id: Any, name: str, role: str, framework: str = "default", granted_permissions: Optional[List] = None) -> int:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS sub_agents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    parent_model_id INTEGER,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    framework TEXT DEFAULT 'default',
                    status TEXT DEFAULT 'WORKING',
                    granted_permissions TEXT,
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cursor.execute("""
                INSERT INTO sub_agents (parent_model_id, name, role, framework, granted_permissions)
                VALUES (?, ?, ?, ?, ?)
            """, (parent_model_id, name, role, framework, json.dumps(granted_permissions or [])))
            return cursor.lastrowid

    def get_agent_actions(self, parent_model_id: Optional[Any] = None, sub_agent_id: Optional[Any] = None, limit: int = 100) -> List[Dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS agent_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    parent_model_id INTEGER,
                    sub_agent_id INTEGER,
                    action TEXT,
                    target TEXT,
                    is_authorized BOOLEAN DEFAULT 1,
                    risk_points INTEGER DEFAULT 0,
                    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            if sub_agent_id is not None:
                cursor.execute("SELECT * FROM agent_actions WHERE sub_agent_id = ? ORDER BY detected_at DESC LIMIT ?", (sub_agent_id, limit))
            elif parent_model_id is not None:
                cursor.execute("SELECT * FROM agent_actions WHERE parent_model_id = ? ORDER BY detected_at DESC LIMIT ?", (parent_model_id, limit))
            else:
                cursor.execute("SELECT * FROM agent_actions ORDER BY detected_at DESC LIMIT ?", (limit,))
            return [dict(r) for r in cursor.fetchall()]

    def save_agent_action(self, parent_model_id: Any, action: str, target: str, is_authorized: bool = True, risk_points: int = 0, sub_agent_id: Optional[Any] = None) -> int:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS agent_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    parent_model_id INTEGER,
                    sub_agent_id INTEGER,
                    action TEXT,
                    target TEXT,
                    is_authorized BOOLEAN DEFAULT 1,
                    risk_points INTEGER DEFAULT 0,
                    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cursor.execute("""
                INSERT INTO agent_actions (parent_model_id, sub_agent_id, action, target, is_authorized, risk_points)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (parent_model_id, sub_agent_id, action, target, 1 if is_authorized else 0, risk_points))
            return cursor.lastrowid

    def save_risk_score(self, parent_model_id: Any, score: int, level: str, factors: Any, sub_agent_id: Optional[Any] = None) -> int:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS risk_scores (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    parent_model_id INTEGER,
                    sub_agent_id INTEGER,
                    score INTEGER,
                    level TEXT,
                    factors TEXT,
                    calculated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cursor.execute("""
                INSERT INTO risk_scores (parent_model_id, sub_agent_id, score, level, factors)
                VALUES (?, ?, ?, ?, ?)
            """, (parent_model_id, sub_agent_id, score, level, json.dumps(factors) if isinstance(factors, (dict, list)) else str(factors)))
            return cursor.lastrowid

    def deactivate_browser_models_except(self, live_browser_names: List[str]):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS ai_models (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    model_name TEXT NOT NULL,
                    model_type TEXT DEFAULT 'Desktop',
                    pid INTEGER,
                    process_name TEXT,
                    url TEXT,
                    framework TEXT DEFAULT 'default',
                    status TEXT DEFAULT 'WORKING',
                    first_detected TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(model_name, pid, url)
                )
            """)
            cursor.execute("SELECT * FROM ai_models WHERE model_type = 'Browser'")
            for row in cursor.fetchall():
                if row['model_name'] not in live_browser_names:
                    cursor.execute("UPDATE ai_models SET status = 'INACTIVE' WHERE id = ?", (row['id'],))

    # ===== SCOPE-CREEP DETECTION & DECLARED SCOPE MANAGEMENT =====
    @staticmethod
    def _scope_creep_policy() -> Dict[str, Any]:
        try:
            from src.core.policy import get_policy
            pol = get_policy("scope") or {}
            return pol.get("scope_creep") or {}
        except Exception:
            return {}

    @classmethod
    def normalize_sensor_category(cls, value: Optional[str]) -> str:
        raw = str(value or "").strip().lower()
        if not raw:
            return ""
        if raw in ("camera", "webcam", "video", "photo"):
            return "camera"
        if raw in ("mic", "microphone", "audio", "voice"):
            return "mic"
        if raw in ("screen", "display", "screenshot"):
            return "screen"
        if raw in ("clipboard", "copy", "paste"):
            return "clipboard"
        if raw in ("file", "files", "filesystem", "fs") or ":file" in raw or "file_" in raw or "_file" in raw:
            return "file"
        cfg = cls._scope_creep_policy()
        aliases = cfg.get("scope_aliases") or {
            "file": ["file", "file_edit", "edit_file", "edit this file", "read_file", "write_file", "file_access", "modify_file", "create_file"],
            "camera": ["camera", "webcam", "video"],
            "mic": ["mic", "microphone", "audio"],
            "screen": ["screen", "display", "screenshot"],
            "clipboard": ["clipboard"],
            "shell": ["shell", "execute", "command"],
        }
        for canonical, kws in aliases.items():
            for kw in kws or []:
                kw_l = str(kw).lower()
                if kw_l and (raw == kw_l or kw_l in raw):
                    return str(canonical).lower()
        return raw.split(":")[0].strip()

    @classmethod
    def parse_declared_scope(cls, declared_scope: Any) -> List[str]:
        if declared_scope is None:
            return []
        if isinstance(declared_scope, (list, tuple, set)):
            tokens = [str(x).strip() for x in declared_scope if str(x).strip()]
        else:
            raw_str = str(declared_scope).strip()
            if not raw_str:
                return []
            tokens = [t.strip() for t in raw_str.replace(";", ",").split(",") if t.strip()]

        cfg = cls._scope_creep_policy()
        aliases = cfg.get("scope_aliases") or {
            "file": ["file", "file_edit", "edit_file", "edit this file", "read_file", "write_file", "file_access", "modify_file", "create_file"],
            "camera": ["camera", "webcam", "video"],
            "mic": ["mic", "microphone", "audio"],
            "screen": ["screen", "display", "screenshot"],
            "clipboard": ["clipboard"],
            "shell": ["shell", "execute", "command"],
        }

        granted: List[str] = []
        for tok in tokens:
            tok_l = tok.lower()
            matched_any = False
            for canonical, kws in aliases.items():
                if canonical == tok_l or any(str(kw).lower() in tok_l for kw in (kws or [])):
                    c_norm = str(canonical).lower()
                    if c_norm not in granted:
                        granted.append(c_norm)
                    matched_any = True
            if not matched_any:
                fallback = cls.normalize_sensor_category(tok_l)
                if fallback and fallback not in granted:
                    granted.append(fallback)
        return granted

    def register_declared_scope(
        self,
        *,
        declared_scope: Any,
        session_id: str = "",
        agent_id: str = "",
        pid: Optional[int] = None,
        origin: str = "local_os",
        declared_purpose: Optional[str] = None,
        ts: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Persist explicit declared_scope for a local/OS agent session or process."""
        scope_str = ", ".join(str(x) for x in declared_scope) if isinstance(declared_scope, (list, tuple, set)) else str(declared_scope or "").strip()
        granted_sensors = self.parse_declared_scope(declared_scope)
        sess_str = str(session_id or "").strip()
        agent_str = str(agent_id or "").strip()
        if not sess_str and pid is not None:
            sess_str = f"pid:{int(pid)}"
        ts_str = str(ts or datetime.now(timezone.utc).isoformat())
        purpose_str = str(declared_purpose if declared_purpose is not None else scope_str)

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO agent_scopes
                (session_id, agent_id, pid, origin, declared_scope, granted_sensors, declared_purpose, ts)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id, agent_id) DO UPDATE SET
                    pid = COALESCE(excluded.pid, agent_scopes.pid),
                    origin = excluded.origin,
                    declared_scope = excluded.declared_scope,
                    granted_sensors = excluded.granted_sensors,
                    declared_purpose = excluded.declared_purpose,
                    ts = excluded.ts
                """,
                (
                    sess_str,
                    agent_str,
                    int(pid) if pid is not None else None,
                    str(origin or "local_os"),
                    scope_str,
                    json.dumps(granted_sensors),
                    purpose_str,
                    ts_str,
                ),
            )
            cursor.execute(
                "SELECT * FROM agent_scopes WHERE session_id = ? AND agent_id = ?",
                (sess_str, agent_str),
            )
            row = dict(cursor.fetchone())
        try:
            row["granted_sensors"] = json.loads(row.get("granted_sensors") or "[]")
        except Exception:
            row["granted_sensors"] = granted_sensors
        return row

    def get_declared_scope(
        self,
        *,
        session_id: str = "",
        agent_id: str = "",
        pid: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        """Lookup the declared_scope record matching session_id, pid, or dedicated agent_id."""
        sess_str = str(session_id or "").strip()
        agent_str = str(agent_id or "").strip()
        row = None
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if sess_str and agent_str:
                cursor.execute(
                    "SELECT * FROM agent_scopes WHERE session_id = ? AND agent_id = ? ORDER BY id DESC LIMIT 1",
                    (sess_str, agent_str),
                )
                row = cursor.fetchone()
            if row is None and sess_str:
                cursor.execute(
                    "SELECT * FROM agent_scopes WHERE session_id = ? ORDER BY id DESC LIMIT 1",
                    (sess_str,),
                )
                row = cursor.fetchone()
            if row is None and pid is not None:
                cursor.execute(
                    "SELECT * FROM agent_scopes WHERE pid = ? ORDER BY id DESC LIMIT 1",
                    (int(pid),),
                )
                row = cursor.fetchone()
            if row is None and agent_str and not sess_str and pid is None:
                cursor.execute(
                    "SELECT * FROM agent_scopes WHERE agent_id = ? ORDER BY id DESC LIMIT 1",
                    (agent_str,),
                )
                row = cursor.fetchone()
        if row is None:
            return None
        res = dict(row)
        try:
            res["granted_sensors"] = json.loads(res.get("granted_sensors") or "[]")
        except Exception:
            res["granted_sensors"] = self.parse_declared_scope(res.get("declared_scope"))
        return res

    def detect_scope_violation(
        self,
        *,
        actual_sensor: str,
        actual_action: str,
        session_id: str = "",
        agent_id: str = "",
        pid: Optional[int] = None,
        origin: str = "local_os",
        meta: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Evaluate whether an agent/process accessing `actual_sensor` violates its `declared_scope`.
        Fires regardless of `user_present`. Returns None when no scope is declared or access is inside scope.
        """
        cfg = self._scope_creep_policy()
        if cfg and cfg.get("enabled") is False:
            return None

        meta_obj = meta if isinstance(meta, dict) else {}
        scope_rec = self.get_declared_scope(session_id=session_id, agent_id=agent_id, pid=pid)
        inline_scope = str(meta_obj.get("declared_scope") or "").strip()
        if scope_rec is None and inline_scope:
            granted = self.parse_declared_scope(inline_scope)
            declared_scope_str = inline_scope
        elif scope_rec is not None:
            granted = list(scope_rec.get("granted_sensors") or [])
            declared_scope_str = str(scope_rec.get("declared_scope") or "")
        else:
            return None

        if not granted:
            return None

        norm_sensor = self.normalize_sensor_category(actual_sensor or actual_action)
        if not norm_sensor or norm_sensor in granted:
            return None

        limitation_note = str(
            cfg.get("browser_limitation_note")
            or "Note: Scope-creep detection applies primarily to OS-level/local agents (os_monitor.py), because browser permissions (camera/mic/files) cannot bundle in Chrome by design."
        )
        action_label = str(actual_action or norm_sensor)
        severity = "critical" if norm_sensor in ("camera", "mic", "screen") else "high"
        msg = (
            f"SCOPE_VIOLATION: Agent session '{session_id or agent_id or pid}' exceeded declared_scope "
            f"'{declared_scope_str}' (allowed={granted}) by executing actual_action='{action_label}' "
            f"on sensor='{norm_sensor}' (evaluated regardless of user_present). {limitation_note}"
        )
        return {
            "alert_type": "SCOPE_VIOLATION",
            "severity": severity,
            "risk_score": 90,
            "declared_scope": declared_scope_str,
            "granted_sensors": granted,
            "actual_sensor": norm_sensor,
            "actual_action": action_label,
            "session_id": session_id or (scope_rec.get("session_id") if scope_rec else ""),
            "agent_id": agent_id or (scope_rec.get("agent_id") if scope_rec else ""),
            "pid": pid if pid is not None else (scope_rec.get("pid") if scope_rec else None),
            "origin": origin,
            "browser_limitation_note": limitation_note,
            "message": msg,
            "reason": msg,
        }

    # ===== THREAT RADAR SYNC STATUS =====
    def save_threat_sync_status(
        self,
        *,
        last_sync: str,
        new_threats_added: int = 0,
        status: str = "synced",
    ) -> Dict[str, Any]:
        """Persist the latest Threat Radar sync timestamp and count to SQLite."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO threat_sync_status (id, last_sync, sync_time, new_threats_added, status, updated_at)
                VALUES (1, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(id) DO UPDATE SET
                    last_sync = excluded.last_sync,
                    sync_time = excluded.sync_time,
                    new_threats_added = excluded.new_threats_added,
                    status = excluded.status,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (str(last_sync), str(last_sync), int(new_threats_added or 0), str(status or "synced")),
            )
            cursor.execute("SELECT last_sync, sync_time, new_threats_added, status FROM threat_sync_status WHERE id = 1")
            row = cursor.fetchone()
            return dict(row) if row else {
                "last_sync": str(last_sync),
                "sync_time": str(last_sync),
                "new_threats_added": int(new_threats_added or 0),
                "status": str(status or "synced"),
            }

    def get_threat_sync_status(self) -> Optional[Dict[str, Any]]:
        """Read latest persisted Threat Radar sync status from SQLite, if any."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT last_sync, sync_time, new_threats_added, status FROM threat_sync_status WHERE id = 1")
            row = cursor.fetchone()
            return dict(row) if row else None