import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

import sqlite3
import json
from contextlib import contextmanager
from datetime import datetime
from typing import Dict, List, Optional, Any
import os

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

            # ===== CREATE INDEXES =====
            try:
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_actions_agent ON actions(agent_id)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_actions_timestamp ON actions(timestamp)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_tool_events_agent ON tool_events(agent_id)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_tool_events_timestamp ON tool_events(timestamp)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_agent ON alerts(agent_id)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_subagents_agent ON subagents(agent_id)")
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
        """Save sub-agent with proper error handling"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO subagents 
                (id, agent_id, name, role, permissions, confidence, discovered_by, status, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                subagent_data['id'],
                subagent_data['agent_id'],
                subagent_data['name'],
                subagent_data['role'],
                json.dumps(subagent_data.get('permissions', [])),
                subagent_data.get('confidence', 0.0),
                subagent_data['discovered_by'],
                subagent_data.get('status', 'WORKING'),
                datetime.now()
            ))
            return subagent_data['id']
    
    def get_subagents(self, agent_id: str) -> List[Dict]:
        """Get all sub-agents for an agent"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM subagents 
                WHERE agent_id = ? AND status = 'WORKING'
                ORDER BY confidence DESC
            """, (agent_id,))
            results = cursor.fetchall()
            subagents = []
            for row in results:
                row_dict = dict(row)
                if row_dict.get('permissions'):
                    row_dict['permissions'] = json.loads(row_dict['permissions'])
                subagents.append(row_dict)
            return subagents
    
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
                (agent_id, subagent_id, alert_type, severity, risk_score, message, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                alert_data['agent_id'],
                alert_data.get('subagent_id'),
                alert_data['alert_type'],
                alert_data['severity'],
                alert_data['risk_score'],
                alert_data.get('message'),
                alert_data.get('status', 'NEW')
            ))
            return cursor.lastrowid
    
    def get_alerts(self, status: Optional[str] = None, agent_id: Optional[str] = None, unacknowledged_only: bool = False, limit: Optional[int] = None, **kwargs) -> List[Dict]:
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

    def save_permission(self, model_id: Any, permission_type: Optional[str] = None, resource: Optional[str] = None, action: Optional[str] = None, is_authorized: bool = True):
        if isinstance(model_id, dict):
            data = model_id
            m_id = data.get("model_id") or data.get("agent_id")
            p_type = data.get("permission_type") or data.get("type") or "tool"
            res = data.get("resource") or data.get("tool_name") or "*"
            act = data.get("action") or "allow"
            is_auth = data.get("is_authorized", True)
        else:
            m_id = model_id
            p_type = permission_type or "tool"
            res = resource or "*"
            act = action or "allow"
            is_auth = is_authorized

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
            cursor.execute("""
                INSERT INTO permissions (model_id, permission_type, resource, action, is_authorized)
                VALUES (?, ?, ?, ?, ?)
            """, (str(m_id), p_type, res, act, 1 if is_auth else 0))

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