# src/core/database.py
import sqlite3
import json
from contextlib import contextmanager
from datetime import datetime
from typing import Dict, List, Optional


class Database:
    def __init__(self, db_path: str = "guardian.db"):
        self.db_path = db_path
        self.init_tables()

    @contextmanager
    def get_connection(self):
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
        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Existing tables
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS agents (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    type TEXT NOT NULL,
                    pid INTEGER,
                    url TEXT,
                    framework TEXT DEFAULT 'browser',
                    confidence REAL DEFAULT 0.0,
                    status TEXT DEFAULT 'WORKING',
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS subagents (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    permissions TEXT,
                    confidence REAL DEFAULT 0.0,
                    discovered_by TEXT,
                    status TEXT DEFAULT 'WORKING',
                    last_action TEXT,
                    last_target TEXT,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS tool_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    sub_agent_name TEXT,
                    tool_name TEXT,
                    action_type TEXT,
                    target TEXT,
                    session_id INTEGER,
                    risk_score INTEGER DEFAULT 0,
                    is_suspicious BOOLEAN DEFAULT 0,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # NEW: Session tracking
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS agent_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    agent_name TEXT,
                    session_start TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    session_end TIMESTAMP,
                    duration_sec INTEGER DEFAULT 0,
                    last_heartbeat TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    suspicious_count INTEGER DEFAULT 0,
                    status TEXT DEFAULT 'ACTIVE'
                )
            """)

            # NEW: Suspicious events log
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS suspicious_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT,
                    agent_name TEXT,
                    sub_agent TEXT,
                    action TEXT,
                    target TEXT,
                    severity TEXT,
                    reason TEXT,
                    action_taken TEXT DEFAULT 'LOGGED',
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT,
                    subagent_id TEXT,
                    alert_type TEXT,
                    severity TEXT,
                    risk_score INTEGER,
                    message TEXT,
                    status TEXT DEFAULT 'NEW',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # Indexes
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_tool_events_agent ON tool_events(agent_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_tool_events_time ON tool_events(timestamp)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_agent ON agent_sessions(agent_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_time ON agent_sessions(session_start)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_suspicious_time ON suspicious_events(timestamp)")

            print("✅ Database initialized with all tables")

    # ============================================
    # AGENT METHODS
    # ============================================
    def save_agent(self, data: Dict) -> str:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO agents (id, name, type, pid, url, framework, confidence, status, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                ON CONFLICT(id) DO UPDATE SET
                    last_seen = CURRENT_TIMESTAMP,
                    pid = excluded.pid,
                    url = excluded.url,
                    status = 'WORKING'
            """, (
                data['id'], data['name'], data.get('type', 'browser'),
                data.get('pid', 0), data.get('url', ''),
                data.get('framework', 'browser'),
                data.get('confidence', 0.95),
                data.get('status', 'WORKING')
            ))
            return data['id']

    def get_agents(self, status: Optional[str] = None) -> List[Dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if status:
                cursor.execute("SELECT * FROM agents WHERE status = ? ORDER BY name", (status,))
            else:
                cursor.execute("SELECT * FROM agents ORDER BY name")
            return [dict(r) for r in cursor.fetchall()]

    def get_agent(self, agent_id: str) -> Optional[Dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM agents WHERE id = ?", (agent_id,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def mark_all_agents_closed(self):
        """On server startup, mark all as CLOSED and close open sessions"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE agents SET status = 'CLOSED'")
            cursor.execute("""
                UPDATE agent_sessions 
                SET status = 'COMPLETED',
                    session_end = CURRENT_TIMESTAMP,
                    duration_sec = CAST((julianday(CURRENT_TIMESTAMP) - julianday(session_start)) * 86400 AS INTEGER)
                WHERE status = 'ACTIVE'
            """)

    # ============================================
    # SESSION TRACKING (NEW)
    # ============================================
    def start_or_update_session(self, agent_id: str, agent_name: str) -> int:
        """Start a new session OR update heartbeat for existing"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Check if there's an active session
            cursor.execute("""
                SELECT id FROM agent_sessions
                WHERE agent_id = ? AND status = 'ACTIVE'
                AND (strftime('%s', 'now') - strftime('%s', last_heartbeat)) < 60
                ORDER BY id DESC LIMIT 1
            """, (agent_id,))
            row = cursor.fetchone()
            
            if row:
                # Update heartbeat + duration
                session_id = row['id']
                cursor.execute("""
                    UPDATE agent_sessions
                    SET last_heartbeat = CURRENT_TIMESTAMP,
                        duration_sec = CAST((julianday(CURRENT_TIMESTAMP) - julianday(session_start)) * 86400 AS INTEGER)
                    WHERE id = ?
                """, (session_id,))
                return session_id
            else:
                # Start new session
                cursor.execute("""
                    INSERT INTO agent_sessions (agent_id, agent_name, status)
                    VALUES (?, ?, 'ACTIVE')
                """, (agent_id, agent_name))
                return cursor.lastrowid

    def close_stale_sessions(self, timeout_seconds: int = 60):
        """Close sessions that haven't had a heartbeat"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE agent_sessions
                SET status = 'COMPLETED',
                    session_end = last_heartbeat,
                    duration_sec = CAST((julianday(last_heartbeat) - julianday(session_start)) * 86400 AS INTEGER)
                WHERE status = 'ACTIVE'
                AND (strftime('%s', 'now') - strftime('%s', last_heartbeat)) > ?
            """, (timeout_seconds,))

    # ============================================
    # TOOL EVENTS
    # ============================================
    def save_tool_event(self, data: Dict) -> int:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO tool_events 
                (agent_id, sub_agent_name, tool_name, action_type, target, session_id, risk_score, is_suspicious)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                data['agent_id'],
                data.get('sub_agent_name', 'unknown'),
                data.get('tool_name', 'unknown'),
                data.get('action_type', 'unknown'),
                data.get('target', ''),
                data.get('session_id'),
                data.get('risk_score', 0),
                data.get('is_suspicious', 0)
            ))
            return cursor.lastrowid

    def get_subagents(self, agent_id: str) -> List[Dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT sub_agent_name as name, action_type, target,
                       COUNT(*) as event_count, MAX(timestamp) as last_seen
                FROM tool_events
                WHERE agent_id = ? AND sub_agent_name IS NOT NULL AND sub_agent_name != ''
                GROUP BY sub_agent_name
                ORDER BY last_seen DESC
            """, (agent_id,))
            
            subagents = []
            for row in cursor.fetchall():
                action = (row['action_type'] or '').lower()
                role = 'worker'
                for keyword, r in [('execute','executor'),('search','searcher'),
                                   ('read','reader'),('write','writer'),('send','sender'),
                                   ('call','caller'),('analyze','analyst')]:
                    if keyword in action:
                        role = r
                        break
                
                subagents.append({
                    'id': f"sub_{row['name']}_{agent_id}",
                    'agent_id': agent_id,
                    'name': row['name'],
                    'role': role,
                    'confidence': min(0.95, 0.5 + (row['event_count'] / 20)),
                    'last_action': row['action_type'],
                    'last_target': row['target'],
                    'event_count': row['event_count'],
                    'last_seen': row['last_seen'],
                    'status': 'WORKING'
                })
            return subagents

    # ============================================
    # SUSPICIOUS EVENTS (NEW)
    # ============================================
    def save_suspicious_event(self, data: Dict) -> int:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO suspicious_events
                (agent_id, agent_name, sub_agent, action, target, severity, reason, action_taken)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                data.get('agent_id'), data.get('agent_name'),
                data.get('sub_agent'), data.get('action'),
                data.get('target'), data.get('severity', 'MEDIUM'),
                data.get('reason', ''), data.get('action_taken', 'LOGGED')
            ))
            return cursor.lastrowid

    def get_suspicious_events(self, range_days: int = 7, agent_id: Optional[str] = None) -> List[Dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = """
                SELECT * FROM suspicious_events
                WHERE timestamp > datetime('now', '-' || ? || ' days')
            """
            params = [range_days]
            if agent_id:
                query += " AND agent_id = ?"
                params.append(agent_id)
            query += " ORDER BY timestamp DESC LIMIT 200"
            cursor.execute(query, params)
            return [dict(r) for r in cursor.fetchall()]

    # ============================================
    # HISTORY / SCREEN TIME (NEW)
    # ============================================
    def get_session_history(self, range_days: int = 7, agent_id: Optional[str] = None) -> List[Dict]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            query = """
                SELECT * FROM agent_sessions
                WHERE session_start > datetime('now', '-' || ? || ' days')
            """
            params = [range_days]
            if agent_id:
                query += " AND agent_id = ?"
                params.append(agent_id)
            query += " ORDER BY session_start DESC LIMIT 500"
            cursor.execute(query, params)
            return [dict(r) for r in cursor.fetchall()]

    def get_screentime_summary(self, range_days: int = 7) -> List[Dict]:
        """Total time per agent for the range"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT 
                    agent_name,
                    COUNT(*) as session_count,
                    SUM(duration_sec) as total_seconds,
                    AVG(duration_sec) as avg_seconds,
                    MAX(duration_sec) as longest_seconds
                FROM agent_sessions
                WHERE session_start > datetime('now', '-' || ? || ' days')
                GROUP BY agent_name
                ORDER BY total_seconds DESC
            """, (range_days,))
            return [dict(r) for r in cursor.fetchall()]

    def get_suspicious_timeline(self, range_days: int = 7) -> List[Dict]:
        """Daily counts of suspicious events"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT 
                    DATE(timestamp) as date,
                    COUNT(*) as count,
                    SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) as critical_count,
                    SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END) as high_count
                FROM suspicious_events
                WHERE timestamp > datetime('now', '-' || ? || ' days')
                GROUP BY DATE(timestamp)
                ORDER BY date DESC
            """, (range_days,))
            return [dict(r) for r in cursor.fetchall()]

    # ============================================
    # CLEAR DATA (Manual Delete)
    # ============================================
    def clear_data(self, mode: str) -> Dict:
        """mode: 'all' | 'sessions' | 'events' | 'old_sessions'"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            result = {}
            
            if mode == 'all':
                cursor.execute("DELETE FROM agents")
                cursor.execute("DELETE FROM subagents")
                cursor.execute("DELETE FROM tool_events")
                cursor.execute("DELETE FROM agent_sessions")
                cursor.execute("DELETE FROM suspicious_events")
                cursor.execute("DELETE FROM alerts")
                result['message'] = 'All data cleared'
            
            elif mode == 'sessions':
                cursor.execute("DELETE FROM agent_sessions")
                cursor.execute("DELETE FROM tool_events")
                result['message'] = 'All sessions cleared'
            
            elif mode == 'old_sessions':
                cursor.execute("""
                    DELETE FROM agent_sessions 
                    WHERE session_start < datetime('now', '-7 days')
                """)
                result['message'] = 'Sessions older than 7 days cleared'
            
            elif mode == 'suspicious':
                cursor.execute("DELETE FROM suspicious_events")
                result['message'] = 'Suspicious events cleared'
            
            result['rows_affected'] = cursor.rowcount
            return result

    # ============================================
    # STATS
    # ============================================
    def get_stats(self) -> Dict:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            cursor.execute("SELECT COUNT(*) as c FROM agents WHERE status = 'WORKING'")
            agents = cursor.fetchone()['c']
            
            cursor.execute("""
                SELECT COUNT(DISTINCT agent_id || ':' || sub_agent_name) as c 
                FROM tool_events WHERE sub_agent_name IS NOT NULL
            """)
            subagents = cursor.fetchone()['c']
            
            cursor.execute("SELECT COUNT(*) as c FROM suspicious_events WHERE DATE(timestamp) = DATE('now')")
            today_suspicious = cursor.fetchone()['c']
            
            return {
                'agents': agents,
                'subagents': subagents,
                'pending_alerts': today_suspicious
            }