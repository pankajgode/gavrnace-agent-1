"""
Simple Flask server to receive AI detections from Chrome extension
and integrate with Guardian Agent database
"""

import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.stderr.reconfigure(encoding='utf-8', errors='replace')

from flask import Flask, request, jsonify
from flask_cors import CORS
from datetime import datetime
import json
import os
import sqlite3
from pathlib import Path

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": ["http://localhost:5173"]}})

# Store detected models in memory (also saved to DB)
detected_models = []

# Canonical Database path (matches src/web/dashboard.py and Database default)
_ROOT_DIR = Path(__file__).resolve().parent
_env_db = os.getenv("GUARDIAN_DB")
DB_PATH = (
    Path(_env_db) if (_env_db and Path(_env_db).is_absolute())
    else (_ROOT_DIR / _env_db if _env_db else _ROOT_DIR / "guardian.db")
)

def _get_core_db():
    """Return core Database instance pointing at canonical DB_PATH."""
    from src.core.database import Database as CoreDB
    return CoreDB(str(DB_PATH))

def get_db_connection():
    """Get database connection"""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def _make_agent_id(model_name, tab_id=None):
    """Build strict tab-bound agent ID (agent_tab_{tab_id}) so SPA navigation never duplicates tabs."""
    if tab_id is not None and str(tab_id).strip() != '':
        return f"agent_tab_{tab_id}"
    slug = (model_name or 'unknown').lower().replace(' ', '_').replace('.', '_')
    return f"agent_{slug}"

def _broadcast_ws_event(event_name, payload):
    """Broadcast an event to the WebSocket server (port 5001) for real-time React UI updates."""
    try:
        import requests
        requests.post(
            "http://localhost:5001/api/ws/broadcast",
            json={"event": event_name, "payload": payload},
            timeout=2.0,
        )
    except Exception as ws_err:
        print(f"⚠️ WS Broadcast Error on {event_name}: {ws_err}")

def save_model_to_db(model_name, model_type, pid=0, process_name='Browser', url=None, tab_id=None, agent_id=None, title=''):
    """Save or update detected model in agents and ai_models tables via core Database. Returns (agent_id, agent_data, existed)."""
    try:
        db = _get_core_db()
        agent_id = agent_id or _make_agent_id(model_name, tab_id)
        try:
            model_pid = int(tab_id) if tab_id is not None else int(pid or 0)
        except (ValueError, TypeError):
            model_pid = int(pid or 0)
        now_iso = datetime.now().isoformat()
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT status, discovered_at FROM agents WHERE id = ?", (agent_id,))
            existing = cursor.fetchone()
            existed = existing is not None
            status = existing["status"] if existing and existing["status"] == "QUARANTINED" else "WORKING"
            discovered_at = existing["discovered_at"] if existing and existing["discovered_at"] else now_iso

            cursor.execute("""
                INSERT OR REPLACE INTO agents
                (id, name, type, pid, url, framework, confidence, status, discovered_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                agent_id,
                model_name,
                model_type or 'Browser',
                model_pid,
                url,
                process_name or 'Browser',
                0.95,
                status,
                discovered_at,
                now_iso,
            ))

            if existed and tab_id is not None:
                cursor.execute("""
                    UPDATE ai_models
                    SET model_name = ?, url = ?, last_seen = ?, status = ?
                    WHERE pid = ?
                """, (model_name, url or '', now_iso, status, model_pid))
                if cursor.rowcount == 0:
                    cursor.execute("""
                        INSERT OR REPLACE INTO ai_models
                        (model_name, model_type, pid, process_name, url, framework, status, discovered_at, first_detected, last_seen)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        model_name,
                        model_type or 'Browser',
                        model_pid,
                        process_name or 'Browser',
                        url or '',
                        process_name or 'Browser',
                        status,
                        discovered_at,
                        discovered_at,
                        now_iso,
                    ))
            else:
                cursor.execute("""
                    INSERT OR REPLACE INTO ai_models
                    (model_name, model_type, pid, process_name, url, framework, status, discovered_at, first_detected, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    model_name,
                    model_type or 'Browser',
                    model_pid,
                    process_name or 'Browser',
                    url or '',
                    process_name or 'Browser',
                    status,
                    discovered_at,
                    discovered_at,
                    now_iso,
                ))
            conn.commit()
        subagents = db.get_subagents(agent_id)
        agent_data = {
            'id': agent_id,
            'name': model_name,
            'type': model_type or 'Browser',
            'pid': model_pid,
            'url': url,
            'title': title or '',
            'framework': process_name or 'Browser',
            'confidence': 0.95,
            'status': status,
            'discovered_at': discovered_at,
            'updated_at': now_iso,
            'subagents': subagents,
        }
        print(f"[EXTENSION] {'Updated' if existed else 'Saved'} {model_name} (id={agent_id}) in DB", flush=True)
        return agent_id, agent_data, existed
    except Exception as e:
        print(f"⚠️ DB Error: {e}", flush=True)
        return None, None, False

def add_suspicious_activity(model_id, description, permission, risk_level):
    """Add suspicious activity to database."""
    try:
        db = _get_core_db()
        db.add_suspicious_activity(model_id, description, permission, risk_level)
        return True
    except Exception as e:
        print(f"⚠️ DB Error: {e}")
        return False

def save_permissions_for_model(model_id, model_name, permissions):
    """Save permission rows using core Database."""
    try:
        db = _get_core_db()
        for perm_type, resource, action, is_auth in permissions:
            db.save_permission(model_id, perm_type, resource, action, is_auth)
            if not is_auth:
                add_suspicious_activity(
                    model_id,
                    f"Unauthorized: {action} attempted by {model_name}",
                    action,
                    'high',
                )
        return True
    except Exception as e:
        print(f"⚠️ DB Error: {e}")
        return False

@app.route('/api/detect', methods=['POST'])
def detect_ai():
    """Receive AI detection from browser extension"""
    try:
        data = request.json
        action = data.get('action', 'add')
        model_name = data.get('model_name')
        url = data.get('url')
        title = data.get('title', '')
        tab_id = data.get('tab_id')
        
        if not model_name:
            return jsonify({'status': 'error', 'message': 'No model name provided'}), 400
            
        global detected_models
        if action == 'remove':
            was_present = (
                any(m.get('tab_id') == tab_id for m in detected_models)
                if tab_id is not None
                else any(m.get('model_name') == model_name and m.get('url') == url for m in detected_models)
            )
            if tab_id is not None:
                detected_models = [m for m in detected_models if m.get('tab_id') != tab_id]
            else:
                detected_models = [
                    m for m in detected_models
                    if not (m.get('model_name') == model_name and m.get('url') == url)
                ]
            if was_present:
                print(f"❌ AI Removed: {model_name} (tab {tab_id})")

            # Immediately delete ONLY the matching tab/agent from database to eliminate Ghost Agents
            agent_id = _make_agent_id(model_name, tab_id) if (model_name or tab_id is not None) else None
            try:
                db = _get_core_db()
                with db.get_connection() as conn:
                    cursor = conn.cursor()
                    if not agent_id and url:
                        cursor.execute("SELECT id FROM agents WHERE url = ?", (url,))
                        row = cursor.fetchone()
                        if row:
                            agent_id = row[0]
                    if tab_id is not None and agent_id:
                        try:
                            tab_pid = int(tab_id)
                        except (ValueError, TypeError):
                            tab_pid = None
                        cursor.execute("DELETE FROM subagents WHERE agent_id = ?", (agent_id,))
                        cursor.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
                        if tab_pid is not None:
                            cursor.execute("DELETE FROM ai_models WHERE pid = ?", (tab_pid,))
                    else:
                        if agent_id:
                            cursor.execute("DELETE FROM subagents WHERE agent_id = ?", (agent_id,))
                            cursor.execute("DELETE FROM agents WHERE id = ? OR name LIKE ?", (agent_id, f"%{model_name}%"))
                            cursor.execute("DELETE FROM ai_models WHERE model_name = ?", (model_name,))
                        if url:
                            cursor.execute("DELETE FROM subagents WHERE agent_id IN (SELECT id FROM agents WHERE url = ?)", (url,))
                            cursor.execute("DELETE FROM agents WHERE url = ?", (url,))
                            cursor.execute("DELETE FROM ai_models WHERE url = ?", (url,))
                    conn.commit()
            except Exception as db_err:
                print(f"⚠️ DB Error on remove: {db_err}")

            # Broadcast agent_removed event to WebSocket server
            _broadcast_ws_event("agent_removed", {
                "agent_id": agent_id,
                "url": None if tab_id is not None else url,
                "tab_id": tab_id,
            })

            return jsonify({
                'status': 'success', 
                'message': f'AI removed: {model_name}',
                'total': len(detected_models)
            })
        
        # BEFORE saving to DB, check detected_models for an existing entry with the exact same tab_id
        existing_entry = None
        if tab_id is not None:
            for m in detected_models:
                if m.get('tab_id') == tab_id:
                    existing_entry = m
                    break
        else:
            for m in detected_models:
                if m.get('model_name') == model_name and m.get('url') == url:
                    existing_entry = m
                    break

        if existing_entry is not None:
            url_changed = (existing_entry.get('url') != url)
            existing_entry['url'] = url
            existing_entry['title'] = title
            existing_entry['timestamp'] = datetime.now().isoformat()
            agent_id = existing_entry.get('agent_id') or _make_agent_id(model_name, tab_id)
            existing_entry['agent_id'] = agent_id
            already_detected = True
        else:
            url_changed = False
            agent_id = _make_agent_id(model_name, tab_id)
            model_info = {
                'agent_id': agent_id,
                'model_name': model_name,
                'type': 'Browser',
                'url': url,
                'title': title,
                'timestamp': datetime.now().isoformat(),
                'tab_id': tab_id
            }
            detected_models.append(model_info)
            already_detected = False

        # Persist or update existing row using the fixed tab-bound agent_id
        model_id, agent_data, existed_in_db = save_model_to_db(
            model_name, 'Browser', 0, 'Browser', url=url, tab_id=tab_id, agent_id=agent_id, title=title
        )

        if not already_detected or not existed_in_db or url_changed:
            if agent_data:
                _broadcast_ws_event("agent_discovered", {"agent": agent_data})

            if model_id and not already_detected:
                # Log tool event for sub-agent discovery
                try:
                    core_db = _get_core_db()
                    core_db.save_tool_event({
                        'agent_id': model_id,
                        'sub_agent_name': 'sentinel',
                        'tool_name': model_name.lower(),
                        'action_type': 'browser_detect',
                        'target': url or title or model_name,
                    })
                except Exception:
                    pass

                # Add sample permissions for demo
                if 'chatgpt' in model_name.lower() or 'gpt' in model_name.lower():
                    permissions = [
                        ('read', 'database', 'read:database', False),
                        ('read', 'files', 'read:files', True),
                        ('write', 'email', 'send:email', False),
                    ]
                elif 'claude' in model_name.lower():
                    permissions = [
                        ('read', 'database', 'read:database', True),
                        ('write', 'files', 'write:files', False),
                        ('execute', 'code', 'execute:code', False),
                    ]
                elif 'gemini' in model_name.lower() or 'bard' in model_name.lower():
                    permissions = [
                        ('read', 'database', 'read:database', True),
                        ('read', 'cloud', 'read:cloud', True),
                    ]
                else:
                    permissions = [
                        ('read', 'database', 'read:database', True),
                        ('write', 'email', 'send:email', False),
                    ]

                save_permissions_for_model(model_id, model_name, permissions)

            print(f"\n✅ AI Detected: {model_name}")
            print(f"   URL: {url}")
            print(f"   Total detected: {len(detected_models)}")
            print(f"   Saved to database: {'Yes' if model_id else 'No'}")
        
        return jsonify({
            'status': 'success', 
            'message': f'AI detected: {model_name}',
            'total': len(detected_models)
        })
        
    except Exception as e:
        print(f"❌ Error: {e}")
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/models', methods=['GET'])
def get_models():
    """Get all detected models from memory"""
    return jsonify({
        'models': detected_models,
        'total': len(detected_models)
    })

@app.route('/api/models/db', methods=['GET'])
def get_models_from_db():
    """Get all models from database"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT id, model_name, model_type, pid, process_name, 
                   first_detected, last_seen, status
            FROM ai_models
            WHERE status = 'active'
            ORDER BY last_seen DESC
        ''')
        
        results = cursor.fetchall()
        conn.close()
        
        models = []
        for row in results:
            models.append({
                'id': row['id'],
                'model_name': row['model_name'],
                'model_type': row['model_type'],
                'pid': row['pid'],
                'process_name': row['process_name'],
                'first_detected': row['first_detected'],
                'last_seen': row['last_seen'],
                'status': row['status']
            })
        
        return jsonify({'models': models, 'total': len(models)})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/clear', methods=['POST'])
def clear_models():
    """Clear detected models from memory (not database)"""
    detected_models.clear()
    return jsonify({
        'status': 'success', 
        'message': 'Cleared all models from memory',
        'total': 0
    })

@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint for orchestrator readiness probe."""
    return jsonify({
        'status': 'ok',
        'service': 'extension',
        'detected_models': len(detected_models),
        'timestamp': datetime.now().isoformat(),
    }), 200


@app.route('/api/status', methods=['GET'])
def status():
    """Server status"""
    return jsonify({
        'status': 'running',
        'detected_models': len(detected_models),
        'timestamp': datetime.now().isoformat()
    })

@app.route('/')
def home():
    """Home page"""
    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <style>
            body {{ font-family: Arial, sans-serif; background: #0d1117; color: #c9d1d9; padding: 20px; }}
            h1 {{ color: #58a6ff; }}
            .container {{ max-width: 800px; margin: 0 auto; }}
            .card {{ background: #161b22; padding: 20px; border-radius: 8px; margin: 10px 0; }}
            .model {{ border-left: 3px solid #58a6ff; padding: 10px; margin: 5px 0; background: #0d1117; }}
            .model-name {{ color: #58a6ff; font-weight: bold; }}
            .model-url {{ color: #8b949e; font-size: 12px; }}
            .count {{ background: #238636; padding: 2px 10px; border-radius: 10px; }}
            .btn {{ background: #238636; color: white; padding: 8px 16px; border: none; border-radius: 4px; cursor: pointer; }}
            .btn:hover {{ background: #2ea043; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🛡️ Guardian AI Detector Server</h1>
            <div class="card">
                <h3>📊 Status <span class="count">{len(detected_models)}</span></h3>
                <p>Server running at: <code>http://localhost:5000</code></p>
                <p>Detected models: <strong>{len(detected_models)}</strong></p>
                <button class="btn" onclick="clearModels()">🗑️ Clear Memory</button>
            </div>
            
            <div class="card">
                <h3>🤖 Detected AI Models</h3>
                {'<p style="color: #8b949e;">No models detected yet. Open ChatGPT, Claude, or Gemini in your browser.</p>' if not detected_models else ''}
                {''.join(f'''
                <div class="model">
                    <div class="model-name">🤖 {m['model_name']}</div>
                    <div class="model-url">📍 {m['url']}</div>
                    <div style="font-size: 11px; color: #8b949e;">🕐 {m['timestamp'][:19]}</div>
                </div>
                ''' for m in detected_models)}
            </div>
            
            <div class="card">
                <h3>🔗 Endpoints</h3>
                <ul>
                    <li><code>GET /</code> - This page</li>
                    <li><code>POST /api/detect</code> - Send AI detection</li>
                    <li><code>GET /api/models</code> - Get detected models (JSON)</li>
                    <li><code>GET /api/models/db</code> - Get models from database</li>
                    <li><code>POST /api/clear</code> - Clear memory</li>
                    <li><code>GET /api/status</code> - Server status</li>
                </ul>
            </div>
        </div>
        
        <script>
            function clearModels() {{
                fetch('/api/clear', {{ method: 'POST' }})
                    .then(() => location.reload());
            }}
            
            // Auto-refresh every 5 seconds
            setInterval(() => location.reload(), 5000);
        </script>
    </body>
    </html>
    """

if __name__ == '__main__':
    print("""
╔═══════════════════════════════════════════════════════════════════╗
║  🛡️ Guardian AI Detector Server                                 ║
║                                                                   ║
║  🌐 Running on: http://localhost:5000                            ║
║  📡 Waiting for Chrome extension to send detections...           ║
║                                                                   ║
║  🔗 Endpoints:                                                   ║
║     GET  /               - Web interface                         ║
║     POST /api/detect     - Receive AI detection                  ║
║     GET  /api/models     - Get detected models (JSON)            ║
║     GET  /api/models/db  - Get models from database              ║
║     POST /api/clear      - Clear memory                         ║
║                                                                   ║
║  💡 Open your browser and go to: http://localhost:5000           ║
╚═══════════════════════════════════════════════════════════════════╝
    """)
    app.run(host='localhost', port=5000, debug=True, use_reloader=False)