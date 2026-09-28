# extension_server.py
import threading
import time
from datetime import datetime
from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
from src.core.database import Database
from src.core.system_discovery import SystemAgentDiscovery

app = Flask(__name__)
app.config['SECRET_KEY'] = 'guardian-secret-key'
CORS(app)

db = Database()
system_discovery = SystemAgentDiscovery(db)

# On startup: mark all as CLOSED so dashboard starts fresh
db.mark_all_agents_closed()
print("🔄 All previous agents marked CLOSED - waiting for rediscovery")


@app.route('/')
def index():
    return render_template('index.html')


# ============================================
# MAIN AGENT DETECTION
# ============================================
@app.route('/api/detect', methods=['POST', 'OPTIONS'])
def detect():
    if request.method == 'OPTIONS':
        return jsonify({'status': 'ok'}), 200
    try:
        data = request.json
        name = (data.get('model_name') or '').strip()
        if not name or name == 'Unknown':
            return jsonify({'status': 'ignored'}), 200

        agent_id = f"browser_{name}_0"
        db.save_agent({
            'id': agent_id, 'name': name, 'type': 'browser',
            'pid': 0, 'url': data.get('url', ''),
            'framework': 'browser', 'confidence': 0.95, 'status': 'WORKING'
        })
        return jsonify({'status': 'success'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ============================================
# SYNC (mark closed browsers)
# ============================================
@app.route('/api/sync', methods=['POST', 'OPTIONS'])
def sync_agents():
    if request.method == 'OPTIONS':
        return jsonify({'status': 'ok'}), 200
    try:
        active = set(request.json.get('active_agents', []))
        with db.get_connection() as conn:
            cur = conn.cursor()
            for a in db.get_agents():
                if a['type'] != 'browser':
                    continue
                if a['name'] in active:
                    cur.execute("UPDATE agents SET status='WORKING' WHERE id=?", (a['id'],))
                else:
                    cur.execute("UPDATE agents SET status='CLOSED' WHERE id=?", (a['id'],))
        return jsonify({'status': 'synced'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ============================================
# TOOL EVENTS (with session link)
# ============================================
@app.route('/api/tool_event', methods=['POST', 'OPTIONS'])
def tool_event():
    if request.method == 'OPTIONS':
        return jsonify({'status': 'ok'}), 200
    try:
        data = request.json
        agent_id = data.get('agent_id', 'unknown')

        # Get or create session
        agent = db.get_agent(agent_id)
        session_id = None
        if agent:
            session_id = db.start_or_update_session(agent_id, agent['name'])

        db.save_tool_event({
            'agent_id': agent_id,
            'sub_agent_name': data.get('sub_agent_name', 'unknown'),
            'tool_name': data.get('tool_name', 'unknown'),
            'action_type': data.get('action_type', 'unknown'),
            'target': data.get('target', ''),
            'session_id': session_id
        })
        print(f"🔧 {data.get('sub_agent_name')} → {data.get('action_type')}")
        return jsonify({'status': 'recorded'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ============================================
# API - Agents & Stats
# ============================================
@app.route('/api/agents', methods=['GET'])
def list_agents():
    agents = db.get_agents()
    for a in agents:
        a['subagents'] = db.get_subagents(a['id'])
    return jsonify(agents)


@app.route('/api/stats', methods=['GET'])
def get_stats():
    return jsonify(db.get_stats())


# ============================================
# API - History & Screen Time (NEW)
# ============================================
@app.route('/api/screentime', methods=['GET'])
def screentime():
    days = int(request.args.get('days', 7))
    return jsonify(db.get_screentime_summary(days))


@app.route('/api/sessions', methods=['GET'])
def sessions():
    days = int(request.args.get('days', 7))
    agent_id = request.args.get('agent_id')
    return jsonify(db.get_session_history(days, agent_id))


@app.route('/api/suspicious', methods=['GET'])
def suspicious():
    days = int(request.args.get('days', 7))
    agent_id = request.args.get('agent_id')
    return jsonify(db.get_suspicious_events(days, agent_id))


@app.route('/api/suspicious/timeline', methods=['GET'])
def suspicious_timeline():
    days = int(request.args.get('days', 7))
    return jsonify(db.get_suspicious_timeline(days))


# ============================================
# API - Clear Data (Manual Delete)
# ============================================
@app.route('/api/clear', methods=['POST', 'OPTIONS'])
def clear_data():
    if request.method == 'OPTIONS':
        return jsonify({'status': 'ok'}), 200
    mode = request.json.get('mode', 'all')
    result = db.clear_data(mode)
    print(f"🗑️ Cleared: {result['message']}")
    return jsonify(result)


# ============================================
# BACKGROUND - System discovery + session heartbeats
# ============================================
def system_discovery_loop():
    print("🖥️ System discovery + session heartbeat started")
    while True:
        try:
            agents = system_discovery.discover()
            if agents:
                names = [a['name'] for a in agents]
                print(f"🖥️ System: {', '.join(names)}")
                
                # Heartbeat for each active system agent
                for a in agents:
                    db.start_or_update_session(a['id'], a['name'])
            
            # Close stale sessions (no heartbeat in 60s)
            db.close_stale_sessions(timeout_seconds=60)
            
            time.sleep(10)
        except Exception as e:
            print(f"⚠️ Error: {e}")
            time.sleep(15)

threading.Thread(target=system_discovery_loop, daemon=True).start()


if __name__ == '__main__':
    print("""
╔══════════════════════════════════════════════════════════════╗
║  🚀 GUARDIAN AGENT - With History Tracking                   ║
║  🌐 http://localhost:5001                                    ║
╚══════════════════════════════════════════════════════════════╝
    """)
    app.run(host='0.0.0.0', port=5001, debug=True)