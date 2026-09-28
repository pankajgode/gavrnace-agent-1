# src/web/realtime_websocket.py

from flask_socketio import SocketIO, emit
from flask import Flask
import threading
import time

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Active clients
clients = {}

@socketio.on('connect')
def handle_connect():
    """Client connected"""
    clients[request.sid] = {
        'subscribed_agents': [],
        'connected_at': time.time()
    }
    emit('connected', {'status': 'ok', 'sid': request.sid})
    print(f"🔌 Client connected: {request.sid}")

@socketio.on('disconnect')
def handle_disconnect():
    """Client disconnected"""
    if request.sid in clients:
        del clients[request.sid]
    print(f"🔌 Client disconnected: {request.sid}")

@socketio.on('subscribe')
def handle_subscribe(data):
    """Subscribe to agent updates"""
    agent_id = data.get('agent_id')
    if request.sid in clients:
        clients[request.sid]['subscribed_agents'].append(agent_id)
        emit('subscribed', {'agent_id': agent_id})
        print(f"📡 Client {request.sid} subscribed to {agent_id}")

def broadcast_agent_update(agent_data):
    """Broadcast agent update to ALL clients (REAL-TIME)"""
    socketio.emit('agent_update', agent_data, broadcast=True)

def broadcast_subagent_update(subagent_data):
    """Broadcast sub-agent update"""
    socketio.emit('subagent_update', subagent_data, broadcast=True)

def broadcast_action(action_data):
    """Broadcast action"""
    socketio.emit('action_update', action_data, broadcast=True)

def broadcast_alert(alert_data):
    """Broadcast alert"""
    socketio.emit('alert', alert_data, broadcast=True)

def start_websocket_server(port=5001):
    """Start WebSocket server in background thread"""
    def run():
        socketio.run(app, host='0.0.0.0', port=port, debug=False, 
                     allow_unsafe_werkzeug=True)
    
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    print(f"✅ WebSocket server started on port {port}")