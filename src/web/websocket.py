# src/web/websocket.py - UPDATE THIS FILE

from flask_socketio import SocketIO, emit

class WebSocketManager:
    def __init__(self, app):
        self.socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')
        self._register_events()
    
    def _register_events(self):
        @self.socketio.on('connect')
        def handle_connect():
            print(f"🔌 Client connected: {request.sid}")
            emit('connected', {'status': 'ok'})
        
        @self.socketio.on('disconnect')
        def handle_disconnect():
            print(f"🔌 Client disconnected")
        
        @self.socketio.on('subscribe_agent')
        def handle_subscribe(data):
            emit('subscription_confirmed', {'agent_id': data.get('agent_id')})
    
    # These methods are called by extension_server.py
    def emit_agent_update(self, agent_data):
        self.socketio.emit('agent_discovered', agent_data, broadcast=True)
    
    def emit_subagent_update(self, data):
        self.socketio.emit('subagent_discovered', data, broadcast=True)
    
    def emit_tool_event(self, event_data):
        self.socketio.emit('tool_event', event_data, broadcast=True)
    
    def emit_action(self, action_data):
        self.socketio.emit('action_update', action_data, broadcast=True)
    
    def emit_alert(self, alert_data):
        self.socketio.emit('alert', alert_data, broadcast=True)
    
    def run(self, host='0.0.0.0', port=5001):
        self.socketio.run(self.app, host=host, port=port, 
                         allow_unsafe_werkzeug=True)