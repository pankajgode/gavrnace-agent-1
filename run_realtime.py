# run_realtime.py - REPLACED VERSION
# Connects to WebSocket server and displays REAL-TIME updates

import requests
import time
import json
from datetime import datetime

# Try to use socketio client
try:
    import socketio
    SOCKETIO_AVAILABLE = True
except ImportError:
    SOCKETIO_AVAILABLE = False
    print("⚠️ Install socketio: pip install python-socketio[client]")

SERVER_URL = 'http://localhost:5001'

# ============================================
# WEBSOCKET CLIENT (REAL-TIME)
# ============================================

if SOCKETIO_AVAILABLE:
    sio = socketio.Client()
    
    @sio.event
    def connect():
        print("✅ Connected to Guardian Agent WebSocket")
        sio.emit('subscribe_agent', {'agent_id': 'all'})
    
    @sio.event
    def disconnect():
        print("❌ Disconnected from WebSocket")
    
    @sio.on('agent_discovered')
    def on_agent(data):
        agent = data.get('agent', {})
        print(f"\n🆕 [AGENT] {agent.get('name')} ({agent.get('framework')})")
    
    @sio.on('subagent_discovered')
    def on_subagent(data):
        sub = data.get('subagent', {})
        print(f"  └── 🔧 [SUB] {sub.get('name')} | role: {sub.get('role')} | conf: {sub.get('confidence')}")
    
    @sio.on('tool_event')
    def on_tool_event(data):
        print(f"  └── ⚡ [TOOL] {data.get('sub_agent_name')} → {data.get('action_type')}")
    
    @sio.on('alert')
    def on_alert(data):
        print(f"\n🚨 [ALERT] {data.get('severity')} - {data.get('message')}")
    
    @sio.on('action_update')
    def on_action(data):
        print(f"  └── 📊 [ACTION] {data.get('action_type')} on {data.get('target')}")

# ============================================
# FALLBACK: POLLING (if socketio not available)
# ============================================

def display_polling():
    """Fallback: Poll the API every 2 seconds"""
    print("📊 Using polling mode (install python-socketio for real-time)")
    
    last_agent_count = 0
    last_subagent_count = 0
    
    while True:
        try:
            # Get stats
            stats = requests.get(f'{SERVER_URL}/api/stats', timeout=2).json()
            agents = requests.get(f'{SERVER_URL}/api/agents', timeout=2).json()
            
            print(f"\n{'='*70}")
            print(f"⏰ {datetime.now().strftime('%H:%M:%S')} | Agents: {stats['agents']} | Sub-agents: {stats['subagents']} | Alerts: {stats['pending_alerts']}")
            print('='*70)
            
            for agent in agents:
                print(f"\n🖥️  {agent['name']} ({agent.get('framework', 'unknown')})")
                for sub in agent.get('subagents', []):
                    print(f"   └── 🔧 {sub['name']} | {sub.get('role')} | conf: {sub.get('confidence', 0):.2f}")
                    if sub.get('last_action'):
                        print(f"        └── ⚡ {sub['last_action']} → {sub.get('last_target', '-')}")
            
            time.sleep(2)
            
        except Exception as e:
            print(f"⚠️ {e}")
            time.sleep(2)

# ============================================
# MAIN
# ============================================

def main():
    print("""
╔═══════════════════════════════════════════════════╗
║  🚀 GUARDIAN AGENT - REAL-TIME MONITOR            ║
║  Connecting to: http://localhost:5001             ║
╚═══════════════════════════════════════════════════╝
    """)
    
    if SOCKETIO_AVAILABLE:
        # Try WebSocket (REAL-TIME)
        try:
            sio.connect(SERVER_URL)
            print("✅ WebSocket connected - listening for updates...")
            print("Press Ctrl+C to stop\n")
            sio.wait()
        except Exception as e:
            print(f"⚠️ WebSocket failed: {e}")
            print("Falling back to polling mode...\n")
            display_polling()
    else:
        # Fallback to polling
        display_polling()

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\n👋 Stopped")
        if SOCKETIO_AVAILABLE:
            try:
                sio.disconnect()
            except:
                pass