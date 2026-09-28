# test_discovery.py
from src.core.database import Database
from src.core.system_discovery import SystemAgentDiscovery

print("Step 1: Imports OK")

db = Database()
print("Step 2: Database initialized")

discovery = SystemAgentDiscovery(db)
print("Step 3: Discovery object created")

agents = discovery.discover()
print("Step 4: Discovery complete")
print(f"\nFound {len(agents)} system agents:")

for a in agents:
    print(f"  - {a['name']} (PID: {a['pid']})")