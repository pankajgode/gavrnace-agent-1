# src/core/subagent_mapper.py - REPLACED VERSION

from .dynamic_subagent_discovery import DynamicSubAgentDiscovery
from typing import List, Dict

class SubagentMapper:
    """
    REPLACED: No more templates!
    Now uses DYNAMIC discovery from real sources
    """
    
    def __init__(self, db):
        self.db = db
        self.discovery = DynamicSubAgentDiscovery(db)
    
    def map_sub_agents(self, parent: Dict) -> List[Dict]:
        """
        Map sub-agents using REAL discovery (not templates!)
        
        Sources:
        1. Chrome extension tool events (REAL)
        2. Child processes (REAL)
        3. Framework hooks (REAL)
        4. Network traffic (REAL)
        """
        return self.discovery.discover(parent)
    
    def get_real_subagents(self, agent_id: str) -> List[Dict]:
        """Get already-discovered sub-agents from database"""
        return self.db.get_subagents(agent_id)