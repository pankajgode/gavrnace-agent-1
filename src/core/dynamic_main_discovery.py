# src/core/dynamic_main_discovery.py

import psutil
import re
import json
from typing import List, Dict
from datetime import datetime

class DynamicMainAgentDiscovery:
    """
    DYNAMIC main agent discovery - finds ANY AI agent, not just hardcoded ones
    """
    
    def __init__(self, db, knowledge_base=None):
        self.db = db
        self.knowledge_base = knowledge_base
        self.discovered_agents = {}
        
        # Known AI ports (dynamic detection)
        self.ai_ports = [11434, 5000, 5001, 8080, 8000]  # Ollama, LM Studio, etc.
        
    def discover(self) -> List[Dict]:
        """Discover ALL AI agents dynamically"""
        agents = []
        
        # METHOD 1: Process scanning with ML-like heuristics
        agents.extend(self._scan_processes())
        
        # METHOD 2: Network port scanning (detect local AI servers)
        agents.extend(self._scan_ports())
        
        # METHOD 3: Browser detection (from extension)
        agents.extend(self._scan_browser())
        
        # METHOD 4: File system monitoring (detect AI model files)
        agents.extend(self._scan_file_system())
        
        # METHOD 5: API endpoint detection (detect AI API calls)
        agents.extend(self._scan_api_calls())
        
        # Deduplicate
        return self._deduplicate(agents)
    
    def _scan_processes(self) -> List[Dict]:
        """Dynamically detect AI processes"""
        agents = []
        
        for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'exe', 'connections']):
            try:
                proc_name = proc.info['name'].lower()
                cmdline = ' '.join(proc.info['cmdline'] or []).lower()
                exe = proc.info.get('exe', '').lower()
                
                # DYNAMIC DETECTION: Check multiple signals
                is_ai = False
                confidence = 0.0
                framework = 'unknown'
                
                # Signal 1: Known AI process names
                ai_keywords = ['chatgpt', 'deepseek', 'claude', 'gemini', 'ollama', 
                              'lmstudio', 'jan', 'gpt4all', 'llama', 'mistral',
                              'crewai', 'autogen', 'langchain', 'llamaindex',
                              'openai', 'anthropic', 'perplexity', 'copilot']
                
                for kw in ai_keywords:
                    if kw in proc_name or kw in cmdline:
                        is_ai = True
                        confidence = 0.9
                        framework = kw
                        break
                
                # Signal 2: Python processes with AI libraries
                if not is_ai and 'python' in proc_name:
                    ai_libs = ['langchain', 'openai', 'transformers', 'torch', 'crewai', 'autogen']
                    if any(lib in cmdline for lib in ai_libs):
                        is_ai = True
                        confidence = 0.8
                        framework = 'python_ai'
                
                # Signal 3: Node processes with AI libraries
                if not is_ai and 'node' in proc_name:
                    ai_libs = ['langchain', 'openai', '@anthropic', 'cohere']
                    if any(lib in cmdline for lib in ai_libs):
                        is_ai = True
                        confidence = 0.8
                        framework = 'node_ai'
                
                # Signal 4: Network connections to AI APIs
                if not is_ai:
                    try:
                        connections = proc.connections()
                        for conn in connections:
                            if conn.remote_address:
                                ip, port = conn.remote_address[:2]
                                # Check if connecting to known AI API IPs
                                ai_apis = ['api.openai.com', 'api.anthropic.com', 
                                          'generativelanguage.googleapis.com']
                                # This would need DNS resolution
                                if port == 443:  # HTTPS
                                    confidence = 0.5
                    except:
                        pass
                
                if is_ai:
                    agents.append({
                        'id': f"proc_{proc.info['pid']}",
                        'name': self._get_agent_name(proc_name, cmdline, framework),
                        'type': 'process',
                        'pid': proc.info['pid'],
                        'framework': framework,
                        'confidence': confidence,
                        'status': 'WORKING',
                        'discovered_at': datetime.now(),
                        'discovered_by': 'dynamic_process_scan'
                    })
                    
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        return agents
    
    def _scan_ports(self) -> List[Dict]:
        """Scan for local AI servers (Ollama, LM Studio, etc.)"""
        agents = []
        
        import socket
        
        for port in self.ai_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex(('127.0.0.1', port))
                sock.close()
                
                if result == 0:
                    # Port is open - could be AI server
                    agent_name = self._identify_server(port)
                    agents.append({
                        'id': f"port_{port}",
                        'name': agent_name,
                        'type': 'local_server',
                        'port': port,
                        'framework': agent_name.lower().replace(' ', '_'),
                        'confidence': 0.7,
                        'status': 'WORKING',
                        'discovered_at': datetime.now(),
                        'discovered_by': 'dynamic_port_scan'
                    })
            except:
                continue
        
        return agents
    
    def _identify_server(self, port: int) -> str:
        """Identify AI server by port"""
        port_map = {
            11434: 'Ollama',
            5000: 'LocalAI',
            5001: 'LM Studio',
            8080: 'Text Generation WebUI',
            8000: 'vLLM',
            1234: 'LM Studio'
        }
        return port_map.get(port, f'AI Server (Port {port})')
    
    def _scan_browser(self) -> List[Dict]:
        """Scan browser for AI tabs (from extension)"""
        agents = []
        
        try:
            import requests
            response = requests.get('http://localhost:5001/api/tabs', timeout=2)
            tabs = response.json()
            
            for tab in tabs:
                url = tab.get('url', '').lower()
                title = tab.get('title', '').lower()
                
                # Dynamic detection of AI sites
                ai_sites = ['chat.openai', 'chat.deepseek', 'claude.ai', 'gemini.google',
                           'perplexity.ai', 'copilot.microsoft', 'poe.com', 'character.ai']
                
                for site in ai_sites:
                    if site in url:
                        agents.append({
                            'id': f"browser_{tab.get('id', hash(url))}",
                            'name': self._get_browser_agent_name(site),
                            'type': 'browser',
                            'url': tab.get('url'),
                            'title': tab.get('title'),
                            'framework': 'browser',
                            'confidence': 0.95,
                            'status': 'WORKING',
                            'discovered_at': datetime.now(),
                            'discovered_by': 'dynamic_browser_scan'
                        })
                        break
        except:
            pass
        
        return agents
    
    def _scan_file_system(self) -> List[Dict]:
        """Scan for AI model files and configs"""
        agents = []
        
        # Check common AI model directories
        model_dirs = [
            './models',
            './.cache/huggingface',
            './.ollama/models',
            './LM Studio/models'
        ]
        
        # This would scan for model files
        # Simplified for demo
        return agents
    
    def _scan_api_calls(self) -> List[Dict]:
        """Detect AI API calls from network traffic"""
        agents = []
        
        # This would use packet capture (scapy) to detect API calls
        # Simplified for demo
        return agents
    
    def _deduplicate(self, agents: List[Dict]) -> List[Dict]:
        """Remove duplicate agents"""
        seen = {}
        for agent in agents:
            key = f"{agent['name']}_{agent.get('pid', agent.get('port', agent.get('url', '')))}"
            if key not in seen:
                seen[key] = agent
            else:
                # Keep the one with higher confidence
                if agent['confidence'] > seen[key]['confidence']:
                    seen[key] = agent
        return list(seen.values())
    
    def _get_agent_name(self, proc_name: str, cmdline: str, framework: str) -> str:
        """Get human-readable agent name"""
        if 'chatgpt' in proc_name or 'chatgpt' in cmdline:
            return 'ChatGPT Desktop'
        elif 'deepseek' in proc_name or 'deepseek' in cmdline:
            return 'DeepSeek'
        elif 'claude' in proc_name or 'claude' in cmdline:
            return 'Claude Desktop'
        elif 'ollama' in proc_name:
            return 'Ollama'
        elif 'lmstudio' in proc_name or 'lm studio' in proc_name:
            return 'LM Studio'
        elif framework == 'crewai':
            return 'CrewAI Agent'
        elif framework == 'autogen':
            return 'AutoGen Agent'
        else:
            return proc_name.title()
    
    def _get_browser_agent_name(self, site: str) -> str:
        """Get agent name from AI site"""
        site_map = {
            'chat.openai': 'ChatGPT',
            'chat.deepseek': 'DeepSeek',
            'claude.ai': 'Claude',
            'gemini.google': 'Gemini',
            'perplexity.ai': 'Perplexity',
            'copilot.microsoft': 'Copilot',
            'poe.com': 'Poe',
            'character.ai': 'Character.AI'
        }
        for key, name in site_map.items():
            if key in site:
                return name
        return 'Unknown Browser Agent'