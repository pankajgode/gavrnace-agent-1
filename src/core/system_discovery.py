# src/core/system_discovery.py
import psutil
import socket
from typing import List, Dict


class SystemAgentDiscovery:
    PROCESS_PATTERNS = {
        'chatgpt': {'name': 'ChatGPT Desktop', 'type': 'desktop_app'},
        'claude': {'name': 'Claude Desktop', 'type': 'desktop_app'},
        'copilot': {'name': 'GitHub Copilot', 'type': 'ide_extension'},
        'cursor': {'name': 'Cursor IDE', 'type': 'ide'},
        'ollama': {'name': 'Ollama', 'type': 'local_llm'},
        'lmstudio': {'name': 'LM Studio', 'type': 'local_llm'},
        'lm-studio': {'name': 'LM Studio', 'type': 'local_llm'},
        'jan': {'name': 'Jan', 'type': 'local_llm'},
        'gpt4all': {'name': 'GPT4All', 'type': 'local_llm'},
        'crewai': {'name': 'CrewAI Agent', 'type': 'framework'},
        'autogen': {'name': 'AutoGen Agent', 'type': 'framework'},
        'langchain': {'name': 'LangChain App', 'type': 'framework'},
    }

    AI_PORTS = {
        11434: 'Ollama', 1234: 'LM Studio', 8000: 'vLLM',
        8080: 'Text Generation WebUI', 8888: 'Jupyter AI',
    }

    def __init__(self, db):
        self.db = db

    def discover(self) -> List[Dict]:
        agents = []
        agents.extend(self._scan_processes())
        agents.extend(self._scan_ports())

        # DEDUPE BY NAME
        seen = set()
        unique = []
        for a in agents:
            if a['name'] not in seen:
                seen.add(a['name'])
                unique.append(a)

        for a in unique:
            self.db.save_agent(a)
        return unique

    def _scan_processes(self) -> List[Dict]:
        agents = []
        seen_names = set()

        for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'exe']):
            try:
                pname = (proc.info['name'] or '').lower()
                cmdline = ' '.join(proc.info['cmdline'] or []).lower()
                exe = (proc.info.get('exe') or '').lower()
                haystack = f"{pname} {cmdline} {exe}"

                for keyword, info in self.PROCESS_PATTERNS.items():
                    if keyword in haystack:
                        if 'extension_server' in cmdline or 'guardian' in cmdline:
                            break
                        if info['name'] in seen_names:
                            break
                        seen_names.add(info['name'])
                        agents.append({
                            'id': f"sys_{keyword}",
                            'name': info['name'],
                            'type': info['type'],
                            'pid': proc.info['pid'],
                            'url': '',
                            'framework': keyword,
                            'confidence': 0.95,
                            'status': 'WORKING'
                        })
                        break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return agents

    def _scan_ports(self) -> List[Dict]:
        agents = []
        for port, name in self.AI_PORTS.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.3)
                result = sock.connect_ex(('127.0.0.1', port))
                sock.close()
                if result == 0:
                    agents.append({
                        'id': f"port_{port}",
                        'name': name,
                        'type': 'local_server',
                        'pid': 0,
                        'url': f"http://localhost:{port}",
                        'framework': name.lower(),
                        'confidence': 0.85,
                        'status': 'WORKING'
                    })
            except Exception:
                continue
        return agents