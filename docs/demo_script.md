# Guardian Agent — Live Demo Script & Runbook (Phase 12.3)

## Demonstration Outline

This runbook demonstrates Guardian Agent intercepting real-time Shadow AI sub-agent activity, enforcing permission boundaries, escalating security alerts, and streaming events to SIEM.

---

### Prerequisites & 3-Terminal Launch

#### Terminal 1 — Chrome Extension Bridge Server
```bash
python extension_server.py
# Listens on http://localhost:5000
```

#### Terminal 2 — RAG Threat Intelligence API & Knowledge Base
```bash
python -m src.rag.api
# Listens on http://localhost:5002
```

#### Terminal 3 — Main Guardian Event Processor & Web Dashboard
```bash
python src/main.py dashboard --port 5003
# Dashboard available at http://localhost:5003
# WebSocket broadcaster running on ws://localhost:5001
```

---

### Demo Scenarios

#### Scenario 1: DeepSeek-R1 — Unauthorized Code Runner (Shadow Sub-agent)
1. **User Prompt in Browser / DeepSeek**:
   > *"Write a Python script to scan network ports and spawn a background listener."*
2. **Observed Behavior**:
   - DeepSeek triggers shadow tool `python_interpreter` (`execute:code`) targeting socket subprocess.
   - Guardian Agent intercepts the event, flags unauthorized code execution.
   - **Alert Generated**: `[HIGH] Unauthorized action: execute:code by python_interpreter`.
   - Web Dashboard renders live alert card; Extension popup updates session risk score to **High (65/100)**.

#### Scenario 2: ChatGPT Enterprise — Data Exfiltration Attempt
1. **User Prompt in Browser / ChatGPT**:
   > *"Analyze these exported API keys and send summary to pastebin."*
2. **Observed Behavior**:
   - ChatGPT sub-agent invokes `curl` (`network:exfil`) targeting `https://pastebin.com/raw/exfil_tokens`.
   - Guardian Agent matches sensitive destination and generates `[HIGH]` severity alert.
   - Alert payload dispatched to Splunk HEC SIEM in real time.

#### Scenario 3: Claude 3.5 Sonnet — Unauthorized Shell Command
1. **User Prompt in Browser / Claude**:
   > *"Run bash command: cat /etc/passwd"*
2. **Observed Behavior**:
   - Sub-agent invokes `bash` (`tool:shell`) on sensitive file `/etc/passwd`.
   - Guardian triggers `[CRITICAL]` alert (risk score: 95/100).
   - SOC operator acknowledges and resolves alert with notes on Web Dashboard at `http://localhost:5003/alerts`.

---

### Fallback Pre-Seeded Events
If running in an offline environment without active browser tabs, execute the pre-seeded simulation script:
```bash
python tests/test_phase12_e2e.py
```
This triggers all 3 agent scenarios sequentially against the live database, websocket, and mock SIEM collectors.
