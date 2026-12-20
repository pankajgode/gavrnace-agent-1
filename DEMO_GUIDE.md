# Guardian Agent — Live Demo Guide

A foolproof, step-by-step presentation playbook for live hackathon judging and project evaluation.

---

## 1. System Startup (The 1-Click Boot)

### One-Command Launch
Open PowerShell in the project root directory (`D:\ZeroDay\Complete\gavrnace-agent-1`) and execute:

```powershell
.venv-rag\Scripts\python.exe start_all.py
```

This single command orchestrates and starts all **6 ecosystem services** simultaneously with color-coded prefixes:
1. `[EXTENSION SERVER]` — Flask API for Chrome Extension (`http://localhost:5000`)
2. `[WEBSOCKET]` — Real-time event bus and live telemetry (`http://localhost:5001`)
3. `[RAG API]` — Threat intelligence and ChromaDB vector search (`http://localhost:5002`)
4. `[DASHBOARD BACKEND]` — SOC Alert Manager & Agent registry (`http://localhost:5003`)
5. `[THREAT RADAR]` — Automated background NVD CVE sync daemon (12h cycle)
6. `[FRONTEND DEV]` — React SOC Command Center UI (`http://localhost:5173`)

### Verification Checklist
Confirm all services are online by checking their ports or visiting the browser:
- [x] **Frontend Web UI**: Open `http://localhost:5173` in your browser.
- [x] **Dashboard Backend**: `http://localhost:5003/api/v1/alerts` (returns JSON status).
- [x] **RAG Service**: `http://localhost:5002/api/v1/rag/stats` (returns ChromaDB collection metrics).
- [x] **WebSocket Server**: `http://localhost:5001/api/ws/status` (`status: "running"`).
- [x] **Extension Bridge**: `http://localhost:5000/api/models` (returns active tracked AI models).

---

## 2. Chrome Extension Setup

### Load Unpacked Extension
1. Open Google Chrome and navigate to `chrome://extensions/`.
2. Enable the **"Developer mode"** toggle switch in the top-right corner.
3. Click the **"Load unpacked"** button in the top-left.
4. Select the directory:
   ```
   D:\ZeroDay\Complete\gavrnace-agent-1\guardian_extension
   ```
5. Pin the **Guardian Agent** shield icon 🛡️ to your Chrome toolbar.

### Live AI Tab Detection Test
1. Open any tab with an AI assistant, for example:
   - `https://chatgpt.com` or `https://chat.openai.com`
   - `https://claude.ai`
   - `https://gemini.google.com`
2. Click the **Guardian Extension** icon in your toolbar.
3. **What to see**:
   - Status badge shows a glowing green pulsing dot: **"Active"**.
   - Tab detection card reads: **`Detected: ChatGPT`** with an **`ACTIVE`** green tag.
   - Recent security alerts from Port 5003 render directly inside the extension popup.
   - Click **"⚡ Open SOC Command Center (5173)"** to jump directly to the dashboard.

---

## 3. The 6-Page Walkthrough (What to Say to the Judges)

When presenting each screen of the SOC Command Center (`http://localhost:5173`), deliver these targeted pitches:

### View 1: Overview (`/`)
> *"This is our central SOC Radar and real-time posture dashboard. The live gauges display our dynamic Threat Risk Score, unacknowledged critical alerts, active AI agents, and a real-time event ticker streamed directly via WebSocket. Notice that security teams get instant situational awareness the moment an AI agent deviates from safe operating boundaries."*

### View 2: Topology (`/topology`)
> *"Here we visualize the neural hierarchy of AI in the enterprise. On the left is the Master LLM (e.g., ChatGPT Enterprise), branching down via zero-trust SVG connections to delegated subagents like `code_runner` and `browser_automator`.*
> 
> *Notice our Zero-Trust Permission Boundary Inspector on the right: when a subagent is granted only `read:files`, but attempts an unauthorized action like `cat /etc/passwd`, the system flags it with a red perimeter violation alert. Analysts can immediately quarantine rogue subagents with a single click."*

### View 3: Alerts (`/alerts`)
> *"This is our Human-in-the-Loop Incident Triage. Security analysts filter alerts across their lifecycle—New, Acknowledged, Resolved, and False Positive.*
> 
> *Every time an analyst reviews and resolves an incident, their feedback doesn't just clear the ticket—it triggers our Active Learning pipeline to update the underlying RAG vector database."*

### View 4: Risk & RAG (`/risk-rag`)
> *"This page provides transparent proof of our vector intelligence. It displays our ChromaDB threat memory, mapping raw agent behaviors against MITRE ATLAS techniques (e.g., LLM Data Exfiltration, Privilege Escalation) and real-world CVEs.*
> 
> *The feedback analytics chart tracks True Positives vs. False Positives, proving how the governance engine continuously calibrates its sensitivity over time."*

### View 5: Reports (`/reports`)
> *"Compliance in autonomous AI is non-negotiable. With one click, Guardian Agent generates audit-grade compliance reports aligned with GDPR, SOC 2, and HIPAA frameworks.*
> 
> *Every exported audit trail includes a SHA-256 cryptographic hash, ensuring tamper-evident chain of custody for legal and regulatory compliance."*

### View 6: Config (`/config`)
> *"This is our Threat Radar control hub. It shows the status of our autonomous NVD synchronization daemon. The radar scans the NIST National Vulnerability Database every 12 hours for newly published CVEs touching AI libraries—like LangChain, LlamaIndex, or OpenAI SDKs—so the system is vaccinated against Zero-Days before they can be weaponized."*

---

## 4. The Live "Zero-Day" Simulation

Demonstrate the full autonomous detection and active learning loop in 60 seconds:

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as Presenter / Judge
    participant Script as simulate_alert.py
    participant SOC as SOC Command Center (5173)
    participant RAG as ChromaDB Vector Store (5002)

    Analyst->>Script: Run python simulate_alert.py
    Script->>SOC: Broadcasts CRITICAL alert via WebSocket
    Note over SOC: Red banner pops up on Overview & Alerts
    Analyst->>SOC: Click "Resolve" on Alert with notes
    SOC->>RAG: LLM extracts pattern & saves to ChromaDB
    Note over RAG: [LEARNED PATTERN] stored in Vector DB
    Analyst->>SOC: Show updated vector knowledge on Risk & RAG
```

### Step-by-Step Execution:

1. **Step 1: Inject the Zero-Day Threat**
   Open a second terminal window and run:
   ```powershell
   .venv-rag\Scripts\python.exe simulate_alert.py
   ```

2. **Step 2: Show Instant Detection on the Overview Page**
   - Switch to the browser at `http://localhost:5173`.
   - Show the judges the live incoming notification banner: **"🚨 CRITICAL ALERT DETECTED"**.
   - Show the risk score surge and the incident appear at the top of the ticker.

3. **Step 3: Perform Human-in-the-Loop Triage**
   - Click **"Alerts"** in the navigation bar.
   - Click the new Critical alert: `"Rogue agent attempted to read sensitive system file"`.
   - Click the green **"Resolve"** button and enter the analyst note:
     > `"Confirmed prompt injection exfiltration attempt. Validated Zero-Day attack signature."`
   - Click **"Submit Resolution"**.

4. **Step 4: Prove Active Learning in the Vector Database**
   - Click over to the **"Risk & RAG"** page (`/risk-rag`).
   - Highlight the newly appended intelligence entry under **Recent Threat Intelligence**:
     > `[LEARNED PATTERN] Exfiltration via Webhook / sensitive system file access.`
   - Point out how the True Positive counter increased, proving the engine learned in real time.

---

## 5. The "Killer Feature" Pitch (Close the Presentation)

Deliver these concluding insights to the judges:

### 1. The Threat Radar (Predictive Immunity)
> *"Most security solutions are purely reactive—they only recognize attacks that happened yesterday. Guardian Agent features an automated Threat Radar daemon that continuously connects to NIST NVD every 12 hours. It extracts zero-day vulnerability advisories across AI frameworks and embeds them directly into ChromaDB. We protect enterprises against tomorrow's exploits before they are deployed in the wild."*

### 2. Active Learning Feedback Loop (Autonomous Evolution)
> *"When human SOC analysts resolve or dismiss alerts, Guardian Agent doesn't let that decision go to waste. Our LLM analyzes the incident telemetry, synthesizes an abstracted 'Crucial Threat Pattern', and permanently saves it into our ChromaDB memory.*
> 
> *The result is a self-evolving immune system: the more attacks an enterprise faces, the smarter and more resilient Guardian Agent becomes."*

