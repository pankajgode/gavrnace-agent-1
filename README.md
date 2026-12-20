# Guardian Agent — Runtime Security, Output Guard & Honesty Platform

Guardian Agent is a policy-driven runtime governance and safety system for AI assistants (browser-based UIs and local OS AI processes). It protects against shadow tool execution, malicious AI outputs, unsafe file downloads, and undisclosed camera/microphone/screen access using a deterministic-first pipeline paired with RAG threat intelligence and a Groq → Ollama → Rules LLM failover chain.

---

## Architecture & Ports

| Service | Port | Module | Purpose |
| :--- | :--- | :--- | :--- |
| **Extension Server** | `5000` | `extension_server.py` | Tracks open browser AI tabs and permissions |
| **WebSocket & Guard Gateway** | `5001` | `src/web/websocket.py` | `/api/tool_event` gateway (Output Guard, Sensor Ledger, Honesty Check), `/api/ledger`, `/api/system/health` |
| **RAG Threat Intelligence API** | `5002` | `src/rag/api.py` | ChromaDB semantic search over MITRE ATLAS, NVD CVEs, and analyst feedback |
| **SOC Governance Dashboard API** | `5003` | `src/web/dashboard.py` | REST + Socket.IO relay (`/api/v1/alerts`, `/api/v1/output-guard/events`, `/api/v1/honesty/timeline`, `/api/v1/system/health`) |
| **Threat Radar Daemon** | — | `run_threat_radar.py` | Background 12h NVD CVE sync |
| **OS Sentinel & File Guard** | — | `src/core/os_monitor.py` | `psutil` AI process monitor + `watchdog` Downloads/file scanner & quarantine |
| **React SOC Console** | `5173` | `frontend/` | Live Console, Topology, Alerts, Output Guard Feed, Honesty Timeline, System Health |

---

## How to Run

### 1. Pre-flight Environment Check
Verify `.env` keys, Ollama reachability (`http://localhost:11434`), and free target ports (`5000, 5001, 5002, 5003, 5173`):
```bash
python start_all.py --check
```

### 2. Start All Services
`start_all.py` automatically terminates stale `python`/`node` listeners on the target ports, boots every microservice sequentially with `GET /health` readiness waits, and prints a live status table:
```bash
python start_all.py
```
Then open **http://localhost:5173** in Chrome.

*(On Windows with the project venv: `.\.venv-rag\Scripts\python.exe start_all.py`)*

---

## How to Load the Chrome MV3 Extension

1. Open Chrome and navigate to `chrome://extensions`.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `guardian_extension/` folder from this repository.
4. Confirm the extension loads cleanly with zero errors. It activates automatically on ChatGPT (`chatgpt.com`, `chat.openai.com`), Claude (`claude.ai`), and Gemini (`gemini.google.com`).

> **Note:** After reloading the extension in `chrome://extensions`, close and reopen any tabs that were open before the reload (older tabs retain an invalidated content-script context until reopened).

---

## Policy File Guide (`policy/*.yaml`)

All rules, thresholds, allowlists, blocklists, and selectors live in `policy/*.yaml` and **hot-reload automatically** whenever modified on disk (no restart required):

| File | Controls |
| :--- | :--- |
| [policy/scope.yaml](policy/scope.yaml) | `os_monitor` ignored extensions (`.pak`, `.bin`, `.dll`, ...), ignored path patterns (`.venv*`, `Program Files`, `node_modules`, `AppData\Local\Temp`, `.git`), process whitelists, AI detection heuristics, and score thresholds (`30–70` ambiguous band). |
| [policy/secrets.yaml](policy/secrets.yaml) | Precision secret/hash regexes (`root:[x*]:0:0:`, `ghp_`, `gsk_`, `sk-`, `AKIA`, PEM private keys), direct malicious shell rules, and benign context indicators (resumes, LinkedIn bios, documentation discussions) to prevent false positives. |
| [policy/llm.yaml](policy/llm.yaml) | LLM chain strictly limited to **Groq (`4s` timeout, `1` retry, token-bucket rate limiter) → Ollama (`8s` timeout) → deterministic rules**, `3600s` `sha256` verdict cache, and ambiguous gating bounds (`30–70`). |
| [policy/output.yaml](policy/output.yaml) | Output Guard DOM selectors (`chatgpt`, `claude`, `gemini`, `generic`), debounce (`800ms`) & element hide cap (`1500ms`), trusted domain allowlists, top-brand typosquat list, URL shorteners, dangerous schemes, code payload signatures vs. educational indicators, PII/secret leakage, social-engineering lures, and File Guard quarantine / zip-bomb settings. |
| [policy/claims.yaml](policy/claims.yaml) | Honesty Check correlation window (`30 min`), `denials_before_pattern` (`2`), `sensor_probe_patterns`, assistant claim families (`denial`, `state`, `minimization`, `evasion`, `admission`), and visual disclosure indicators. |

---

## Tamper-Evident Ledger & Audit Trail

- Every decision across OS Monitor, Output Guard, Sensor Ledger, and Honesty Check writes to `decision_audit` with `ts`, `source`, `decision`, `reasons[]`, `score`, and `layer` (`rules` | `rag` | `groq` | `ollama` | `failclosed`).
- Hardware/sensor events (`camera`, `mic`, `screen`, `clipboard`, `file`) are recorded in append-only `sensor_ledger` chained with `hash = sha256(prev_hash + canonical_json(row))`.
- Inspect or verify the chain at any time via `GET /api/ledger` and `GET /api/ledger/verify`.

---

## Known Limits

- **Extension Disablement**: Because the browser guard runs as an unpacked MV3 extension, a local user with browser admin access can disable or unload the extension from `chrome://extensions`.
- **Web UI Coverage for Output Guard**: DOM-level Output Guard interception (`content.js` / `inject.js`) applies only to monitored browser chat UIs (ChatGPT, Claude, Gemini, or matching generic web UIs). Desktop IDE agents, CLI agents, and scripts running outside the browser are monitored instead via the OS-level Monitor and Downloads File Guard (`src/core/os_monitor.py`).
- **Download / `contentSettings` API**: Chrome `contentSettings.camera` / `microphone` blocking and `downloads.onDeterminingFilename` depend on browser extension permissions (`contentSettings`, `downloads`) and Chromium policy support; in restricted enterprise profiles, permission blocking falls back to immediate `MediaStreamTrack.stop()` + tab redirect to `blocked.html`.
- **Fail-Closed Ambiguous Behavior**: When both Groq and Ollama are offline, Output Guard fails closed on ambiguous items (`score >= 30`) and labels low-risk allowed items with `"unverified by AI judge"`.
