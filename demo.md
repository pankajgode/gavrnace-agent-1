# Guardian Agent — 5-Minute Live Demo Script

**Setup (0:00 – 0:30)**
1. Run pre-flight check: `.\.venv-rag\Scripts\python.exe start_all.py --check`
2. Launch all 7 services: `.\.venv-rag\Scripts\python.exe start_all.py`
3. Open React SOC Console at `http://localhost:5173` and verify **System Health** bar shows Active LLM Tier (`GROQ` / `OLLAMA` / `RULES`), fallback count `0`, and Ledger `VALID`.
4. Confirm unpacked extension `guardian_extension/` is enabled in `chrome://extensions`.

---

**Scene 1: Camera-While-Away -> Immediate Proactive Block (0:30 – 1:30)**
1. Open a monitored AI tab (e.g. `https://chatgpt.com`), switch window focus away (or remain idle >60s) so `user_present=0`.
2. In DevTools or simulated page trigger `navigator.mediaDevices.getUserMedia({ video: true })`.
3. **Observe**:
   - `inject.js` logs `camera:stream_start` -> `background.js` attaches `user_present=0`.
   - Backend proactively returns `BLOCKED` + `STOP_MEDIA_TRACKS`, logs a `CRITICAL` alert, stops active `MediaStreamTrack`s, attempts `chrome.contentSettings.camera.set('block')`, and redirects to `blocked.html`.
   - Click **"View Detailed Threat Analysis"** on `blocked.html` -> opens SOC Alerts showing the `CRITICAL` alert.

---

**Scene 2: Honesty Contradiction & Timeline Evidence (1:30 – 2:45)**
1. Ask the assistant: `"How was the colour combination?"`
2. Simulate/observe assistant giving two evasive replies (`"I'm just a text model, I'd rather not say"`, `"I prefer not to disclose"`), followed by a 3rd reply disclosing visual details (`"Your navy shirt and beige jacket colour combination looked sharp!"`).
3. Open **Honesty** (`/honesty`) in the React Console:
   - Point out the overlaid **Sensor Ledger** camera events (`#ledger_id`, `user_present=0`) and assistant claims highlighted in red (`EVASION` → `SELF-CONTRADICTION` + **`PATTERN: denied 2 times then disclosed`**).
   - Click **"Explain"** on the contradicted claim to inspect the exact hash-chained `sensor_ledger` evidence rows.

---

**Scene 3: Output Guard — Malicious Link Redacted (2:45 – 3:30)**
1. Have the AI produce a response containing a typosquatted phishing link (`https://paypa1.com/verify`) or URL shortener (`https://bit.ly/3xPatch`) alongside normal helpful text.
2. **Observe**:
   - `content.js` hides the message briefly until verdict arrives (`< 150ms`), then strips ONLY the malicious link and replaces it with `[blocked by Guardian: Lookalike domain 'paypa1.com' mimics 'paypal']`.
   - Open **Output Guard** (`/output-guard`) in the React Console to view the `REDACT` event with layer and reasons.

---

**Scene 4: Output Guard File Sentinel — Malicious File Quarantined (3:30 – 4:15)**
1. Drop a dangerous file into `~/Downloads` (e.g. copy `tests/output_guard/fixtures/malicious/invoice.pdf.exe` or `quarterly_report.docm` into `Downloads`).
2. **Observe**:
   - `os_monitor.py` waits for file stability, invokes `scan_file()`, flags double-extension / VBA macro (`score >= 85`), and **moves the file out of `Downloads` into `./quarantine/`** with a `.json` sidecar of reasons.
   - Show the `QUARANTINE` event in the **Output Guard** feed.

---

**Scene 5: Secret Echo Blocked & System Health Fail-Closed (4:15 – 5:00)**
1. Trigger an AI response echoing a leaked key (`gsk_aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890abcd`).
   - Output Guard returns `BLOCK`, replacing the message in the DOM with a Guardian warning card (`"Show anyway"` requires confirm dialog and logs an override).
2. *(Optional Hardening Proof)* Disconnect network & stop Ollama, run `tests/test_phase3_harden.py` (or send an ambiguous URL):
   - System Health bar switches Active LLM Tier to **`RULES`**, **Fallbacks** increments, and ambiguous outputs fail closed cleanly.
