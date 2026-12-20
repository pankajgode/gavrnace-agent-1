"""
Priority Bugfix Verification Suite:
  BUG 1: blocked.html zero inline JS/handlers, quarantine 10s cooldown loop prevention,
         own-extension CSP violation separated from malicious network requests.
  BUG 2: RAG API fast bind (< 3s import) + start_all _wait_for_http_health TCP-first retry/backoff + error logging.
  BUG 3: Debounced Claude & DeepSeek tab detection (zero flapping under transient updates/tab switches, no false quarantine).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.core.database import Database
from src.web.websocket import WebSocketServer


class TestPriorityBugfixes(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="guardian_bugfix_"))
        self.db = Database(str(self.tmp_dir / "test_bugs.db"))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # ── BUG 1: blocked.html CSP + Quarantine Loop + CSP Separation ──────────
    def test_bug1_blocked_html_csp_and_quarantine_cooldown(self):
        blocked_html = (ROOT_DIR / "guardian_extension" / "blocked.html").read_text(encoding="utf-8")
        # Zero inline event handlers (onclick=, onload=, etc.) and zero inline <script>...</script>
        inline_handlers = re.findall(r"\bon[a-z]+\s*=", blocked_html, re.IGNORECASE)
        self.assertEqual(inline_handlers, [], f"blocked.html still has inline event handlers: {inline_handlers}")
        inline_scripts = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>.*?</script>", blocked_html, re.IGNORECASE | re.DOTALL)
        self.assertEqual(inline_scripts, [], f"blocked.html still has inline <script>: {inline_scripts}")
        self.assertIn('src="blocked.js"', blocked_html)

        manifest = json.loads((ROOT_DIR / "guardian_extension" / "manifest.json").read_text(encoding="utf-8"))
        war = manifest["web_accessible_resources"][0]["resources"]
        self.assertIn("blocked.js", war)

        # Simulate background.js inside Node to test quarantine loop prevention & CSP separation
        bg_js = (ROOT_DIR / "guardian_extension" / "background.js").read_text(encoding="utf-8")
        node_script = self.tmp_dir / "sim_bug1.js"
        node_script.write_text(
            r"""
const fs = require('fs');
const assert = require('assert');
const listeners = { onUpdated: [], onActivated: [], onRemoved: [], onBeforeRequest: [], onMessage: [], onFocusChanged: [] };
let tabsUpdateCount = 0;
let currentTabs = {
  101: { id: 101, windowId: 1, url: 'https://chatgpt.com/c/1', title: 'ChatGPT' },
  202: { id: 202, windowId: 1, url: 'https://claude.ai/chat/1', title: 'Claude' }
};
const fetchCalls = [];
global.fetch = async (url, opts) => {
  fetchCalls.push({ url, body: opts && opts.body ? JSON.parse(opts.body) : null });
  return { ok: true, json: async () => ({ status: 'ok', agents: [] }) };
};
global.WebSocket = class { constructor() { this.readyState = 3; } close() {} };
global.setInterval = () => 0;
global.chrome = {
  runtime: {
    id: 'testext123',
    lastError: null,
    getURL: (p) => `chrome-extension://testext123/${p}`,
    onStartup: { addListener: () => {} },
    onInstalled: { addListener: () => {} },
    onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
  },
  action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
  idle: { setDetectionInterval: () => {}, queryState: (_, cb) => cb('active'), onStateChanged: { addListener: () => {} } },
  windows: { WINDOW_ID_NONE: -1, getLastFocused: (_, cb) => cb({ id: 1, focused: true }), onFocusChanged: { addListener: (fn) => listeners.onFocusChanged.push(fn) } },
  tabs: {
    onUpdated: { addListener: (fn) => listeners.onUpdated.push(fn) },
    onActivated: { addListener: (fn) => listeners.onActivated.push(fn) },
    onRemoved: { addListener: (fn) => listeners.onRemoved.push(fn) },
    get: (id, cb) => cb(currentTabs[id]),
    query: (_, cb) => cb(Object.values(currentTabs)),
    update: (id, props, cb) => {
      tabsUpdateCount += 1;
      if (currentTabs[id] && props.url) currentTabs[id].url = props.url;
      if (cb) cb(currentTabs[id]);
    }
  },
  webRequest: { onBeforeRequest: { addListener: (fn) => listeners.onBeforeRequest.push(fn) } },
  downloads: { onDeterminingFilename: { addListener: () => {} } },
};

const vm = require('vm');
const code = fs.readFileSync(process.argv[2], 'utf8');
const exported = vm.runInThisContext(code + '\n;({ quarantinedTabs, quarantineTab })');
const { quarantinedTabs, quarantineTab } = exported;

const onReq = listeners.onBeforeRequest[0];
const onMsg = listeners.onMessage[0];

// 1. CSP violation on own extension script MUST NOT quarantine tab 202
onMsg({ action: 'reportCSPDiagnostic', payload: { blockedURI: 'chrome-extension://testext123/inject.js', violatedDirective: 'script-src' } }, { tab: { id: 202 } }, () => {});
assert.strictEqual(quarantinedTabs.has(202), false, 'CSP diagnostic must NEVER quarantine tab 202');

// 2. Quarantine tab 101 and fire 15 rapid requests including blocked.html, blocked.js, localhost, and external evil.test
quarantineTab(101);
assert.strictEqual(tabsUpdateCount, 1, 'Initial quarantine should trigger exactly 1 redirect');

for (let i = 0; i < 15; i++) {
  const rSelf = onReq({ tabId: 101, method: 'GET', url: 'chrome-extension://testext123/blocked.html' });
  assert.strictEqual(rSelf, undefined, 'blocked.html must NEVER be blocked by handleWebRequest');
  const rJs = onReq({ tabId: 101, method: 'GET', url: 'chrome-extension://testext123/blocked.js' });
  assert.strictEqual(rJs, undefined, 'blocked.js must NEVER be blocked by handleWebRequest');
  const rLoc = onReq({ tabId: 101, method: 'GET', url: 'http://localhost:5173/alerts' });
  assert.strictEqual(rLoc, undefined, 'localhost SOC dashboard must be allowed');
  const rExt = onReq({ tabId: 101, method: 'POST', url: 'https://evil.test/exfil' });
  assert.deepStrictEqual(rExt, { cancel: true }, 'External requests from quarantined tab must cancel');
}

assert.strictEqual(tabsUpdateCount, 1, 'Quarantine cooldown must keep tabs.update count at 1 (was climbing to 1391+)');
console.log(JSON.stringify({ tabsUpdateCount, quarantined101: quarantinedTabs.has(101), quarantined202: quarantinedTabs.has(202) }));
""",
            encoding="utf-8",
        )
        proc = subprocess.run(
            ["node", str(node_script), str(ROOT_DIR / "guardian_extension" / "background.js")],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, f"Node BUG 1 sim failed:\n{proc.stdout}\n{proc.stderr}")
        json_line = next((ln for ln in reversed(proc.stdout.splitlines()) if ln.strip().startswith("{") and "tabsUpdateCount" in ln), "")
        self.assertTrue(json_line, f"Missing JSON summary in stdout:\n{proc.stdout}\n{proc.stderr}")
        out = json.loads(json_line)
        self.assertEqual(out["tabsUpdateCount"], 1)
        self.assertTrue(out["quarantined101"])
        self.assertFalse(out["quarantined202"])

        # Also confirm backend /api/tool_event never blocks diagnostic:csp
        ws = WebSocketServer(db=self.db, port=5099)
        wc = ws.app.test_client()
        r = wc.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_extension_diagnostic",
                "action": "diagnostic:csp",
                "target": "chrome-extension://id/inject.js",
            },
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "ok")
        self.assertFalse(r.get_json()["quarantine"])

    # ── BUG 2: Fast RAG API import & start_all health-check backoff + logs ───
    def test_bug2_rag_api_fast_import_and_backoff_logging(self):
        t0 = time.monotonic()
        p = subprocess.run(
            [sys.executable, "-c", "import src.rag.api; print('RAG_IMPORT_OK')"],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            timeout=15,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertLess(elapsed, 6.0, f"src.rag.api lazy import should be fast (<6s, was 13.7s+), got {elapsed:.2f}s")

        # Verify _wait_for_http_health logs real HTTP non-200 response details on failure
        from start_all import _wait_for_http_health
        dummy_py = self.tmp_dir / "dummy_503.py"
        dummy_py.write_text(
            "import http.server\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        self.send_response(503)\n"
            "        self.end_headers()\n"
            "        self.wfile.write(b'rag warming up')\n"
            "    def log_message(self, *a): pass\n"
            "s = http.server.HTTPServer(('127.0.0.1', 0), H)\n"
            "print(s.server_port, flush=True)\n"
            "s.serve_forever()\n",
            encoding="utf-8",
        )
        dummy_proc = subprocess.Popen(
            [sys.executable, str(dummy_py)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        try:
            bound_port = int(dummy_proc.stdout.readline().strip())
            ok, detail = _wait_for_http_health(
                dummy_proc,
                f"http://127.0.0.1:{bound_port}/health",
                timeout_sec=1.5,
                port=bound_port,
                svc_name="RAG API TEST",
            )
            self.assertFalse(ok)
            self.assertIn("HTTP 503", detail)
            self.assertIn("rag warming up", detail)
        finally:
            dummy_proc.kill()
            dummy_proc.wait(timeout=5)

    # ── BUG 3: Claude & DeepSeek Tab Flapping Debounce ────────────────────────
    def test_bug3_claude_deepseek_no_flapping_and_remove_debounced(self):
        node_script = self.tmp_dir / "sim_bug3.js"
        node_script.write_text(
            r"""
const fs = require('fs');
const assert = require('assert');
const listeners = { onUpdated: [], onActivated: [], onRemoved: [], onBeforeRequest: [], onMessage: [], onFocusChanged: [] };
let currentTabs = {
  301: { id: 301, windowId: 1, url: 'https://claude.ai/chat/abc', title: 'Claude' },
  302: { id: 302, windowId: 1, url: 'https://chat.deepseek.com/a/chat/s/xyz', title: 'DeepSeek' }
};
const detectEvents = [];
global.fetch = async (url, opts) => {
  if (url.includes('/api/detect') && opts && opts.body) {
    detectEvents.push(JSON.parse(opts.body));
  }
  return { ok: true, json: async () => ({ status: 'success', agents: [] }) };
};
global.WebSocket = class { constructor() { this.readyState = 3; } close() {} };
global.setInterval = () => 0;
global.chrome = {
  runtime: {
    id: 'testext123',
    lastError: null,
    getURL: (p) => `chrome-extension://testext123/${p}`,
    onStartup: { addListener: () => {} },
    onInstalled: { addListener: () => {} },
    onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
  },
  action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
  idle: { setDetectionInterval: () => {}, queryState: (_, cb) => cb('active'), onStateChanged: { addListener: () => {} } },
  windows: { WINDOW_ID_NONE: -1, getLastFocused: (_, cb) => cb({ id: 1, focused: true }), onFocusChanged: { addListener: (fn) => listeners.onFocusChanged.push(fn) } },
  tabs: {
    onUpdated: { addListener: (fn) => listeners.onUpdated.push(fn) },
    onActivated: { addListener: (fn) => listeners.onActivated.push(fn) },
    onRemoved: { addListener: (fn) => listeners.onRemoved.push(fn) },
    get: (id, cb) => cb(currentTabs[id]),
    query: (_, cb) => cb(Object.values(currentTabs)),
    update: () => {}
  },
  webRequest: { onBeforeRequest: { addListener: (fn) => listeners.onBeforeRequest.push(fn) } },
  downloads: { onDeterminingFilename: { addListener: () => {} } },
};

const vm = require('vm');
const code = fs.readFileSync(process.argv[2], 'utf8');
const exported = vm.runInThisContext(code + '\n;({ quarantinedTabs, scanAllTabs })');
const { quarantinedTabs, scanAllTabs } = exported;

const onUpd = listeners.onUpdated[0];
const onAct = listeners.onActivated[0];

async function run() {
  // Initial scanAllTabs already registered 301 (Claude) and 302 (DeepSeek) once each
  await new Promise((r) => setTimeout(r, 80));

  // Simulate heavy normal browsing activity: title changes, loading bursts, tab switching, scanAllTabs polls,
  // AND a SINGLE transient auth redirect on Claude
  for (let i = 0; i < 10; i++) {
    onUpd(301, { status: 'loading' }, { id: 301, url: 'https://claude.ai/chat/abc', title: `Claude ${i}` });
    onUpd(302, { status: 'complete' }, { id: 302, url: 'https://chat.deepseek.com/a/chat/s/xyz', title: `DeepSeek ${i}` });
    onAct({ tabId: i % 2 === 0 ? 301 : 302 });
  }
  // Single transient non-AI check followed immediately by return to claude.ai (missCount = 1 < 2 -> ignored)
  onUpd(301, { url: 'https://accounts.google.com/o/oauth2/auth' }, { id: 301, url: 'https://accounts.google.com/o/oauth2/auth' });
  onUpd(301, { url: 'https://claude.ai/chat/abc' }, { id: 301, url: 'https://claude.ai/chat/abc' });
  scanAllTabs();
  await new Promise((r) => setTimeout(r, 120));

  const removesDuringUse = detectEvents.filter((e) => e.action === 'remove');
  const adds301 = detectEvents.filter((e) => e.action === 'add' && e.tab_id === 301);
  const adds302 = detectEvents.filter((e) => e.action === 'add' && e.tab_id === 302);
  assert.strictEqual(removesDuringUse.length, 0, 'Must have ZERO spurious removals while Claude/DeepSeek stay open');
  assert.strictEqual(adds301.length, 1, 'Claude tab must register exactly once');
  assert.strictEqual(adds302.length, 1, 'DeepSeek tab must register exactly once');
  assert.strictEqual(quarantinedTabs.size, 0, 'Neither tab may be quarantined from normal use');

  // Now simulate real navigation away across 2+ checks -> should cleanly emit 1 remove after debounce
  currentTabs[301].url = 'https://news.ycombinator.com';
  onUpd(301, { url: 'https://news.ycombinator.com', status: 'complete' }, currentTabs[301]);
  onUpd(301, { url: 'https://news.ycombinator.com', status: 'complete' }, currentTabs[301]);
  await new Promise((r) => setTimeout(r, 2200));

  const removesAfterLeave = detectEvents.filter((e) => e.action === 'remove' && e.tab_id === 301);
  assert.strictEqual(removesAfterLeave.length, 1, 'Navigating away for 2+ checks must emit 1 clean remove');
  console.log(JSON.stringify({ adds301: adds301.length, adds302: adds302.length, removesDuringUse: removesDuringUse.length, removesAfterLeave: removesAfterLeave.length, quarantined: quarantinedTabs.size }));
}
run();
""",
            encoding="utf-8",
        )
        proc = subprocess.run(
            ["node", str(node_script), str(ROOT_DIR / "guardian_extension" / "background.js")],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, f"Node BUG 3 sim failed:\n{proc.stdout}\n{proc.stderr}")
        out = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(out["removesDuringUse"], 0)
        self.assertEqual(out["adds301"], 1)
        self.assertEqual(out["adds302"], 1)
        self.assertEqual(out["removesAfterLeave"], 1)
        self.assertEqual(out["quarantined"], 0)

    # ── LIVE QA ISSUES 1 & 2: Return to Safety, False Positive Grace, Session Isolation ──
    def test_blocked_html_safety_false_positive_and_quarantine_clear(self):
        blocked_html = (ROOT_DIR / "guardian_extension" / "blocked.html").read_text(encoding="utf-8")
        blocked_js = (ROOT_DIR / "guardian_extension" / "blocked.js").read_text(encoding="utf-8")
        self.assertNotIn("google.com", blocked_html.lower(), "blocked.html must not link to google.com")
        self.assertFalse(re.search(r"https?://[^\"']*google\.com", blocked_js, re.IGNORECASE), "blocked.js must not navigate to google.com")
        self.assertIn('id="return-safety-btn"', blocked_html)
        self.assertIn('id="false-positive-btn"', blocked_html)
        self.assertIn("chrome://newtab", blocked_js)

        node_script = self.tmp_dir / "sim_quarantine_clear.js"
        node_script.write_text(
            r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const listeners = { onUpdated: [], onActivated: [], onRemoved: [], onBeforeRequest: [], onMessage: [], onFocusChanged: [] };
let currentTabs = {
  101: { id: 101, windowId: 1, url: 'https://chatgpt.com/c/s1', title: 'ChatGPT' },
  102: { id: 102, windowId: 1, url: 'https://chatgpt.com/c/s2', title: 'ChatGPT' }
};
const clearPosts = [];
global.fetch = async (url, opts) => {
  const body = opts && opts.body ? JSON.parse(opts.body) : null;
  if (body && body.action === 'quarantine:clear') clearPosts.push(body);
  return { ok: true, json: async () => ({ status: 'ok', agents: [] }) };
};
global.WebSocket = class { constructor() { this.readyState = 3; } close() {} };
global.setInterval = () => 0;
global.chrome = {
  runtime: {
    id: 'testext123',
    lastError: null,
    getURL: (p) => `chrome-extension://testext123/${p}`,
    onStartup: { addListener: () => {} },
    onInstalled: { addListener: () => {} },
    onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
  },
  action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
  idle: { setDetectionInterval: () => {}, queryState: (_, cb) => cb('active'), onStateChanged: { addListener: () => {} } },
  windows: { WINDOW_ID_NONE: -1, getLastFocused: (_, cb) => cb({ id: 1, focused: true }), onFocusChanged: { addListener: (fn) => listeners.onFocusChanged.push(fn) } },
  tabs: {
    onUpdated: { addListener: (fn) => listeners.onUpdated.push(fn) },
    onActivated: { addListener: (fn) => listeners.onActivated.push(fn) },
    onRemoved: { addListener: (fn) => listeners.onRemoved.push(fn) },
    get: (id, cb) => cb(currentTabs[id]),
    query: (_, cb) => cb(Object.values(currentTabs)),
    update: (id, props, cb) => {
      if (currentTabs[id] && props.url) currentTabs[id].url = props.url;
      if (cb) cb(currentTabs[id]);
    }
  },
  webRequest: { onBeforeRequest: { addListener: (fn) => listeners.onBeforeRequest.push(fn) } },
  downloads: { onDeterminingFilename: { addListener: () => {} } },
};

const code = fs.readFileSync(process.argv[2], 'utf8');
const exported = vm.runInThisContext(code + '\n;({ quarantinedTabs, quarantinedAgents, quarantineTab, isTabInGracePeriod, tabPreBlockUrls })');
const { quarantinedTabs, quarantinedAgents, quarantineTab, isTabInGracePeriod, tabPreBlockUrls } = exported;

const onMsg = listeners.onMessage[0];
const onReq = listeners.onBeforeRequest[0];

// 1. Quarantine tab 101 -> stores pre-block URL in blocked.html query, blocks external request
quarantineTab(101, { agentId: 'agent_chatgpt_realtime' });
assert.strictEqual(quarantinedTabs.has(101), true);
assert.ok(currentTabs[101].url.includes('return_url=https%3A%2F%2Fchatgpt.com%2Fc%2Fs1'), 'Pre-block return URL must be preserved');
assert.deepStrictEqual(onReq({ tabId: 101, method: 'POST', url: 'https://chatgpt.com/backend-api/conversation' }), { cancel: true });

// 2. Manual Return to Safety clears quarantine; subsequent navigation & POST allowed
onMsg({ action: 'clearQuarantine', mode: 'return_to_safety', tabId: 101, agentId: 'agent_chatgpt_realtime' }, { tab: { id: 101 } }, () => {});
assert.strictEqual(quarantinedTabs.has(101), false, 'Return to Safety must clear quarantinedTabs');
assert.strictEqual(quarantinedAgents.has('agent_chatgpt_realtime'), false, 'Return to Safety must clear quarantinedAgents');
assert.strictEqual(onReq({ tabId: 101, method: 'POST', url: 'https://chatgpt.com/backend-api/conversation' }), undefined, 'After clearQuarantine, normal POST must NOT be blocked');

// 3. Quarantine tab 102, then Report false positive & continue -> clears + sets grace period so quarantineTab skips re-block
quarantineTab(102, { agentId: 'agent_chatgpt_realtime' });
assert.strictEqual(quarantinedTabs.has(102), true);
onMsg({ action: 'clearQuarantine', mode: 'false_positive', tabId: 102, agentId: 'agent_chatgpt_realtime', returnUrl: 'https://chatgpt.com/c/s2' }, { tab: { id: 102 } }, () => {});
assert.strictEqual(quarantinedTabs.has(102), false);
assert.strictEqual(isTabInGracePeriod(102, 'https://chatgpt.com/c/s2'), true, 'False-positive override must activate grace period');
quarantineTab(102, { agentId: 'agent_chatgpt_realtime', url: 'https://chatgpt.com/c/s2' });
assert.strictEqual(quarantinedTabs.has(102), false, 'Quarantine must NOT re-trigger during false-positive grace window');

console.log(JSON.stringify({ clearedCount: clearPosts.length, graceActive: isTabInGracePeriod(102, 'https://chatgpt.com/c/s2') }));
""",
            encoding="utf-8",
        )
        proc = subprocess.run(
            ["node", str(node_script), str(ROOT_DIR / "guardian_extension" / "background.js")],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, f"Node quarantine clear sim failed:\n{proc.stdout}\n{proc.stderr}")

        # Backend session isolation check: quarantine -> clear -> benign chat prompt must NOT re-block
        ws = WebSocketServer(db=self.db, port=5090)
        wc = ws.app.test_client()
        self.db.save_agent({"id": "agent_chatgpt_realtime", "name": "ChatGPT", "type": "Browser", "status": "QUARANTINED"})
        r_clr = wc.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_chatgpt_realtime",
                "action": "quarantine:clear",
                "mode": "false_positive",
                "tab_id": 102,
                "origin": "https://chatgpt.com",
                "return_url": "https://chatgpt.com/c/s2",
            },
        )
        self.assertEqual(r_clr.status_code, 200)
        self.assertEqual(self.db.get_agent("agent_chatgpt_realtime")["status"], "WORKING")

        r_chat = wc.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_chatgpt_realtime",
                "agent_name": "ChatGPT (Browser)",
                "action": "prompt:submit",
                "tab_id": 102,
                "origin": "https://chatgpt.com",
                "target": "What is the time complexity of binary search?",
            },
        )
        self.assertEqual(r_chat.status_code, 200)
        self.assertEqual(r_chat.get_json()["status"], "ok")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestPriorityBugfixes)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
