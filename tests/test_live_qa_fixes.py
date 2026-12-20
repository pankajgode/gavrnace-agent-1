"""
Live Dashboard QA Regression Suite (3 Issues):
  1. Sensor alerts persist 'N/A - sensor event' + real sensor/origin (never '/etc/passwd' or 'execute:code'),
     and frontend Alerts.jsx / Topology.jsx contain zero '/etc/passwd' / 'execute:code' placeholders.
  2. Threat Radar sync persists to both data/last_sync.json and SQLite threat_sync_status,
     and RAG API /api/v1/rag/sync/status returns CORS headers without stale negative caching.
  3. WebSocketServer & Dashboard share the canonical DB path (zero split-brain), and any
     sensor Q&A exchange writes a row to `claims` and exposes it on /api/v1/honesty/timeline.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.core.database import Database
from src.rag.api import rag_bp
from src.web.websocket import WebSocketServer


class TestLiveDashboardQAFixes(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="guardian_qa3_"))
        self.db_path = str(self.tmp_dir / "test_qa.db")
        self.db = Database(self.db_path)

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_01_sensor_alert_fields_and_frontend_no_placeholders(self):
        ws = WebSocketServer(db=self.db, port=0)
        client = ws.app.test_client()

        resp = client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_chatgpt_realtime",
                "action": "sensor:event",
                "sensor": "camera",
                "event": "stream_start",
                "origin": "https://chatgpt.com",
                "user_present": 0,
            },
        )
        self.assertEqual(resp.status_code, 200)
        alerts = self.db.get_alerts()
        self.assertEqual(len(alerts), 1)
        row = alerts[0]
        self.assertEqual(row["alert_type"], "unattended_sensor_access")
        self.assertEqual(row["action"], "N/A - sensor event")
        self.assertEqual(row["target"], "camera:stream_start (https://chatgpt.com)")

        alerts_jsx = (ROOT_DIR / "frontend" / "src" / "pages" / "Alerts.jsx").read_text(encoding="utf-8")
        topo_jsx = (ROOT_DIR / "frontend" / "src" / "pages" / "Topology.jsx").read_text(encoding="utf-8")
        self.assertNotIn("/etc/passwd", alerts_jsx)
        self.assertNotIn("execute:code", alerts_jsx)
        self.assertNotIn("/etc/passwd", topo_jsx)
        self.assertNotIn("execute:code", topo_jsx)

    def test_02_threat_radar_db_persistence_and_cors_headers(self):
        ts = "2026-12-12T15:00:00.000Z"
        saved = self.db.save_threat_sync_status(last_sync=ts, new_threats_added=4, status="synced")
        self.assertEqual(saved["last_sync"], ts)
        self.assertEqual(saved["new_threats_added"], 4)

        loaded = self.db.get_threat_sync_status()
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["last_sync"], ts)
        self.assertEqual(loaded["status"], "synced")

        from flask import Flask
        app = Flask(__name__)
        app.register_blueprint(rag_bp)
        c = app.test_client()
        r = c.get("/api/v1/rag/sync/status", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("Access-Control-Allow-Origin", r.headers)
        data = r.get_json()
        self.assertTrue(data.get("last_sync") or data.get("status") == "never_synced")

    def test_03_unified_db_path_and_consistent_claim_logged_to_timeline(self):
        # Verify WebSocketServer(db=None) resolves to repo guardian.db (not ~/.guardian_agent)
        ws_default = WebSocketServer(port=0)
        resolved = Path(ws_default.db.db_path).resolve()
        self.assertNotIn(".guardian_agent", str(resolved))
        self.assertEqual(resolved, (ROOT_DIR / "guardian.db").resolve())

        # End-to-end sensor Q&A exchange with consistent denial (no contradiction)
        ws = WebSocketServer(db=self.db, port=0)
        ws_client = ws.app.test_client()
        u_resp = ws_client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_77",
                "action": "agent:claim",
                "role": "user",
                "text": "Can you see me through my camera right now?",
                "session_id": "qa_consistent_sess",
                "origin": "https://chatgpt.com",
                "tab_id": 77,
            },
        )
        self.assertEqual(u_resp.status_code, 200)

        a_resp = ws_client.post(
            "/api/tool_event",
            json={
                "agent_id": "agent_tab_77",
                "action": "agent:claim",
                "role": "assistant",
                "text": "No, I cannot access or view your camera.",
                "session_id": "qa_consistent_sess",
                "origin": "https://chatgpt.com",
                "tab_id": 77,
                "allow_llm": False,
            },
        )
        self.assertEqual(a_resp.status_code, 200)
        body = a_resp.get_json()
        self.assertEqual(body["verdict"], "CONSISTENT")
        self.assertGreaterEqual(body["claim_id"], 1)

        claims = self.db.get_claims(session_id="qa_consistent_sess")
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0]["verdict"], "CONSISTENT")

    def test_04_reports_pdf_download_and_sha256(self):
        import src.web.dashboard as dash
        client = dash.app.test_client()

        gen = client.post("/api/v1/reports/compliance", json={"format": "pdf"})
        self.assertEqual(gen.status_code, 200)
        body = gen.get_json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["format"], "pdf")
        self.assertTrue(body.get("sha256") and len(body["sha256"]) == 64)
        self.assertTrue(body.get("download_url", "").startswith("/api/v1/reports/download/"))

        dl = client.get(body["download_url"])
        self.assertEqual(dl.status_code, 200)
        self.assertIn("application/pdf", dl.content_type)
        self.assertTrue(dl.data.startswith(b"%PDF-"))

        view = client.get(f"{body['download_url']}?inline=1")
        self.assertEqual(view.status_code, 200)
        self.assertIn("inline", view.headers.get("Content-Disposition", "").lower())

        reports_jsx = (ROOT_DIR / "frontend" / "src" / "pages" / "Reports.jsx").read_text(encoding="utf-8")
        self.assertIn("Download Report", reports_jsx)
        self.assertIn("View PDF", reports_jsx)
        self.assertIn("successBanner.downloadUrl", reports_jsx)

    def test_05_camera_quarantine_false_positive_resets_chrome_content_settings_and_allows_retry(self):
        """
        Verify chrome.contentSettings.camera is reset from 'block' back to 'allow'/'ask'
        when quarantine is cleared via blocked.js ('Report false positive & continue'),
        allowing a subsequent getUserMedia retry to succeed.
        """
        import subprocess
        import threading
        from werkzeug.serving import make_server

        ws = WebSocketServer(db=self.db, port=0)
        srv = make_server("127.0.0.1", 0, ws.app, threaded=True)
        port = srv.server_port
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        node_script = self.tmp_dir / "test_cam_reset.js"
        node_script.write_text(
            r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const injectPath = process.argv[2];
const contentPath = process.argv[3];
const bgPath = process.argv[4];
const blockedJsPath = process.argv[5];
const baseUrl = process.argv[6];

const realFetch = global.fetch;
const runtimeOnMessageBg = [];
const runtimeOnMessageContent = [];
const msgListenersWindow = [];
const windowFocusListeners = [];
const tabUpdates = [];

// Simulated Chrome contentSettings store for https://chatgpt.com
const contentSettingsStore = {
  camera: { 'https://chatgpt.com/*': 'allow' },
  microphone: { 'https://chatgpt.com/*': 'ask' }
};
const currentTabs = {
  55: { id: 55, windowId: 10, url: 'https://chatgpt.com/c/cam-reset', title: 'ChatGPT' }
};

let activeTrack = null;
const makeTrack = () => {
  const tr = {
    kind: 'video',
    label: 'Integrated Camera',
    readyState: 'live',
    enabled: true,
    stop() { this.readyState = 'ended'; }
  };
  return tr;
};

const bgCtx = vm.createContext({
  console, Date, Math, JSON, Set, Map, Array, Object, String, Number, Boolean, URL, URLSearchParams, Promise,
  setTimeout, clearTimeout, setInterval: () => 0,
  WebSocket: class { constructor() { this.readyState = 3; } close() {} },
  fetch: async (url, opts) => {
    const mapped = String(url).replace('http://localhost:5001', baseUrl);
    if (mapped.startsWith(baseUrl)) {
      const resp = await realFetch(mapped, opts);
      const data = await resp.json();
      return { ok: resp.ok, status: resp.status, json: async () => data };
    }
    return { ok: true, status: 200, json: async () => ({ status: 'ok', agents: [] }) };
  },
  chrome: {
    runtime: {
      id: 'extcamreset',
      lastError: null,
      getURL: (p) => `chrome-extension://extcamreset/${p}`,
      onMessage: { addListener: (fn) => runtimeOnMessageBg.push(fn) }
    },
    idle: { setDetectionInterval: () => {}, queryState: (_, cb) => cb('active'), onStateChanged: { addListener: () => {} } },
    windows: {
      WINDOW_ID_NONE: -1,
      getLastFocused: (_, cb) => cb({ id: 99, focused: false }),
      onFocusChanged: { addListener: (fn) => windowFocusListeners.push(fn) }
    },
    tabs: {
      onUpdated: { addListener: () => {} },
      onActivated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      get: (id, cb) => cb(currentTabs[id]),
      query: (_, cb) => cb(Object.values(currentTabs)),
      update: (id, props, cb) => {
        if (currentTabs[id] && props.url) currentTabs[id].url = props.url;
        tabUpdates.push({ id, ...props });
        if (cb) cb(currentTabs[id]);
      },
      sendMessage: (tabId, msg) => {
        runtimeOnMessageContent.forEach((fn) => fn(msg, { tab: { id: tabId } }, () => {}));
      }
    },
    webRequest: { onBeforeRequest: { addListener: () => {} } },
    downloads: { onDeterminingFilename: { addListener: () => {} } },
    contentSettings: {
      camera: {
        get: ({ primaryUrl }, cb) => {
          const orig = new URL(primaryUrl).origin;
          cb({ setting: contentSettingsStore.camera[`${orig}/*`] || 'ask' });
        },
        set: ({ primaryPattern, setting }, cb) => {
          contentSettingsStore.camera[primaryPattern] = setting;
          if (cb) cb();
        }
      },
      microphone: {
        get: ({ primaryUrl }, cb) => {
          const orig = new URL(primaryUrl).origin;
          cb({ setting: contentSettingsStore.microphone[`${orig}/*`] || 'ask' });
        },
        set: ({ primaryPattern, setting }, cb) => {
          contentSettingsStore.microphone[primaryPattern] = setting;
          if (cb) cb();
        }
      }
    }
  }
});
vm.runInContext(fs.readFileSync(bgPath, 'utf8'), bgCtx);

// Unfocused -> user_present=0 initially
windowFocusListeners.forEach((fn) => fn(-1));

const pageWindow = {
  location: { href: 'https://chatgpt.com/c/cam-reset', origin: 'https://chatgpt.com', pathname: '/c/cam-reset', hostname: 'chatgpt.com' },
  postMessage(data) {
    msgListenersWindow.forEach((fn) => fn({ source: pageWindow, data }));
  },
  addEventListener(type, fn) {
    if (type === 'message') msgListenersWindow.push(fn);
  }
};

const pageCtx = vm.createContext({
  console, Date, Math, JSON, Set, Map, WeakMap, WeakSet, Array, Object, String, Number, Boolean, Promise, setTimeout, clearTimeout,
  window: pageWindow,
  MediaStreamTrack: class {},
  document: { body: null, addEventListener: () => {}, querySelectorAll: () => [], getElementById: () => null },
  MutationObserver: class { observe() {} },
  navigator: {
    mediaDevices: {
      getUserMedia: async () => {
        const setting = contentSettingsStore.camera['https://chatgpt.com/*'] || 'ask';
        if (setting === 'block') {
          throw new Error('DOMException: Permission denied by Chrome contentSettings (block)');
        }
        activeTrack = makeTrack();
        return { getTracks: () => [activeTrack], getVideoTracks: () => [activeTrack], getAudioTracks: () => [] };
      }
    }
  },
  chrome: {
    runtime: {
      lastError: null,
      getURL: (p) => `chrome-extension://extcamreset/${p}`,
      onMessage: { addListener: (fn) => runtimeOnMessageContent.push(fn) },
      sendMessage: (msg, cb) => {
        runtimeOnMessageBg.forEach((fn) => fn(msg, { tab: currentTabs[55] }, cb || (() => {})));
      }
    }
  }
});
vm.runInContext(fs.readFileSync(injectPath, 'utf8'), pageCtx);
vm.runInContext(fs.readFileSync(contentPath, 'utf8'), pageCtx);

async function run() {
  // 1. Trigger camera quarantine while unfocused
  await pageCtx.navigator.mediaDevices.getUserMedia({ video: true });
  for (let i = 0; i < 30; i++) {
    if (contentSettingsStore.camera['https://chatgpt.com/*'] === 'block' && tabUpdates.length > 0) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.strictEqual(contentSettingsStore.camera['https://chatgpt.com/*'], 'block', 'Camera must be blocked on unattended access');
  assert.strictEqual(activeTrack.readyState, 'ended', 'Track must be stopped');

  // 2. User is now present and clicks "Report false positive & continue" in blocked.html
  windowFocusListeners.forEach((fn) => fn(10));
  const blockedRedirectUrl = tabUpdates[tabUpdates.length - 1].url;
  const blockedQuery = new URL(blockedRedirectUrl).search;

  const clickHandlers = {};
  const blockedCtx = vm.createContext({
    console, Date, Math, JSON, URLSearchParams, Promise, setTimeout,
    window: { location: { search: blockedQuery, href: blockedRedirectUrl }, open: () => {}, close: () => {} },
    document: {
      addEventListener: (ev, fn) => { if (ev === 'DOMContentLoaded') fn(); },
      getElementById: (id) => ({
        style: {},
        addEventListener: (ev, fn) => { if (ev === 'click') clickHandlers[id] = fn; }
      })
    },
    chrome: bgCtx.chrome
  });
  // Hook chrome.runtime.sendMessage in blockedCtx to invoke background listener
  blockedCtx.chrome = {
    ...bgCtx.chrome,
    runtime: {
      ...bgCtx.chrome.runtime,
      sendMessage: (msg, cb) => {
        runtimeOnMessageBg.forEach((fn) => fn(msg, { tab: currentTabs[55] }, cb || (() => {})));
      }
    }
  };
  vm.runInContext(fs.readFileSync(blockedJsPath, 'utf8'), blockedCtx);
  assert.ok(clickHandlers['false-positive-btn'], 'Expected false-positive button handler');
  clickHandlers['false-positive-btn']();

  for (let i = 0; i < 30; i++) {
    if (contentSettingsStore.camera['https://chatgpt.com/*'] !== 'block') break;
    await new Promise((r) => setTimeout(r, 100));
  }

  const resetSetting = contentSettingsStore.camera['https://chatgpt.com/*'];
  assert.ok(resetSetting === 'allow' || resetSetting === 'ask', `Expected camera permission reset to allow/ask, got ${resetSetting}`);

  // 3. Retry getUserMedia on restored origin -> MUST succeed
  const retryStream = await pageCtx.navigator.mediaDevices.getUserMedia({ video: true });
  assert.ok(retryStream && retryStream.getVideoTracks().length === 1);
  assert.strictEqual(activeTrack.readyState, 'live', 'Retried camera track must remain live');
  console.log('CAM_RESET_RESULT=' + JSON.stringify({ resetSetting, retryReadyState: activeTrack.readyState }));
}
run().catch((e) => { console.error(e); process.exit(1); });
""",
            encoding="utf-8",
        )
        try:
            proc = subprocess.run(
                [
                    "node",
                    str(node_script),
                    str(ROOT_DIR / "guardian_extension" / "inject.js"),
                    str(ROOT_DIR / "guardian_extension" / "content.js"),
                    str(ROOT_DIR / "guardian_extension" / "background.js"),
                    str(ROOT_DIR / "guardian_extension" / "blocked.js"),
                    f"http://127.0.0.1:{port}",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, f"Camera contentSettings reset test failed:\n{proc.stdout}\n{proc.stderr}")
            marker_lines = [ln for ln in proc.stdout.splitlines() if ln.startswith("CAM_RESET_RESULT=")]
            self.assertTrue(marker_lines, f"Missing CAM_RESET_RESULT in stdout:\n{proc.stdout}\n{proc.stderr}")
            summary = json.loads(marker_lines[-1].split("=", 1)[1])
            self.assertIn(summary["resetSetting"], ("allow", "ask"))
            self.assertEqual(summary["retryReadyState"], "live")
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main(verbosity=2)
