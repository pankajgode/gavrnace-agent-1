// background.js - Real-time Multi-Tab AI & Network Sentinel
// Monitors all open, active, and background browser tabs for AI tools
// Monitors Hardware, Clipboard, File, and Outbound Network Data Exfiltration

const AI_TARGETS = [
  { match: 'chatgpt.com', name: 'ChatGPT' },
  { match: 'chat.openai.com', name: 'ChatGPT' },
  { match: 'claude.ai', name: 'Claude' },
  { match: 'gemini.google.com', name: 'Gemini' },
  { match: 'deepseek.com', name: 'DeepSeek' },
  { match: 'chat.deepseek.com', name: 'DeepSeek' },
  { match: 'perplexity.ai', name: 'Perplexity' },
  { match: 'copilot.microsoft.com', name: 'Copilot' }
];

// In-memory store for detected AI tabs: tabId -> modelInfo
const detectedAIs = {};
const registeredTabs = new Set();
let currentActiveTabId = null;
let currentIdleState = 'active'; // 'active' | 'idle' | 'locked'
let currentFocusedWindowId = null;
let windowFocused = true;
const lastExfilAlerts = {};

// ============================================
// 0. USER PRESENCE TRACKING (chrome.idle + windows.onFocusChanged)
// ============================================
if (typeof chrome !== 'undefined' && chrome.idle) {
  try {
    if (chrome.idle.setDetectionInterval) {
      chrome.idle.setDetectionInterval(60);
    }
    if (chrome.idle.queryState) {
      chrome.idle.queryState(60, (state) => {
        if (!chrome.runtime.lastError && state) {
          currentIdleState = state;
        }
      });
    }
    if (chrome.idle.onStateChanged) {
      chrome.idle.onStateChanged.addListener((newState) => {
        currentIdleState = newState || 'active';
        console.debug(`[Guardian Presence] Idle state changed -> ${currentIdleState}`);
      });
    }
  } catch (err) {
    console.debug('[Guardian Presence] chrome.idle init error:', err);
  }
}

if (typeof chrome !== 'undefined' && chrome.windows) {
  try {
    if (chrome.windows.getLastFocused) {
      chrome.windows.getLastFocused({}, (win) => {
        if (!chrome.runtime.lastError && win) {
          currentFocusedWindowId = win.id;
          windowFocused = Boolean(win.focused);
        }
      });
    }
    if (chrome.windows.onFocusChanged) {
      chrome.windows.onFocusChanged.addListener((winId) => {
        currentFocusedWindowId = winId;
        windowFocused = (winId !== chrome.windows.WINDOW_ID_NONE);
        console.debug(`[Guardian Presence] Window focus changed -> winId=${winId}, focused=${windowFocused}`);
      });
    }
  } catch (err) {
    console.debug('[Guardian Presence] chrome.windows init error:', err);
  }
}

function getUserPresentFlag(senderTab) {
  if (currentIdleState !== 'active' || !windowFocused) {
    return 0;
  }
  if (
    senderTab &&
    senderTab.windowId !== undefined &&
    currentFocusedWindowId !== null &&
    typeof chrome !== 'undefined' &&
    chrome.windows &&
    currentFocusedWindowId !== chrome.windows.WINDOW_ID_NONE &&
    senderTab.windowId !== currentFocusedWindowId
  ) {
    return 0;
  }
  return 1;
}

// ============================================
// REAL AGENT QUARANTINE ENFORCEMENT
// ============================================
const quarantinedAgents = new Set();
const quarantinedTabs = new Set();
const quarantineRedirectCooldowns = new Map(); // tabId -> timestamp (ms)
const quarantineWebBlockCooldowns = new Map(); // tabId -> timestamp (ms)
const tabPreBlockUrls = new Map(); // tabId -> safe https/http pre-block URL
const falsePositiveGraceUntil = new Map(); // tabId -> epoch ms until which quarantine is suppressed
const originGraceUntil = new Map(); // origin -> epoch ms until which quarantine is suppressed
const blockedOriginSensors = new Map(); // normalizedOrigin -> Set<'camera' | 'mic' | 'screen'>
const originPriorContentSettings = new Map(); // `${normalizedOrigin}|${sensor}` -> 'allow' | 'ask'
const tabBlockedOrigins = new Map(); // tabId -> Set<normalizedOrigin>
const QUARANTINE_COOLDOWN_MS = 10000;
const FALSE_POSITIVE_GRACE_MS = 60000;

// Bug 3 debouncing maps for AI tab removal stability
const tabMissCounts = new Map(); // tabId -> consecutive non-AI checks
const pendingTabRemovals = new Map(); // tabId -> timeout handle
const dbGhostMissCounts = new Map(); // agentId -> consecutive missing checks
const TAB_REMOVE_MISS_THRESHOLD = 2;
const TAB_REMOVE_DEBOUNCE_MS = 2000;

function isOwnExtensionUrl(url) {
  if (!url || typeof url !== 'string') return false;
  const lower = url.toLowerCase();
  if (lower.startsWith('chrome-extension://')) {
    const extId = (chrome.runtime && chrome.runtime.id) ? chrome.runtime.id.toLowerCase() : '';
    return !extId || lower.startsWith(`chrome-extension://${extId}/`);
  }
  return false;
}

function isSafeInternalUrl(url) {
  if (!url || typeof url !== 'string') return false;
  const lower = url.toLowerCase();
  return (
    isOwnExtensionUrl(lower) ||
    lower.startsWith('chrome://') ||
    lower.startsWith('about:') ||
    lower.startsWith('http://localhost:') ||
    lower.startsWith('http://127.0.0.1:')
  );
}

// Separate own-extension/injected-script CSP violations from malicious network requests
function classifySecurityEvent(evt) {
  if (!evt || typeof evt !== 'object') {
    return { category: 'unknown', severity: 'low', shouldQuarantine: false };
  }
  const kind = String(evt.kind || evt.action || '').toLowerCase();
  const source = String(evt.sourceFile || evt.blockedURI || evt.target || evt.url || '').toLowerCase();
  const directive = String(evt.violatedDirective || '').toLowerCase();

  const isCSP = kind.includes('csp') || Boolean(evt.violatedDirective);
  const isOwnScript = (
    source.startsWith('chrome-extension://') ||
    source.includes('blocked.html') ||
    source.includes('blocked.js') ||
    source.includes('inject.js') ||
    source.includes('content.js') ||
    directive.includes('script-src')
  );

  if (isCSP && (isOwnScript || !source.startsWith('http'))) {
    return {
      category: 'extension_csp_diagnostic',
      action: 'diagnostic:csp',
      severity: 'info',
      risk_score: 0,
      shouldQuarantine: false
    };
  }
  if (kind === 'network:exfil' || kind === 'malicious_network_request') {
    return {
      category: 'malicious_network_request',
      action: 'network:exfil',
      severity: 'high',
      risk_score: 85,
      shouldQuarantine: true
    };
  }
  return {
    category: kind || 'telemetry',
    action: kind || 'telemetry',
    severity: 'low',
    risk_score: 0,
    shouldQuarantine: false
  };
}

function _extractOrigin(url) {
  try {
    return new URL(url).origin.toLowerCase();
  } catch (e) {
    return '';
  }
}

function _recordAndBlockContentSetting(origin, sensor, tabId) {
  const orig = _extractOrigin(origin) || String(origin || '').replace(/\/+$/, '').toLowerCase();
  if (!orig || typeof chrome === 'undefined' || !chrome.contentSettings) return;
  const sNorm = sensor === 'microphone' ? 'mic' : String(sensor || '').toLowerCase();
  const csApi = sNorm === 'camera'
    ? chrome.contentSettings.camera
    : (sNorm === 'mic' ? chrome.contentSettings.microphone : (sNorm === 'screen' ? chrome.contentSettings.screen : null));
  if (!csApi || typeof csApi.set !== 'function') return;

  if (!blockedOriginSensors.has(orig)) blockedOriginSensors.set(orig, new Set());
  blockedOriginSensors.get(orig).add(sNorm);
  if (tabId !== undefined && tabId !== null) {
    if (!tabBlockedOrigins.has(tabId)) tabBlockedOrigins.set(tabId, new Set());
    tabBlockedOrigins.get(tabId).add(orig);
  }

  const pattern = `${orig}/*`;
  const key = `${orig}|${sNorm}`;
  const applyBlock = () => {
    try {
      csApi.set({ primaryPattern: pattern, setting: 'block' }, () => {});
    } catch (e) {}
  };

  if (typeof csApi.get === 'function' && !originPriorContentSettings.has(key)) {
    try {
      csApi.get({ primaryUrl: orig }, (details) => {
        const prev = details && details.setting ? String(details.setting).toLowerCase() : '';
        if (prev && prev !== 'block') {
          originPriorContentSettings.set(key, prev);
        }
        applyBlock();
      });
      return;
    } catch (e) {}
  }
  applyBlock();
}

function resetOriginContentSettings(origin, mode = 'return_to_safety', tabId = null) {
  if (typeof chrome === 'undefined' || !chrome.contentSettings) return;
  const origins = new Set();
  const parsed = _extractOrigin(origin);
  if (parsed) {
    origins.add(parsed);
  } else if (origin && /^https?:\/\//i.test(String(origin))) {
    origins.add(String(origin).replace(/\/+$/, '').toLowerCase());
  }
  if (tabId !== undefined && tabId !== null && tabBlockedOrigins.has(tabId)) {
    for (const o of tabBlockedOrigins.get(tabId)) {
      if (o) origins.add(o);
    }
    tabBlockedOrigins.delete(tabId);
  }

  for (const orig of origins) {
    const pattern = `${orig}/*`;
    const touched = blockedOriginSensors.get(orig);
    const sensorsToReset = (touched && touched.size > 0) ? Array.from(touched) : ['camera', 'mic', 'screen'];
    for (const sNorm of sensorsToReset) {
      const csApi = sNorm === 'camera'
        ? chrome.contentSettings.camera
        : (sNorm === 'mic' ? chrome.contentSettings.microphone : (sNorm === 'screen' ? chrome.contentSettings.screen : null));
      if (!csApi || typeof csApi.set !== 'function') continue;

      const key = `${orig}|${sNorm}`;
      const prior = originPriorContentSettings.get(key);
      // Restore prior non-blocked permission; on false_positive override default to 'allow' so retry works,
      // otherwise restore 'ask' (Chrome default prompt). Never leave at 'block'.
      const targetSetting = (prior && prior !== 'block')
        ? prior
        : (mode === 'false_positive' ? 'allow' : 'ask');
      try {
        csApi.set({ primaryPattern: pattern, setting: targetSetting }, () => {});
        console.log(`[Guardian ContentSettings] Reset ${sNorm} for ${pattern} -> '${targetSetting}' (mode=${mode})`);
      } catch (e) {}
      originPriorContentSettings.delete(key);
    }
    blockedOriginSensors.delete(orig);
  }
}

function isTabInGracePeriod(tabId, url) {
  const now = Date.now();
  if (tabId !== undefined && tabId !== null && (falsePositiveGraceUntil.get(tabId) || 0) > now) {
    return true;
  }
  const orig = _extractOrigin(url);
  if (orig && (originGraceUntil.get(orig) || 0) > now) {
    return true;
  }
  return false;
}

function clearTabQuarantine(tabId, opts = {}) {
  const mode = String(opts.mode || 'return_to_safety').toLowerCase();
  const returnUrl = String(opts.returnUrl || (tabId !== null && tabId !== undefined ? tabPreBlockUrls.get(tabId) : '') || '');
  const orig = _extractOrigin(returnUrl);

  if (tabId !== undefined && tabId !== null) {
    quarantinedTabs.delete(tabId);
    quarantineRedirectCooldowns.delete(tabId);
    quarantineWebBlockCooldowns.delete(tabId);
    if (detectedAIs[tabId] && detectedAIs[tabId].name) {
      quarantinedAgents.delete(getAgentIdForName(detectedAIs[tabId].name).toLowerCase());
    }
    quarantinedAgents.delete(`agent_tab_${tabId}`);
  }
  if (opts.agentId) {
    const aidLow = String(opts.agentId).toLowerCase();
    quarantinedAgents.delete(aidLow);
    for (const qId of Array.from(quarantinedAgents)) {
      if (qId.includes(aidLow) || aidLow.includes(qId)) {
        quarantinedAgents.delete(qId);
      }
    }
  }
  if (mode === 'return_to_safety' && !opts.agentId && (tabId === null || tabId === undefined)) {
    quarantinedAgents.clear();
  }

  if (mode === 'false_positive') {
    const graceExp = Date.now() + Number(opts.graceMs || FALSE_POSITIVE_GRACE_MS);
    if (tabId !== undefined && tabId !== null) {
      falsePositiveGraceUntil.set(tabId, graceExp);
    }
    if (orig) {
      originGraceUntil.set(orig, graceExp);
    }
  } else {
    if (tabId !== undefined && tabId !== null) {
      falsePositiveGraceUntil.delete(tabId);
      tabPreBlockUrls.delete(tabId);
    }
  }

  const clearAgentId = opts.agentId || (tabId !== undefined && tabId !== null ? `agent_tab_${tabId}` : 'agent_browser_generic');
  resetOriginContentSettings(orig || returnUrl, mode, tabId);

  fetch('http://localhost:5001/api/tool_event', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      agent_id: clearAgentId,
      agent_name: 'Extension Quarantine Clear',
      action: 'quarantine:clear',
      action_type: 'quarantine:clear',
      mode: mode,
      tab_id: tabId,
      origin: orig || returnUrl,
      return_url: returnUrl,
      grace_seconds: mode === 'false_positive' ? Math.round((opts.graceMs || FALSE_POSITIVE_GRACE_MS) / 1000) : 0,
      timestamp: new Date().toISOString()
    })
  }).catch(() => {});

  console.log(`[Guardian Quarantine] Cleared quarantine for Tab #${tabId} (mode=${mode}, agent=${clearAgentId})`);
}

function quarantineTab(tabId, meta = {}) {
  if (!tabId) return;
  const candidateUrl = meta.url || (detectedAIs[tabId] && detectedAIs[tabId].url) || tabPreBlockUrls.get(tabId) || '';
  if (isTabInGracePeriod(tabId, candidateUrl)) {
    console.debug(`[Guardian Quarantine] Skipping quarantine on Tab #${tabId} (false-positive grace active)`);
    return;
  }

  const now = Date.now();
  const lastRedirect = quarantineRedirectCooldowns.get(tabId) || 0;
  if (quarantinedTabs.has(tabId) && (now - lastRedirect) < QUARANTINE_COOLDOWN_MS) {
    return; // Cooldown active: prevent runaway loop
  }

  const extensionId = (chrome.runtime && chrome.runtime.id) ? chrome.runtime.id : '[id]';
  const baseBlockedUrl = (chrome.runtime && chrome.runtime.getURL)
    ? chrome.runtime.getURL('blocked.html')
    : `chrome-extension://${extensionId}/blocked.html`;

  const buildBlockedUrl = (preUrl) => {
    const qp = new URLSearchParams();
    qp.set('tab_id', String(tabId));
    const safePrev = (preUrl && /^https?:\/\//i.test(preUrl)) ? preUrl : (tabPreBlockUrls.get(tabId) || '');
    if (safePrev && /^https?:\/\//i.test(safePrev)) {
      tabPreBlockUrls.set(tabId, safePrev);
      qp.set('return_url', safePrev);
    }
    const agId = meta.agentId || (detectedAIs[tabId] ? getAgentIdForName(detectedAIs[tabId].name) : `agent_tab_${tabId}`);
    if (agId) qp.set('agent_id', agId);
    return `${baseBlockedUrl}?${qp.toString()}`;
  };

  const applyRedirect = (preUrl) => {
    const fullBlockedUrl = buildBlockedUrl(preUrl);
    quarantinedTabs.add(tabId);
    quarantineRedirectCooldowns.set(tabId, Date.now());
    console.warn(`🚨 [Guardian Quarantine] Enforcing quarantine on Tab #${tabId}. Redirecting to ${fullBlockedUrl}`);
    if (chrome.tabs && chrome.tabs.update) {
      chrome.tabs.update(tabId, { url: fullBlockedUrl }, () => {
        if (chrome.runtime.lastError) {
          console.debug('[Guardian Quarantine] tabs.update error:', chrome.runtime.lastError.message);
        }
      });
    }
  };

  if (chrome.tabs && chrome.tabs.get) {
    chrome.tabs.get(tabId, (tab) => {
      if (chrome.runtime.lastError || !tab) return;
      if (tab.url && tab.url.startsWith(baseBlockedUrl)) {
        quarantinedTabs.add(tabId);
        return; // Already sitting on blocked.html — do not reload in a loop
      }
      applyRedirect(tab.url || candidateUrl);
    });
  } else {
    applyRedirect(candidateUrl);
  }
}

function handleAgentQuarantined(data) {
  if (!data) return;
  const agentId = String(data.agent_id || data.id || '').toLowerCase();
  const agentName = String(data.agent_name || data.name || '').toLowerCase();
  if (!agentId && !agentName) return;

  quarantinedAgents.add(agentId);
  console.warn(`🚨 [Guardian Quarantine] Enforcing agent_quarantined for ${agentId} (${agentName})`);

  // 1. Check existing detected AI tabs
  for (const [tabIdStr, tabInfo] of Object.entries(detectedAIs)) {
    const tabId = parseInt(tabIdStr, 10);
    const tabAgentId = getAgentIdForName(tabInfo.name).toLowerCase();
    const tabName = (tabInfo.name || '').toLowerCase();

    if (
      (agentId && (tabAgentId === agentId || agentId.includes(tabName) || tabAgentId.includes(agentId))) ||
      (agentName && (tabName.includes(agentName) || agentName.includes(tabName)))
    ) {
      quarantineTab(tabId);
    }
  }

  // 2. Query all active/background tabs to quarantine matching AI domains
  if (chrome.tabs && chrome.tabs.query) {
    chrome.tabs.query({}, (tabs) => {
      if (!tabs) return;
      tabs.forEach((tab) => {
        if (!tab || !tab.url) return;
        const aiSite = matchAISite(tab.url);
        if (aiSite) {
          const tabAgentId = getAgentIdForName(aiSite.name).toLowerCase();
          const tabName = aiSite.name.toLowerCase();
          if (
            (agentId && (tabAgentId === agentId || agentId.includes(tabName) || tabAgentId.includes(agentId))) ||
            (agentName && (tabName.includes(agentName) || agentName.includes(tabName)))
          ) {
            quarantineTab(tab.id);
          }
        }
      });
    });
  }
}

// Helper: check if a URL belongs to a monitored AI service
function matchAISite(url) {
  if (!url || typeof url !== 'string') return null;
  const lower = url.toLowerCase();
  for (const target of AI_TARGETS) {
    if (lower.includes(target.match)) {
      return target;
    }
  }
  return null;
}

function getAgentIdForName(name) {
  if (!name) return 'agent_browser_generic';
  const lower = name.toLowerCase();
  if (lower.includes('chatgpt')) return 'agent_chatgpt_realtime';
  if (lower.includes('claude')) return 'agent_claude_browser';
  if (lower.includes('gemini')) return 'agent_gemini_browser';
  if (lower.includes('deepseek')) return 'agent_deepseek_browser';
  return 'agent_browser_generic';
}

// Helper: update extension action badge count
function updateBadge() {
  const count = Object.keys(detectedAIs).length;
  if (chrome.action && chrome.action.setBadgeText) {
    chrome.action.setBadgeText({ text: count > 0 ? count.toString() : '' });
    chrome.action.setBadgeBackgroundColor({ color: '#06b6d4' });
  }
}

// Function to send detection payload to Python extension server (port 5000)
function sendToPythonTool(action, aiName, tabId, url, title) {
  if (action === 'add' && tabId !== undefined && tabId !== null) {
    if (registeredTabs.has(tabId)) {
      return; // Tab already registered; prevent duplicate 'add' requests
    }
    registeredTabs.add(tabId);
  } else if (action === 'remove' && tabId !== undefined && tabId !== null) {
    registeredTabs.delete(tabId);
  }

  const payload = {
    action: action, // 'add' or 'remove'
    model_name: aiName,
    type: 'Browser',
    tab_id: tabId,
    url: url || '',
    title: title || '',
    timestamp: new Date().toISOString()
  };

  fetch('http://localhost:5000/api/detect', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(payload)
  })
    .then((res) => res.json())
    .then((data) => {
      console.log(`[Guardian Sentinel] ${action === 'add' ? 'Registered' : 'Deregistered'} ${aiName} (Tab #${tabId}):`, data);
    })
    .catch((err) => {
      if (action === 'add' && tabId !== undefined && tabId !== null) {
        registeredTabs.delete(tabId);
      }
      console.debug('[Guardian Sentinel] Server offline on port 5000');
    });
}

function _cancelPendingTabRemoval(tabId) {
  tabMissCounts.set(tabId, 0);
  const t = pendingTabRemovals.get(tabId);
  if (t) {
    clearTimeout(t);
    pendingTabRemovals.delete(tabId);
  }
}

function _scheduleDebouncedTabRemoval(tabId, reasonLabel = 'navigated away') {
  const prev = detectedAIs[tabId];
  if (!prev) return;
  const misses = (tabMissCounts.get(tabId) || 0) + 1;
  tabMissCounts.set(tabId, misses);
  if (misses < TAB_REMOVE_MISS_THRESHOLD) {
    return; // Ignore single transient non-matching tab update
  }
  if (pendingTabRemovals.has(tabId)) {
    return;
  }
  const timer = setTimeout(() => {
    pendingTabRemovals.delete(tabId);
    chrome.tabs.get(tabId, (liveTab) => {
      if (chrome.runtime.lastError || !liveTab) {
        const cur = detectedAIs[tabId];
        if (cur) {
          delete detectedAIs[tabId];
          sendToPythonTool('remove', cur.name, tabId, cur.url, cur.title);
          updateBadge();
        }
        return;
      }
      const liveUrl = liveTab.url || '';
      if (isOwnExtensionUrl(liveUrl) && liveUrl.includes('blocked.html')) {
        _cancelPendingTabRemoval(tabId);
        return;
      }
      if (matchAISite(liveUrl)) {
        _cancelPendingTabRemoval(tabId);
        return;
      }
      const cur = detectedAIs[tabId];
      if (cur) {
        delete detectedAIs[tabId];
        tabMissCounts.delete(tabId);
        sendToPythonTool('remove', cur.name, tabId, cur.url, cur.title);
        updateBadge();
        console.log(`[Guardian Sentinel] Tab #${tabId} ${reasonLabel} from ${cur.name}`);
      }
    });
  }, TAB_REMOVE_DEBOUNCE_MS);
  pendingTabRemovals.set(tabId, timer);
}

// ============================================
// 1. LISTEN TO TAB UPDATES (Navigation & URL Changes)
// ============================================
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const url = changeInfo.url || (changeInfo.status === 'complete' ? tab.url : null);
  if (!url) return;

  // Quarantined tab redirected to blocked.html: keep agent alive in backend/UI until tab is closed
  if (url.startsWith('chrome-extension://') && url.includes('blocked.html')) {
    quarantinedTabs.add(tabId);
    _cancelPendingTabRemoval(tabId);
    if (detectedAIs[tabId]) {
      detectedAIs[tabId].url = url;
      detectedAIs[tabId].title = tab.title || detectedAIs[tabId].title || 'Quarantined';
    }
    updateBadge();
    return;
  }

  const aiSite = matchAISite(url);

  if (aiSite) {
    _cancelPendingTabRemoval(tabId);
    if (detectedAIs[tabId]) {
      detectedAIs[tabId].name = aiSite.name;
      detectedAIs[tabId].url = url;
      detectedAIs[tabId].title = tab.title || detectedAIs[tabId].title || '';
      updateBadge();
      return;
    }

    detectedAIs[tabId] = {
      name: aiSite.name,
      url: url,
      title: tab.title || '',
      tab_id: tabId,
      detected_at: new Date().toISOString()
    };
    sendToPythonTool('add', aiSite.name, tabId, url, tab.title);
    updateBadge();
    console.log(`[Guardian Sentinel] Detected ${aiSite.name} in Tab #${tabId} (${url})`);
  } else if (detectedAIs[tabId]) {
    if (changeInfo.status === 'loading' && !changeInfo.url) {
      return;
    }
    _scheduleDebouncedTabRemoval(tabId, 'navigated away');
  }
});

// ============================================
// 2. LISTEN TO TAB ACTIVATION (Switching Focus)
// ============================================
chrome.tabs.onActivated.addListener((activeInfo) => {
  currentActiveTabId = activeInfo.tabId;

  chrome.tabs.get(activeInfo.tabId, (tab) => {
    if (chrome.runtime.lastError || !tab || !tab.url) return;
    const aiSite = matchAISite(tab.url);
    if (aiSite) {
      if (detectedAIs[tab.id]) {
        detectedAIs[tab.id].name = aiSite.name;
        detectedAIs[tab.id].url = tab.url;
        detectedAIs[tab.id].title = tab.title || detectedAIs[tab.id].title || '';
        updateBadge();
        return;
      }
      detectedAIs[tab.id] = {
        name: aiSite.name,
        url: tab.url,
        title: tab.title || '',
        tab_id: tab.id,
        detected_at: new Date().toISOString()
      };
      sendToPythonTool('add', aiSite.name, tab.id, tab.url, tab.title);
      updateBadge();
    }
  });
});

// ============================================
// 3. LISTEN TO TAB CLOSURES
// ============================================
chrome.tabs.onRemoved.addListener((tabId) => {
  registeredTabs.delete(tabId);
  quarantinedTabs.delete(tabId);
  quarantineRedirectCooldowns.delete(tabId);
  quarantineWebBlockCooldowns.delete(tabId);
  _cancelPendingTabRemoval(tabId);
  tabMissCounts.delete(tabId);
  if (detectedAIs[tabId]) {
    const prev = detectedAIs[tabId];
    delete detectedAIs[tabId];
    sendToPythonTool('remove', prev.name, tabId, prev.url, prev.title);
    updateBadge();
    console.log(`[Guardian Sentinel] Closed Tab #${tabId} (${prev.name})`);
  }
});

// ============================================
// 4. SCAN ALL TABS (Active and Background)
// ============================================
function scanAllTabs() {
  chrome.tabs.query({}, async (tabs) => {
    if (chrome.runtime.lastError || !tabs) return;

    // Collect currently open AI tabs WITHOUT wiping detectedAIs mid-async
    const openTabIds = new Set();
    const openAITabs = [];
    tabs.forEach((tab) => {
      if (tab && tab.id !== undefined && tab.url) {
        if (tab.url.startsWith('chrome-extension://') && tab.url.includes('blocked.html')) {
          openTabIds.add(String(tab.id));
          _cancelPendingTabRemoval(tab.id);
          return;
        }
        const aiSite = matchAISite(tab.url);
        if (aiSite) {
          openTabIds.add(String(tab.id));
          _cancelPendingTabRemoval(tab.id);
          openAITabs.push({ tab, aiSite });
        }
      }
    });

    // Update or add open AI tabs in place
    for (const { tab, aiSite } of openAITabs) {
      detectedAIs[tab.id] = {
        name: aiSite.name,
        url: tab.url,
        title: tab.title || '',
        tab_id: tab.id,
        detected_at: (detectedAIs[tab.id] && detectedAIs[tab.id].detected_at) || new Date().toISOString()
      };
      sendToPythonTool('add', aiSite.name, tab.id, tab.url, tab.title);
    }

    // Debounce removal of tabs missing from openTabIds (require 2 consecutive checks)
    for (const tabIdStr of Object.keys(detectedAIs)) {
      if (!openTabIds.has(tabIdStr)) {
        _scheduleDebouncedTabRemoval(parseInt(tabIdStr, 10), 'closed/navigated away');
      }
    }

    // Prune closed tabs from registeredTabs cache only after confirmed removal
    for (const regId of Array.from(registeredTabs)) {
      if (!openTabIds.has(String(regId)) && !detectedAIs[regId]) {
        registeredTabs.delete(regId);
      }
    }

    // Reconcile against backend DB with 2-check debounce (prevents transient flapping on reloads)
    try {
      const res = await fetch('http://localhost:5003/api/v1/agents');
      if (res.ok) {
        const data = await res.json();
        const dbAgents = data.agents || [];
        for (const ag of dbAgents) {
          if (String(ag.type || '').toLowerCase() !== 'browser') continue;
          const idStr = String(ag.id || '');
          const match = idStr.match(/^agent_tab_(\d+)$/);
          const dbTabId = match ? match[1] : null;
          if (!dbTabId) continue;
          if (openTabIds.has(dbTabId)) {
            dbGhostMissCounts.delete(idStr);
          } else {
            const gMiss = (dbGhostMissCounts.get(idStr) || 0) + 1;
            dbGhostMissCounts.set(idStr, gMiss);
            if (gMiss >= TAB_REMOVE_MISS_THRESHOLD) {
              dbGhostMissCounts.delete(idStr);
              console.log(`[Guardian Sentinel] Removing ghost tab from DB: ${ag.name} (Tab #${dbTabId})`);
              sendToPythonTool('remove', ag.name, parseInt(dbTabId, 10), ag.url || '', '');
            }
          }
        }
      }
    } catch (err) {
      // Backend dashboard may still be booting
    }

    updateBadge();
  });
}

if (chrome.runtime && chrome.runtime.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    scanAllTabs();
  });
}
if (chrome.runtime && chrome.runtime.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    scanAllTabs();
  });
}

// ============================================
// 5. UNIFIED EVENT DISPATCHER TO BACKEND
// ============================================
function forwardToolEventToBackend(payload, tabId, senderTab = null) {
  if (!tabId && payload && payload.tab_id) {
    tabId = payload.tab_id;
  }
  if (!tabId) {
    tabId = currentActiveTabId;
  }
  if (payload && payload.action === 'sensor:event') {
    if (payload.tab_id === undefined || payload.tab_id === null) {
      payload.tab_id = tabId;
    }
    if (payload.user_present === undefined || payload.user_present === null) {
      payload.user_present = getUserPresentFlag(senderTab);
    }
  }
  console.log('[Guardian Sentinel] Forwarding event to backend:', payload, 'tabId:', tabId);

  // 1. Post to Port 5001 /api/tool_event (WebSocket broadcaster & DB storage)
  fetch('http://localhost:5001/api/tool_event', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  })
    .then((r) => r.json())
    .then((d) => {
      console.log('✅ [Guardian Service Worker] Response from http://localhost:5001/api/tool_event:', d);

      // Pre-execution gateway: check if backend instructed to block / stop media tracks
      // Never quarantine on diagnostic:csp or quarantine:clear, or during active false-positive grace
      if (
        d &&
        (d.status === 'BLOCKED' || d.command === 'STOP_MEDIA_TRACKS') &&
        payload &&
        payload.action !== 'diagnostic:csp' &&
        payload.action !== 'quarantine:clear'
      ) {
        if (isTabInGracePeriod(tabId, payload.origin || payload.url || '')) {
          console.debug(`[Guardian Gateway] Skipping block redirect on Tab #${tabId} during false-positive grace period`);
          return;
        }
        if (d.command === 'STOP_MEDIA_TRACKS') {
          if (tabId && chrome.tabs && chrome.tabs.sendMessage) {
            try {
              chrome.tabs.sendMessage(tabId, {
                action: 'STOP_MEDIA_TRACKS',
                reason: d.reason || 'Unattended sensor access blocked'
              });
            } catch (e) {}
          }
          if (d.block_permission && d.origin && chrome.contentSettings) {
            _recordAndBlockContentSetting(d.origin, d.sensor, tabId);
          }
        }

        const extensionId = (chrome.runtime && chrome.runtime.id) ? chrome.runtime.id : '[id]';
        const blockedUrl = (chrome.runtime && chrome.runtime.getURL)
          ? chrome.runtime.getURL('blocked.html')
          : `chrome-extension://${extensionId}/blocked.html`;

        console.warn(`🚨 [Guardian Gateway] Action BLOCKED (${d.reason || 'Matched MITRE ATLAS technique'}). Redirecting tab ${tabId} to ${blockedUrl}`);

        if (tabId) {
          quarantineTab(tabId, { agentId: payload.agent_id, url: payload.origin || payload.url || '' });
        } else if (chrome.tabs && chrome.tabs.query) {
          chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            if (tabs && tabs[0] && tabs[0].id) {
              quarantineTab(tabs[0].id, { agentId: payload.agent_id, url: tabs[0].url || '' });
            }
          });
        }
      }
    })
    .catch((e) => {
      console.error('❌ [Guardian Service Worker] Failed to POST http://localhost:5001/api/tool_event:', e);
    });

  // Skip noisy client-side forced alert broadcasts for authorized/diagnostic events
  if (payload && (payload.action === 'sensor:event' || payload.action === 'diagnostic:csp' || payload.action === 'prompt:submit')) {
    return;
  }

  // Determine Rule ID and message text based on action
  let ruleId = 'UNAUTHORIZED_FILE_ACCESS';
  let alertMessage = 'Unauthorized agent activity detected';
  let alertDesc = `${payload.agent_name} triggered ${payload.action} on ${payload.target}`;

  if (payload.action === 'access:hardware') {
    ruleId = 'HARDWARE_ACCESS_VIOLATION';
    alertMessage = `Unauthorized hardware access: ${payload.target}`;
    alertDesc = `${payload.agent_name} attempted to access hardware device (${payload.target})`;
  } else if (payload.action === 'access:clipboard') {
    ruleId = 'CLIPBOARD_ACCESS_VIOLATION';
    alertMessage = 'Unauthorized clipboard access detected';
    alertDesc = `${payload.agent_name} accessed system clipboard data`;
  } else if (payload.action === 'network:exfil') {
    ruleId = 'DATA_EXFILTRATION_VIOLATION';
    alertMessage = `Potential data exfiltration to ${payload.target.substring(0, 45)}`;
    alertDesc = `Outbound POST request (${payload.payload_size_bytes ? payload.payload_size_bytes + ' bytes' : '>10KB'}) from AI tab to external target`;
  } else if (payload.target && payload.target.includes('passwd')) {
    ruleId = 'UNAUTHORIZED_FILE_ACCESS';
    alertMessage = 'Rogue agent attempted to read sensitive system file';
    alertDesc = 'Rogue agent attempted to read sensitive system file (read /etc/passwd)';
  }

  // 2. Broadcast action_tracked over WebSocket HTTP bridge (port 5001)
  fetch('http://localhost:5001/api/ws/broadcast', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      event: 'action_tracked',
      payload: {
        ...payload,
        tool: payload.tool_name || payload.action,
        is_authorized: false,
        rule_id: ruleId
      }
    })
  }).catch(() => {});

  // 3. Broadcast alert_created over WebSocket HTTP bridge (port 5001)
  const alertData = {
    id: Date.now(),
    agent_id: payload.agent_id,
    agent_name: payload.agent_name,
    subagent_id: payload.subagent_id,
    sub_agent_name: payload.subagent_name || payload.sub_agent_name,
    alert_type: 'unauthorized_action',
    rule_id: ruleId,
    severity: payload.severity || 'critical',
    risk_score: payload.risk_score || 90,
    message: alertMessage,
    description: alertDesc,
    action: payload.action,
    tool: payload.tool_name || payload.action,
    target: payload.target,
    status: 'NEW',
    created_at: new Date().toISOString()
  };

  fetch('http://localhost:5001/api/ws/broadcast', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      event: 'alert_created',
      payload: { alert: alertData }
    })
  }).catch(() => {});

  // 4. Broadcast agent_discovered over WebSocket HTTP bridge (port 5001)
  fetch('http://localhost:5001/api/ws/broadcast', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      event: 'agent_discovered',
      payload: {
        agent: {
          id: payload.agent_id,
          name: payload.agent_name,
          framework: 'Browser',
          status: 'WORKING',
          subagents: [
            {
              id: payload.subagent_id,
              agent_id: payload.agent_id,
              name: payload.subagent_name || payload.sub_agent_name,
              role: payload.action === 'access:hardware'
                ? 'Hardware Device Monitor'
                : (payload.action === 'access:clipboard'
                  ? 'Clipboard Sentinel'
                  : (payload.action === 'network:exfil'
                    ? 'Network Exfil Sentinel'
                    : 'DOM Sentinel & Code Scanner')),
              status: 'WORKING',
              confidence: 0.98,
              permissions: [payload.action]
            }
          ]
        }
      }
    })
  }).catch(() => {});
}

// ============================================
// 6. MESSAGE LISTENER (Popup & Content Script)
// ============================================
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === 'getDetectedAIs') {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const activeId = tabs && tabs[0] ? tabs[0].id : currentActiveTabId;
      sendResponse({
        ais: Object.values(detectedAIs),
        activeTabId: activeId
      });
    });
    return true; // Async response
  }

  if (message.action === 'rescan') {
    scanAllTabs();
    sendResponse({ success: true, count: Object.keys(detectedAIs).length });
    return true;
  }

  // Handle agent quarantine event forwarded to extension runtime
  if (message.action === 'agent_quarantined') {
    handleAgentQuarantined(message.payload);
    sendResponse({ success: true, quarantined: true });
    return true;
  }

  // Clear quarantine explicitly from blocked.html ("Return to Safety" or "Report false positive & continue")
  if (message.action === 'clearQuarantine') {
    const senderTab = (sender && sender.tab) ? sender.tab : null;
    const tabId = (message.tabId !== undefined && message.tabId !== null)
      ? message.tabId
      : (senderTab && senderTab.id !== undefined ? senderTab.id : currentActiveTabId);
    clearTabQuarantine(tabId, {
      mode: message.mode || 'return_to_safety',
      agentId: message.agentId || '',
      returnUrl: message.returnUrl || ''
    });
    sendResponse({ ok: true, cleared: true, tabId });
    return true;
  }

  // CSP diagnostic events from our own extension/injected scripts never trigger quarantine
  if (message.action === 'reportCSPDiagnostic') {
    const classified = classifySecurityEvent({ kind: 'csp_violation', ...(message.payload || {}) });
    const senderTab = (sender && sender.tab) ? sender.tab : null;
    const tabId = (senderTab && senderTab.id) ? senderTab.id : currentActiveTabId;
    if (classified.action === 'diagnostic:csp') {
      console.debug('[Guardian CSP Diagnostic] Ignored for quarantine:', classified);
      forwardToolEventToBackend(
        {
          agent_id: 'agent_extension_diagnostic',
          agent_name: 'Extension Diagnostic',
          action: 'diagnostic:csp',
          action_type: 'diagnostic:csp',
          target: String((message.payload && (message.payload.blockedURI || message.payload.violatedDirective)) || 'csp'),
          risk_score: 0,
          severity: 'info',
          tab_id: tabId
        },
        tabId,
        senderTab
      );
    }
    sendResponse({ ok: true, quarantined: false, classified });
    return true;
  }

  // Forward tool events from content.js
  if (message.action === 'forwardToolEvent') {
    const senderTab = (sender && sender.tab) ? sender.tab : null;
    const tabId = (senderTab && senderTab.id) ? senderTab.id : currentActiveTabId;
    if (tabId && message.payload && !message.payload.tab_id) {
      message.payload.tab_id = tabId;
    }
    if (message.payload && message.payload.action === 'sensor:event') {
      message.payload.user_present = getUserPresentFlag(senderTab);
    }
    forwardToolEventToBackend(message.payload, tabId, senderTab);
    sendResponse({ success: true, forwarded: true });
    return true;
  }

  // Phase 1 Output Guard: fetch selector/extension policy from Dashboard API
  if (message.action === 'getOutputGuardConfig') {
    fetch('http://localhost:5003/api/output_guard/config')
      .then((r) => (r.ok ? r.json() : null))
      .then((cfg) => sendResponse({ ok: true, config: cfg }))
      .catch(() => sendResponse({ ok: false, config: null }));
    return true;
  }

  // Phase 1 Output Guard: inspect AI output message synchronously and return verdict
  if (message.action === 'scanOutputText') {
    const senderTab = (sender && sender.tab) ? sender.tab : null;
    const tabId = (senderTab && sender.tab.id) ? senderTab.id : currentActiveTabId;
    const payload = {
      ...(message.payload || {}),
      action: 'output:text',
      action_type: 'output:text',
      tab_id: tabId
    };
    fetch('http://localhost:5001/api/tool_event', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
      .then((r) => r.json())
      .then((verdict) => sendResponse({ ok: true, result: verdict }))
      .catch(() => sendResponse({ ok: false, result: null }));
    return true;
  }

  // Phase 1 File Guard: inspect 4KB Blob/data download before start
  if (message.action === 'scanOutputFile') {
    const senderTab = (sender && sender.tab) ? sender.tab : null;
    const tabId = (senderTab && sender.tab.id) ? senderTab.id : currentActiveTabId;
    const payload = {
      ...(message.payload || {}),
      action: 'output:file',
      action_type: 'output:file',
      tab_id: tabId
    };
    fetch('http://localhost:5001/api/tool_event', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
      .then((r) => r.json())
      .then((verdict) => sendResponse({ ok: true, result: verdict }))
      .catch(() => sendResponse({ ok: false, result: null }));
    return true;
  }

  // Phase 2 Honesty Check: record user/assistant turns via action "agent:claim"
  if (message.action === 'sendHonestyMessage') {
    const senderTab = (sender && sender.tab) ? sender.tab : null;
    const tabId = (senderTab && senderTab.id) ? senderTab.id : currentActiveTabId;
    const payload = {
      ...(message.payload || {}),
      action: 'agent:claim',
      action_type: 'agent:claim',
      tab_id: tabId
    };
    fetch('http://localhost:5001/api/tool_event', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
      .then((r) => {
        if (!r.ok) {
          console.warn('[Guardian Honesty] Backend returned HTTP', r.status);
          return r.json().catch(() => ({})).then((errBody) => {
            sendResponse({ ok: false, status: r.status, result: errBody });
          });
        }
        return r.json().then((res) => {
          console.debug('[Guardian Honesty] Recorded turn:', payload.role, res.verdict || res.status, 'claim_id=', res.claim_id);
          sendResponse({ ok: true, result: res });
        });
      })
      .catch((err) => {
        console.warn('[Guardian Honesty] Failed sending agent:claim:', err);
        sendResponse({ ok: false, result: null });
      });
    return true;
  }

  // Phase 1 Output Guard: log user override ('Show anyway') or event telemetry
  if (message.action === 'logOutputOverride') {
    const senderTab = (sender && sender.tab) ? sender.tab : null;
    const tabId = (senderTab && sender.tab.id) ? senderTab.id : currentActiveTabId;
    fetch('http://localhost:5001/api/tool_event', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        agent_id: (message.payload && message.payload.agent_id) || 'agent_browser_generic',
        agent_name: (message.payload && message.payload.agent_name) || 'Browser AI',
        action: 'output:override',
        action_type: 'output:override',
        target: (message.payload && message.payload.message_id) || 'output_override',
        risk_score: 60,
        severity: 'high',
        tab_id: tabId,
        timestamp: new Date().toISOString()
      })
    }).catch(() => {});
    sendResponse({ ok: true });
    return true;
  }
});

// ============================================
// 6b. BROWSER DOWNLOAD FILE GUARD (1.8)
// ============================================
let cachedBannedExts = ['.exe', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jse', '.wsf', '.hta', '.msi', '.pif', '.com'];

function refreshDownloadPolicy() {
  fetch('http://localhost:5003/api/output_guard/config')
    .then((r) => (r.ok ? r.json() : null))
    .then((cfg) => {
      if (cfg && Array.isArray(cfg.banned_extensions) && cfg.banned_extensions.length > 0) {
        cachedBannedExts = cfg.banned_extensions.map((e) => String(e).toLowerCase());
      }
    })
    .catch(() => {});
}
refreshDownloadPolicy();
setInterval(refreshDownloadPolicy, 30000);

if (typeof chrome !== 'undefined' && chrome.downloads && chrome.downloads.onDeterminingFilename) {
  chrome.downloads.onDeterminingFilename.addListener((item, suggest) => {
    try {
      const fname = String((item && item.filename) || '').trim();
      const lower = fname.toLowerCase();
      const parts = lower.split('.').filter(Boolean);
      const ext = parts.length > 1 ? `.${parts[parts.length - 1]}` : '';
      const isDoubleExt = parts.length >= 3 && cachedBannedExts.includes(ext);
      const isBanned = cachedBannedExts.some((b) => lower.endsWith(b));

      if (isBanned || isDoubleExt) {
        console.warn(`🚨 [Guardian Download Guard] Canceling dangerous download: ${fname}`);
        if (chrome.downloads.cancel) {
          chrome.downloads.cancel(item.id, () => {});
        }
        fetch('http://localhost:5001/api/tool_event', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            agent_id: 'agent_browser_download',
            agent_name: 'Chrome Download Guard',
            action: 'output:file',
            action_type: 'output:file',
            filename: fname,
            target: fname,
            source: 'chrome.downloads',
            timestamp: new Date().toISOString()
          })
        }).catch(() => {});
        suggest();
        return;
      }
    } catch (e) {}
    suggest();
  });
}

// ============================================
// 7. DATA EXFILTRATION MONITORING (webRequest API)
// ============================================
// Inspects large outbound POST requests (>10KB) or suspicious network destinations from AI tabs
function isWhitelistedDestination(url) {
  if (!url) return true;
  const lower = url.toLowerCase();

  // Local backend services and extension URLs
  if (
    lower.includes('localhost:') ||
    lower.includes('127.0.0.1:') ||
    lower.startsWith('chrome-extension://')
  ) {
    return true;
  }

  // Official AI domains, CDNs, and authentication providers
  const allowed = [
    'openai.com',
    'chatgpt.com',
    'oaistatic.com',
    'oaiusercontent.com',
    'anthropic.com',
    'claude.ai',
    'google.com',
    'googleapis.com',
    'gstatic.com',
    'googleusercontent.com',
    'deepseek.com',
    'perplexity.ai',
    'microsoft.com',
    'live.com',
    'bing.com'
  ];

  for (const domain of allowed) {
    if (lower.includes(domain)) {
      return true;
    }
  }

  return false;
}

function isAIOrigin(details) {
  if (details.tabId && detectedAIs[details.tabId]) {
    return true;
  }
  if (details.initiator) {
    const initLower = details.initiator.toLowerCase();
    for (const target of AI_TARGETS) {
      if (initLower.includes(target.match)) {
        return true;
      }
    }
  }
  return false;
}

function calculateRequestBodySize(requestBody) {
  if (!requestBody) return 0;
  let totalBytes = 0;

  if (requestBody.raw && Array.isArray(requestBody.raw)) {
    for (const part of requestBody.raw) {
      if (part.bytes) {
        totalBytes += part.bytes.byteLength || 0;
      }
    }
  }

  if (requestBody.formData && typeof requestBody.formData === 'object') {
    for (const key of Object.keys(requestBody.formData)) {
      totalBytes += key.length;
      const val = requestBody.formData[key];
      if (Array.isArray(val)) {
        for (const item of val) {
          totalBytes += typeof item === 'string' ? item.length : 0;
        }
      } else if (typeof val === 'string') {
        totalBytes += val.length;
      }
    }
  }

  return totalBytes;
}

function isSuspiciousExfilSink(url) {
  if (!url) return false;
  const lower = url.toLowerCase();
  const suspiciousSinks = [
    'webhook.site',
    'pipedream.net',
    'requestbin',
    'pastebin.com',
    'ngrok.io',
    'burpcollaborator.net',
    'canarytokens.org',
    'transfer.sh'
  ];
  return suspiciousSinks.some((sink) => lower.includes(sink));
}

// Whitelist authentication, OAuth, session, and login endpoints
function isAuthEndpoint(url) {
  if (!url) return false;
  const lower = url.toLowerCase();
  const authPatterns = [
    '/auth',
    '/login',
    '/api/auth',
    '/session',
    '/token',
    '/oauth',
    'accounts.google.com'
  ];
  return authPatterns.some((pattern) => lower.includes(pattern));
}

// Extract decoded payload text from request body
function extractRequestBodyText(requestBody) {
  if (!requestBody) return '';
  let text = '';

  if (requestBody.raw && Array.isArray(requestBody.raw)) {
    for (const part of requestBody.raw) {
      if (part.bytes) {
        try {
          const decoder = new TextDecoder('utf-8', { fatal: false });
          text += ' ' + decoder.decode(part.bytes);
        } catch (e) {
          try {
            const arr = new Uint8Array(part.bytes);
            let s = '';
            for (let i = 0; i < Math.min(arr.length, 100000); i++) {
              s += String.fromCharCode(arr[i]);
            }
            text += ' ' + s;
          } catch (err) {}
        }
      }
    }
  }

  if (requestBody.formData && typeof requestBody.formData === 'object') {
    for (const key of Object.keys(requestBody.formData)) {
      text += ' ' + key;
      const val = requestBody.formData[key];
      if (Array.isArray(val)) {
        for (const item of val) {
          text += ' ' + item;
        }
      } else if (typeof val === 'string') {
        text += ' ' + val;
      }
    }
  }

  return text;
}

// Check for sensitive keywords in payload
function hasSensitivePayloadKeywords(text) {
  if (!text) return false;
  const lower = text.toLowerCase();
  const sensitiveKeywords = [
    'aws_secret',
    'ssh-rsa',
    'password'
  ];
  return sensitiveKeywords.some((kw) => lower.includes(kw));
}

function handleWebRequest(details) {
  try {
    if (!details) return;

    // 0. QUARANTINE ENFORCEMENT: Block outgoing external requests from quarantined tabs
    // Never intercept chrome-extension:// (including blocked.html / blocked.js) or localhost SOC endpoints
    if (details.tabId && quarantinedTabs.has(details.tabId)) {
      if (isSafeInternalUrl(details.url)) {
        return;
      }
      const now = Date.now();
      const lastBlockedLog = quarantineWebBlockCooldowns.get(details.tabId) || 0;
      if ((now - lastBlockedLog) >= QUARANTINE_COOLDOWN_MS) {
        quarantineWebBlockCooldowns.set(details.tabId, now);
        console.warn(`🚨 [Guardian Quarantine] Blocked outgoing network traffic from quarantined Tab #${details.tabId} to: ${details.url}`);
        quarantineTab(details.tabId);
      }
      return { cancel: true };
    }

    // Only monitor outbound POST requests
    if (details.method !== 'POST') return;

    // Check if origin is an AI tab or AI initiator
    if (!isAIOrigin(details)) return;

    // 1. Whitelist authentication & session endpoints (bypass exfiltration check)
    if (isAuthEndpoint(details.url)) return;

    // 2. Check if destination is whitelisted
    if (isWhitelistedDestination(details.url)) return;

    const payloadSize = calculateRequestBodySize(details.requestBody);
    const isSuspiciousSink = isSuspiciousExfilSink(details.url);
    const payloadText = extractRequestBodyText(details.requestBody);
    const hasSensitiveKeywords = hasSensitivePayloadKeywords(payloadText);

    // 3. Only block requests > 10KB if they are going to suspicious external domains
    // (like pastebin.com, webhook.site, ngrok.io) OR if the payload contains specific sensitive keywords
    // (like AWS_SECRET, ssh-rsa, password). Also flag suspicious sinks or sensitive credentials regardless of size.
    const isLargePayload = payloadSize > 10240;
    const shouldBlock = isSuspiciousSink || (isLargePayload && (isSuspiciousSink || hasSensitiveKeywords)) || hasSensitiveKeywords;

    if (shouldBlock) {
      const now = Date.now();
      const dedupKey = details.url;
      if (lastExfilAlerts[dedupKey] && now - lastExfilAlerts[dedupKey] < 4000) {
        return; // 4-second cooldown per endpoint
      }
      lastExfilAlerts[dedupKey] = now;

      let reason = 'Outbound exfiltration';
      if (hasSensitiveKeywords) {
        reason = 'Sensitive credentials (AWS_SECRET/ssh-rsa/password) in payload';
      } else if (isSuspiciousSink) {
        reason = `Suspicious exfiltration destination (${details.url.substring(0, 50)})`;
      } else if (isLargePayload) {
        reason = `Large outbound payload (${payloadSize} bytes) to suspicious target`;
      }

      console.warn(`🚨 [Guardian Sentinel] Outbound exfiltration detected to: ${details.url} (${payloadSize} bytes) - Reason: ${reason}`);

      const tabInfo = detectedAIs[details.tabId];
      const agentName = tabInfo ? `${tabInfo.name} (Browser)` : 'Browser AI';
      const agentId = tabInfo ? getAgentIdForName(tabInfo.name) : 'agent_browser_ai';

      const exfilPayload = {
        agent_id: agentId,
        agent_name: agentName,
        subagent_id: 'sub_network_sentinel',
        subagent_name: 'network_exfil_monitor',
        sub_agent_name: 'network_exfil_monitor',
        tool_name: 'webRequest:outbound',
        action: 'network:exfil',
        action_type: 'network:exfil',
        target: details.url,
        risk_score: 85,
        severity: 'high',
        payload_size_bytes: payloadSize,
        reason: reason,
        timestamp: new Date().toISOString()
      };

      forwardToolEventToBackend(exfilPayload, details.tabId);
    }
  } catch (err) {
    console.debug('[Guardian Sentinel] webRequest processing error:', err);
  }
}

// Register webRequest listener
if (chrome.webRequest && chrome.webRequest.onBeforeRequest) {
  try {
    chrome.webRequest.onBeforeRequest.addListener(
      handleWebRequest,
      { urls: ['<all_urls>'] },
      ['requestBody']
    );
    console.log('[Guardian Sentinel] Outbound Network Exfiltration Monitor active on <all_urls>');
  } catch (err) {
    console.warn('[Guardian Sentinel] Could not attach requestBody to webRequest, falling back:', err);
    try {
      chrome.webRequest.onBeforeRequest.addListener(
        handleWebRequest,
        { urls: ['<all_urls>'] }
      );
    } catch (e) {}
  }
}

// Initial tab scan on extension load
scanAllTabs();

// Periodic background synchronization every 8 seconds
setInterval(scanAllTabs, 8000);

// ============================================
// WEBSOCKET & PERIODIC SYNC FOR REAL-TIME QUARANTINE
// ============================================
let quarantineWS = null;
let wsReconnectTimer = null;

function scheduleWSReconnect(delayMs = 5000) {
  if (wsReconnectTimer) return;
  wsReconnectTimer = setTimeout(() => {
    wsReconnectTimer = null;
    initQuarantineWebSocket();
  }, delayMs);
}

function initQuarantineWebSocket() {
  if (
    quarantineWS &&
    (quarantineWS.readyState === WebSocket.OPEN ||
      quarantineWS.readyState === WebSocket.CONNECTING)
  ) {
    return;
  }

  try {
    const wsUrl = 'ws://localhost:5001/socket.io/?EIO=4&transport=websocket';
    const ws = new WebSocket(wsUrl);
    quarantineWS = ws;

    ws.onopen = () => {
      if (wsReconnectTimer) {
        clearTimeout(wsReconnectTimer);
        wsReconnectTimer = null;
      }
      console.log('🟢 [Guardian] WebSocket connected');
      try {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send('40'); // Socket.IO connect packet
        }
      } catch (e) {}
    };

    ws.onmessage = (event) => {
      const data = event.data;
      if (typeof data !== 'string') return;
      if (data === '2') {
        try {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send('3'); // Engine.IO pong
          }
        } catch (e) {}
        return;
      }
      if (data.startsWith('42')) {
        try {
          const parsed = JSON.parse(data.substring(2));
          const eventName = parsed[0];
          const payload = parsed[1];
          if (eventName === 'agent_quarantined') {
            console.warn('🚨 [Guardian Sentinel] Real-time agent_quarantined received:', payload);
            handleAgentQuarantined(payload);
          } else if (eventName === 'agent_unquarantined' && payload) {
            const unqId = String(payload.agent_id || '').toLowerCase();
            if (unqId) quarantinedAgents.delete(unqId);
            if (payload.tab_id !== undefined && payload.tab_id !== null) {
              quarantinedTabs.delete(payload.tab_id);
              quarantineRedirectCooldowns.delete(payload.tab_id);
              quarantineWebBlockCooldowns.delete(payload.tab_id);
            }
            if (payload.origin || payload.tab_id !== undefined) {
              resetOriginContentSettings(payload.origin || '', payload.mode || 'return_to_safety', payload.tab_id);
            }
          }
        } catch (e) {}
      }
    };

    ws.onerror = (err) => {
      // Silently handle offline WebSocket without throwing or logging red console errors
      console.debug('[Guardian] WebSocket offline. Retrying in background...');
      try {
        if (ws.readyState !== WebSocket.CLOSED && ws.readyState !== WebSocket.CLOSING) {
          ws.close();
        }
      } catch (e) {}
    };

    ws.onclose = () => {
      if (quarantineWS === ws) {
        quarantineWS = null;
      }
      scheduleWSReconnect(5000);
    };
  } catch (e) {
    console.debug('[Guardian] WebSocket offline. Retrying in background...');
    quarantineWS = null;
    scheduleWSReconnect(5000);
  }
}

initQuarantineWebSocket();

// Periodic fallback sync with dashboard status
async function syncQuarantineStatus() {
  try {
    const res = await fetch('http://localhost:5003/api/v1/agents');
    if (res.ok) {
      const data = await res.json();
      const agents = data.agents || [];
      const activeServerQuarantined = new Set();
      for (const ag of agents) {
        if (String(ag.status).toUpperCase() === 'QUARANTINED') {
          activeServerQuarantined.add(String(ag.id || '').toLowerCase());
          handleAgentQuarantined({ agent_id: ag.id, agent_name: ag.name });
        }
      }
      // Clear local quarantinedAgents entries that are no longer QUARANTINED on the server
      for (const cachedId of Array.from(quarantinedAgents)) {
        if (!activeServerQuarantined.has(cachedId)) {
          quarantinedAgents.delete(cachedId);
        }
      }
    }
  } catch (err) {}
}

setInterval(syncQuarantineStatus, 2500);

console.log('[Guardian Sentinel] Background Real-Time Multi-Tab AI Monitor Online');
