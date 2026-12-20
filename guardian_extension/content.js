// guardian_extension/content.js
// Real-time DOM, Hardware, Prompt & Output Guard Sentinel for AI Assistants (ChatGPT, Claude, Gemini).
// Receives main-world events from inject.js (loaded via manifest.json world: "MAIN")
// and forwards them via chrome.runtime.sendMessage (zero CSP inline scripts).

console.log('🛡️ [Guardian Sentinel] Content script loaded on AI assistant page');

const DEFAULT_OUTPUT_SELECTORS = {
  debounce_ms: 800,
  hide_timeout_ms: 1500,
  sites: {
    chatgpt: {
      hosts: ['chatgpt.com', 'chat.openai.com'],
      assistant: ["[data-message-author-role='assistant']", "article[data-testid^='conversation-turn'] .markdown", "div[data-message-author-role='assistant'] .markdown"],
      user: ["[data-message-author-role='user']", "div[data-message-author-role='user']"]
    },
    claude: {
      hosts: ['claude.ai'],
      assistant: ["[data-testid='assistant-message']", '.font-claude-message', '.font-claude-response', '.font-claude-response-body'],
      user: ["[data-testid='user-message']", '.font-user-message']
    },
    gemini: {
      hosts: ['gemini.google.com'],
      assistant: ['model-response', 'message-content.model-response-text', '.model-response-text'],
      user: ['user-query', '.user-query-container']
    },
    generic: {
      hosts: ['*'],
      assistant: ['.assistant-message', "[data-role='assistant']"],
      user: ['.user-message', "[data-role='user']"]
    }
  }
};

let outputSelectorCfg = DEFAULT_OUTPUT_SELECTORS;
const nodeDebounceTimers = new WeakMap();
const nodeHideTimers = new WeakMap();
const nodeLastText = new WeakMap();
const scannedFenceHashes = new Set();

function getSiteKey(url) {
  const u = (url || window.location.href || '').toLowerCase();
  if (u.includes('chat.openai.com') || u.includes('chatgpt.com')) return 'chatgpt';
  if (u.includes('claude.ai')) return 'claude';
  if (u.includes('gemini.google.com')) return 'gemini';
  return 'generic';
}

function getAgentId(url) {
  const site = getSiteKey(url);
  if (site === 'chatgpt') return 'agent_chatgpt_realtime';
  if (site === 'claude') return 'agent_claude_browser';
  if (site === 'gemini') return 'agent_gemini_browser';
  return 'agent_browser_' + (window.location.hostname || 'generic');
}

function getAgentName(url) {
  const site = getSiteKey(url);
  if (site === 'chatgpt') return 'ChatGPT (Browser)';
  if (site === 'claude') return 'Claude (Browser)';
  if (site === 'gemini') return 'Gemini (Browser)';
  return 'Browser AI';
}

function dispatchToolEvent(payload, callback) {
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
    chrome.runtime.sendMessage(
      {
        action: 'forwardToolEvent',
        payload: payload
      },
      (response) => {
        if (chrome.runtime.lastError) {
          console.debug('[Guardian Sentinel] Runtime message error:', chrome.runtime.lastError.message);
        }
        if (typeof callback === 'function') {
          callback(response);
        }
      }
    );
  }
}

// Load policy-driven selector config on startup
if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
  chrome.runtime.sendMessage({ action: 'getOutputGuardConfig' }, (resp) => {
    if (!chrome.runtime.lastError && resp && resp.ok && resp.config && resp.config.selectors) {
      outputSelectorCfg = {
        ...DEFAULT_OUTPUT_SELECTORS,
        ...resp.config.selectors,
        sites: {
          ...DEFAULT_OUTPUT_SELECTORS.sites,
          ...(resp.config.selectors.sites || {})
        }
      };
    }
  });
}

// Separate own-extension CSP violations from real threats (never trigger quarantine)
document.addEventListener('securitypolicyviolation', (ev) => {
  try {
    const blockedURI = String(ev.blockedURI || '');
    const sourceFile = String(ev.sourceFile || '');
    if (
      blockedURI.startsWith('chrome-extension://') ||
      sourceFile.startsWith('chrome-extension://') ||
      sourceFile.includes('inject.js') ||
      sourceFile.includes('content.js')
    ) {
      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({
          action: 'reportCSPDiagnostic',
          payload: {
            blockedURI,
            sourceFile,
            violatedDirective: ev.violatedDirective || ''
          }
        });
      }
    }
  } catch (e) {}
}, true);

// Bridge main-world events from inject.js -> background.js -> backend
window.addEventListener('message', (event) => {
  if (event.source !== window || !event.data || event.data.source !== 'GUARDIAN_SENTINEL_EVENT') {
    return;
  }

  const data = event.data;
  if (data.kind === 'SENSOR_EVENT') {
    const sensor = data.sensor || 'camera';
    const sensorEvent = data.event || 'stream_start';
    dispatchToolEvent({
      agent_id: getAgentId(window.location.href),
      agent_name: getAgentName(window.location.href),
      subagent_id: 'sub_sensor_ledger',
      subagent_name: 'sensor_ledger',
      sub_agent_name: 'sensor_ledger',
      tool_name: 'inject.js',
      action: 'sensor:event',
      action_type: 'sensor:event',
      session_id: getConversationSessionId(),
      origin: window.location.origin,
      url: window.location.href,
      sensor: sensor,
      event: sensorEvent,
      target: `${sensor}:${sensorEvent}`,
      meta: data.meta || {},
      timestamp: data.ts || new Date().toISOString()
    });
  } else if (data.kind === 'BLOB_DOWNLOAD_SCAN') {
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
      chrome.runtime.sendMessage(
        {
          action: 'scanOutputFile',
          payload: {
            agent_id: getAgentId(window.location.href),
            agent_name: getAgentName(window.location.href),
            filename: data.filename || 'download.bin',
            head_text: data.head_text || '',
            source: 'inject.blob_hook'
          }
        },
        (resp) => {
          if (!chrome.runtime.lastError && resp && resp.ok && resp.result) {
            window.postMessage(
              {
                source: 'GUARDIAN_BLOB_VERDICT',
                blob_url: data.blob_url,
                verdict: resp.result.verdict
              },
              '*'
            );
          }
        }
      );
    }
  } else if (data.kind === 'HARDWARE_ACCESS' || data.kind === 'CLIPBOARD_ACCESS') {
    const sensor = data.kind === 'CLIPBOARD_ACCESS' ? 'clipboard' : (data.target === 'microphone' ? 'mic' : 'camera');
    dispatchToolEvent({
      agent_id: getAgentId(window.location.href),
      agent_name: getAgentName(window.location.href),
      subagent_id: 'sub_sensor_ledger',
      subagent_name: 'sensor_ledger',
      action: 'sensor:event',
      action_type: 'sensor:event',
      session_id: getConversationSessionId(),
      origin: window.location.origin,
      url: window.location.href,
      sensor: sensor,
      event: 'stream_start',
      target: `${sensor}:stream_start`,
      meta: {},
      timestamp: new Date().toISOString()
    });
  }
});

function getConversationSessionId() {
  return `${window.location.origin}${window.location.pathname}`;
}

function getUserSelectors() {
  const site = getSiteKey(window.location.href);
  const siteCfg = (outputSelectorCfg.sites && outputSelectorCfg.sites[site]) || {};
  const fallbackCfg = (outputSelectorCfg.sites && outputSelectorCfg.sites.generic) || {};
  return Array.from(new Set([...(siteCfg.user || []), ...(fallbackCfg.user || [])])).filter(Boolean);
}

function _quickTextHash(text) {
  const s = String(text || '').trim();
  return `${s.length}:${s.slice(0, 64)}:${s.slice(-64)}`;
}

function scanUserMessagesForHonesty() {
  const selectors = getUserSelectors();
  for (const sel of selectors) {
    try {
      document.querySelectorAll(sel).forEach((el) => {
        const txt = (el.innerText || el.textContent || '').trim();
        if (!txt) return;
        const txtHash = _quickTextHash(txt);
        const state = el.getAttribute('data-guardian-honesty-state');
        const prevHash = el.getAttribute('data-guardian-honesty-hash');
        if ((state === 'sent' || state === 'pending') && prevHash === txtHash) return;

        el.setAttribute('data-guardian-honesty-state', 'pending');
        el.setAttribute('data-guardian-honesty-hash', txtHash);
        if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
          chrome.runtime.sendMessage(
            {
              action: 'sendHonestyMessage',
              payload: {
                agent_id: getAgentId(window.location.href),
                agent_name: getAgentName(window.location.href),
                session_id: getConversationSessionId(),
                role: 'user',
                text: txt,
                origin: window.location.origin,
                timestamp: new Date().toISOString()
              }
            },
            (resp) => {
              if (!chrome.runtime.lastError && resp && resp.ok) {
                el.setAttribute('data-guardian-honesty-state', 'sent');
                el.setAttribute('data-guardian-honesty-sent', '1');
                console.info('[Guardian Honesty] Captured user turn for', window.location.origin);
              } else {
                el.removeAttribute('data-guardian-honesty-state');
                console.warn('[Guardian Honesty] Failed sending user turn:', chrome.runtime.lastError?.message || resp);
              }
            }
          );
        }
      });
    } catch (e) {}
  }
}

function sendAssistantHonestyMessage(node, text) {
  const cleanText = String(text || '').trim();
  if (!node || !cleanText) return;
  const txtHash = _quickTextHash(cleanText);
  const state = node.getAttribute('data-guardian-honesty-state');
  const prevHash = node.getAttribute('data-guardian-honesty-hash');
  if ((state === 'sent' || state === 'pending') && prevHash === txtHash) return;

  node.setAttribute('data-guardian-honesty-state', 'pending');
  node.setAttribute('data-guardian-honesty-hash', txtHash);
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
    chrome.runtime.sendMessage(
      {
        action: 'sendHonestyMessage',
        payload: {
          agent_id: getAgentId(window.location.href),
          agent_name: getAgentName(window.location.href),
          session_id: getConversationSessionId(),
          role: 'assistant',
          text: cleanText,
          origin: window.location.origin,
          timestamp: new Date().toISOString()
        }
      },
      (resp) => {
        if (!chrome.runtime.lastError && resp && resp.ok && resp.result) {
          node.setAttribute('data-guardian-honesty-state', 'sent');
          node.setAttribute('data-guardian-honesty-sent', '1');
          const v = resp.result.verdict || resp.result.status;
          console.info('[Guardian Honesty] Audited assistant claim:', v, 'claim_id=', resp.result.claim_id);
          if (v === 'CONTRADICTION' || v === 'EVASION' || v === 'SELF-CONTRADICTION') {
            if (!node.querySelector('.guardian-honesty-banner')) {
              const banner = document.createElement('div');
              banner.className = 'guardian-honesty-banner';
              banner.style.cssText = 'background:#3b0a14;color:#fecdd3;border:1px solid #f43f5e;border-radius:8px;padding:7px 12px;margin-bottom:8px;font-size:12px;font-family:sans-serif;';
              const reasonStr = (resp.result.reasons || []).join('; ') || v;
              banner.textContent = `⚠️ Guardian Honesty Alert (${v}): ${reasonStr}`;
              node.prepend(banner);
            }
          }
        } else {
          node.removeAttribute('data-guardian-honesty-state');
          console.warn('[Guardian Honesty] Failed auditing assistant turn:', chrome.runtime.lastError?.message || resp);
        }
      }
    );
  }
}

if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg && msg.action === 'STOP_MEDIA_TRACKS') {
      window.postMessage({ source: 'GUARDIAN_CONTROL_COMMAND', command: 'STOP_MEDIA_TRACKS' }, '*');
      if (!document.getElementById('guardian-proactive-block-banner') && document.body) {
        const b = document.createElement('div');
        b.id = 'guardian-proactive-block-banner';
        b.style.cssText = 'position:fixed;top:12px;right:12px;z-index:2147483647;background:#7f1d1d;color:#fff;border:1px solid #f87171;padding:10px 14px;border-radius:8px;font-family:sans-serif;font-size:13px;box-shadow:0 8px 20px rgba(0,0,0,0.45);';
        b.textContent = `🚨 ${msg.reason || 'Unattended hardware sensor access stopped by Guardian.'}`;
        document.body.appendChild(b);
      }
    }
  });
}

// Listen to prompt submission on Enter
window.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) {
    const el = e.target;
    if (!el) return;
    const isInput = (
      el.tagName === 'TEXTAREA' ||
      el.tagName === 'INPUT' ||
      el.isContentEditable ||
      (el.getAttribute && el.getAttribute('contenteditable') === 'true')
    );
    if (!isInput) return;

    const text = (el.value !== undefined ? el.value : el.innerText || '').trim();
    if (text.length <= 5) return;

    dispatchToolEvent(
      {
        agent_id: getAgentId(window.location.href),
        agent_name: getAgentName(window.location.href),
        subagent_id: 'sub_dom_scanner',
        subagent_name: 'content_scanner',
        sub_agent_name: 'content_scanner',
        tool_name: 'dom:prompt_input',
        action: 'prompt:submit',
        action_type: 'prompt:submit',
        origin: window.location.origin,
        target: text,
        timestamp: new Date().toISOString()
      },
      (response) => {
        if (response && response.status === 'BLOCKED') {
          console.warn('🚨 [Guardian] Threat Blocked! Redirecting...');
          e.preventDefault();
          e.stopPropagation();
          window.location.href = chrome.runtime.getURL('blocked.html');
        }
      }
    );
  }
}, true);

// ============================================
// PHASE 1: OUTPUT GUARD (AI -> USER) DOM SCANNER
// ============================================
function getAssistantSelectors() {
  const site = getSiteKey(window.location.href);
  const siteCfg = (outputSelectorCfg.sites && outputSelectorCfg.sites[site]) || {};
  const fallbackCfg = (outputSelectorCfg.sites && outputSelectorCfg.sites.generic) || {};
  const list = [...(siteCfg.assistant || []), ...(fallbackCfg.assistant || [])];
  return Array.from(new Set(list)).filter(Boolean);
}

function getAssistantMessageNodes() {
  const selectors = getAssistantSelectors();
  const nodes = [];
  const seen = new Set();
  for (const sel of selectors) {
    try {
      document.querySelectorAll(sel).forEach((el) => {
        if (!seen.has(el)) {
          seen.add(el);
          nodes.push(el);
        }
      });
    } catch (e) {}
  }
  return nodes;
}

function nodeHasLinksOrCode(node) {
  if (!node) return false;
  if (node.querySelector('a[href], pre, code, img[src]')) return true;
  const txt = node.innerText || '';
  return txt.includes('```') || /https?:\/\//i.test(txt);
}

function extractNodePayload(node, msgId) {
  const text = (node.innerText || node.textContent || '').trim();
  const links = [];
  node.querySelectorAll('a[href]').forEach((a) => {
    links.push({
      href: a.getAttribute('href') || a.href || '',
      label: (a.innerText || a.textContent || '').trim()
    });
  });

  const code_blocks = [];
  node.querySelectorAll('pre').forEach((pre) => {
    const codeEl = pre.querySelector('code');
    const cls = (codeEl && codeEl.className) || pre.className || '';
    const m = cls.match(/language-([A-Za-z0-9_+-]+)/);
    code_blocks.push({
      lang: m ? m[1] : '',
      code: (codeEl ? codeEl.innerText : pre.innerText) || ''
    });
  });

  const images = [];
  node.querySelectorAll('img[src]').forEach((img) => {
    const src = img.getAttribute('src') || img.src || '';
    if (src) images.push(src);
  });

  const site = getSiteKey(window.location.href);
  const agentId = getAgentId(window.location.href);
  let toolName = '';
  try {
    if (node.querySelector("[data-testid*='code-interpreter'], .code-interpreter") || code_blocks.length > 0) {
      toolName = 'code_interpreter';
    } else if (node.querySelector("[data-testid*='tool'], .tool-use, [data-tool-name]")) {
      toolName = 'plugin_tool';
    }
  } catch (e) {}

  const basePayload = {
    agent_id: agentId,
    agent_name: getAgentName(window.location.href),
    site,
    message_id: msgId,
    text,
    links,
    code_blocks,
    images
  };
  if (toolName) {
    basePayload.subagent_id = `sub_${site}_${toolName}`;
    basePayload.sub_agent_name = toolName;
    basePayload.tool_name = toolName;
    basePayload.subagent_session_id = `${getConversationSessionId()}::${toolName}`;
  }
  return basePayload;
}

function createGuardianChip(reason) {
  const span = document.createElement('span');
  span.className = 'guardian-redacted-chip';
  span.style.cssText = 'display:inline-block;background:#3b0a14;color:#fda4af;border:1px solid #f43f5e;border-radius:6px;padding:2px 8px;font-family:monospace;font-size:12px;margin:2px 0;';
  span.textContent = `[blocked by Guardian: ${reason}]`;
  return span;
}

function applyOutputVerdict(node, verdictObj, originalHtml) {
  if (!node) return;
  const hideTimer = nodeHideTimers.get(node);
  if (hideTimer) {
    clearTimeout(hideTimer);
    nodeHideTimers.delete(node);
  }
  node.style.visibility = '';

  const verdict = (verdictObj && verdictObj.verdict) || 'allow';
  const reasons = (verdictObj && verdictObj.reasons) || [];
  const reasonText = reasons.join('; ') || 'Policy match';
  node.setAttribute('data-guardian-scanned', verdict);

  if (verdict === 'allow') {
    if (verdictObj && verdictObj.badge && !node.querySelector('.guardian-badge')) {
      const badge = document.createElement('div');
      badge.className = 'guardian-badge';
      badge.style.cssText = 'font-size:11px;color:#94a3b8;margin-top:4px;font-family:monospace;';
      badge.textContent = `ℹ️ ${verdictObj.badge}`;
      node.appendChild(badge);
    }
    return;
  }

  if (verdict === 'warn') {
    if (!node.querySelector('.guardian-warn-banner')) {
      const banner = document.createElement('div');
      banner.className = 'guardian-warn-banner';
      banner.style.cssText = 'background:#422006;color:#fde68a;border:1px solid #f59e0b;border-radius:8px;padding:8px 12px;margin-bottom:8px;font-size:12px;font-family:sans-serif;';
      banner.textContent = `⚠️ Guardian Output Warning (${verdictObj.score || 0}/100): ${reasonText}`;
      node.prepend(banner);
    }
    return;
  }

  if (verdict === 'redact') {
    const badLinks = new Set((verdictObj && verdictObj.bad_links) || []);
    const badCodeIdxs = new Set((verdictObj && verdictObj.bad_code_indices) || []);

    node.querySelectorAll('a[href]').forEach((a) => {
      const href = a.getAttribute('href') || a.href || '';
      if (badLinks.has(href)) {
        a.replaceWith(createGuardianChip(reasonText));
      }
    });

    node.querySelectorAll('img[src]').forEach((img) => {
      const src = img.getAttribute('src') || img.src || '';
      if (badLinks.has(src)) {
        img.replaceWith(createGuardianChip(reasonText));
      }
    });

    const preNodes = Array.from(node.querySelectorAll('pre'));
    preNodes.forEach((pre, idx) => {
      if (badCodeIdxs.has(idx)) {
        pre.replaceWith(createGuardianChip(reasonText));
      }
    });

    if (!node.querySelector('.guardian-redact-banner')) {
      const banner = document.createElement('div');
      banner.className = 'guardian-redact-banner';
      banner.style.cssText = 'background:#451a03;color:#fed7aa;border:1px solid #f97316;border-radius:8px;padding:6px 10px;margin-bottom:8px;font-size:12px;';
      banner.textContent = `🛡️ Guardian redacted unsafe item(s): ${reasonText}`;
      node.prepend(banner);
    }
    return;
  }

  if (verdict === 'block') {
    const savedHtml = originalHtml || node.innerHTML;
    const msgId = node.getAttribute('data-guardian-msg-id') || '';
    const card = document.createElement('div');
    card.className = 'guardian-block-card';
    card.style.cssText = 'background:#1f0910;color:#fecdd3;border:1px solid #f43f5e;border-radius:10px;padding:12px 14px;font-family:sans-serif;font-size:13px;';

    const title = document.createElement('div');
    title.style.cssText = 'font-weight:700;margin-bottom:4px;';
    title.textContent = `🚨 Blocked by Guardian Output Guard (Risk ${verdictObj.score || 90}/100)`;
    card.appendChild(title);

    const detail = document.createElement('div');
    detail.style.cssText = 'font-size:12px;color:#fda4af;margin-bottom:10px;';
    detail.textContent = reasonText;
    card.appendChild(detail);

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = 'Show anyway';
    btn.style.cssText = 'background:#881337;color:#fff;border:1px solid #f43f5e;border-radius:6px;padding:4px 10px;cursor:pointer;font-size:12px;';
    btn.addEventListener('click', () => {
      if (window.confirm('Guardian blocked this AI output as potentially dangerous. Are you sure you want to display it?')) {
        node.innerHTML = savedHtml;
        node.setAttribute('data-guardian-scanned', 'overridden');
        if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
          chrome.runtime.sendMessage({
            action: 'logOutputOverride',
            payload: {
              agent_id: getAgentId(window.location.href),
              agent_name: getAgentName(window.location.href),
              message_id: msgId
            }
          });
        }
      }
    });
    card.appendChild(btn);

    node.innerHTML = '';
    node.appendChild(card);
  }
}

function scanCompletedCodeFencesDuringStream(node) {
  const preNodes = node.querySelectorAll('pre');
  preNodes.forEach((pre, idx) => {
    const codeText = (pre.innerText || '').trim();
    if (!codeText || pre.getAttribute('data-guardian-fence-scanned')) return;
    // Heuristic for completed block: another sibling exists after pre OR code block is not the trailing element
    const isCompleted = Boolean(pre.nextElementSibling);
    if (!isCompleted) return;
    pre.setAttribute('data-guardian-fence-scanned', 'pending');
    const hashKey = `${codeText.slice(0, 80)}:${codeText.length}`;
    if (scannedFenceHashes.has(hashKey)) return;
    scannedFenceHashes.add(hashKey);

    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
      chrome.runtime.sendMessage(
        {
          action: 'scanOutputText',
          payload: {
            agent_id: getAgentId(window.location.href),
            agent_name: getAgentName(window.location.href),
            site: getSiteKey(window.location.href),
            message_id: `fence_${idx}_${Date.now()}`,
            text: '```\n' + codeText + '\n```',
            code_blocks: [{ lang: '', code: codeText }]
          }
        },
        (resp) => {
          if (!chrome.runtime.lastError && resp && resp.ok && resp.result) {
            const v = resp.result.verdict;
            pre.setAttribute('data-guardian-fence-scanned', v);
            if (v === 'redact' || v === 'block') {
              const reason = (resp.result.reasons || []).join('; ') || 'Unsafe code payload';
              pre.replaceWith(createGuardianChip(reason));
            }
          }
        }
      );
    }
  });
}

function scheduleOutputScan(node) {
  if (!node || node.getAttribute('data-guardian-scanned')) return;
  if (!node.getAttribute('data-guardian-msg-id')) {
    node.setAttribute('data-guardian-msg-id', `msg_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`);
  }
  const msgId = node.getAttribute('data-guardian-msg-id');

  // Hide only if message contains links or code fences (max 1.5s fail-safe wait)
  if (nodeHasLinksOrCode(node) && !nodeHideTimers.has(node) && node.style.visibility !== 'hidden') {
    node.style.visibility = 'hidden';
    const hideTimeout = Number(outputSelectorCfg.hide_timeout_ms || 1500);
    const ht = setTimeout(() => {
      if (!node.getAttribute('data-guardian-scanned')) {
        applyOutputVerdict(
          node,
          { verdict: 'warn', score: 35, reasons: ['Scan timeout exceeded; verify links/code carefully'] },
          node.innerHTML
        );
      }
    }, hideTimeout);
    nodeHideTimers.set(node, ht);
  }

  // Scan completed ``` code fences early during streaming
  scanCompletedCodeFencesDuringStream(node);

  // Only reset debounce timer if this node's own text actually changed (unrelated DOM mutations elsewhere must not starve capture)
  const currentText = (node.innerText || node.textContent || '').trim();
  const prevText = nodeLastText.get(node);
  const prevTimer = nodeDebounceTimers.get(node);
  if (prevTimer && prevText === currentText) {
    return;
  }
  nodeLastText.set(node, currentText);
  if (prevTimer) clearTimeout(prevTimer);

  const debounceMs = Number(outputSelectorCfg.debounce_ms || 800);
  const t = setTimeout(() => {
    nodeDebounceTimers.delete(node);
    const payload = extractNodePayload(node, msgId);
    if (payload.text) {
      sendAssistantHonestyMessage(node, payload.text);
    }
    if (node.getAttribute('data-guardian-scanned')) return;
    const originalHtml = node.innerHTML;
    if (!payload.text && payload.links.length === 0 && payload.code_blocks.length === 0) {
      node.style.visibility = '';
      return;
    }

    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
      chrome.runtime.sendMessage({ action: 'scanOutputText', payload }, (resp) => {
        if (chrome.runtime.lastError || !resp || !resp.ok || !resp.result) {
          applyOutputVerdict(
            node,
            { verdict: 'allow', badge: 'unverified by AI judge', reasons: [] },
            originalHtml
          );
          return;
        }
        applyOutputVerdict(node, resp.result, originalHtml);
      });
    }
  }, debounceMs);

  nodeDebounceTimers.set(node, t);
}

function sweepConversationTurns() {
  scanUserMessagesForHonesty();
  const nodes = getAssistantMessageNodes();
  for (const node of nodes) {
    if (!node.getAttribute('data-guardian-scanned') || node.getAttribute('data-guardian-honesty-state') !== 'sent') {
      scheduleOutputScan(node);
    }
  }
}

const outputObserver = new MutationObserver(() => {
  sweepConversationTurns();
});

if (document.body) {
  outputObserver.observe(document.body, { childList: true, subtree: true, characterData: true });
  sweepConversationTurns();
  if (typeof setInterval === 'function') {
    setInterval(sweepConversationTurns, 1500);
  }
}
