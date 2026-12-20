// guardian_extension/blocked.js
// External script for blocked.html (zero inline event handlers/scripts -> MV3 CSP compliant)

function _parseBlockedParams() {
  const params = new URLSearchParams(window.location.search || '');
  const rawTab = params.get('tab_id');
  const tabId = rawTab !== null && /^\d+$/.test(rawTab) ? parseInt(rawTab, 10) : null;
  const returnUrlRaw = params.get('return_url') || '';
  const agentId = params.get('agent_id') || '';
  let safeReturnUrl = '';
  if (returnUrlRaw && /^https?:\/\//i.test(returnUrlRaw)) {
    safeReturnUrl = returnUrlRaw;
  }
  return { tabId, safeReturnUrl, agentId };
}

function _sendClearQuarantine(mode, cb) {
  const { tabId, safeReturnUrl, agentId } = _parseBlockedParams();
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
    chrome.runtime.sendMessage(
      {
        action: 'clearQuarantine',
        mode,
        tabId,
        agentId,
        returnUrl: safeReturnUrl
      },
      (resp) => {
        if (typeof cb === 'function') cb(resp || {}, { tabId, safeReturnUrl, agentId });
      }
    );
  } else if (typeof cb === 'function') {
    cb({}, { tabId, safeReturnUrl, agentId });
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const { safeReturnUrl } = _parseBlockedParams();
  const urlRow = document.getElementById('blocked-url-row');
  const urlVal = document.getElementById('blocked-url-val');
  if (safeReturnUrl && urlRow && urlVal) {
    urlVal.textContent = safeReturnUrl;
    urlRow.style.display = 'flex';
  }

  // Return to Safety -> clear quarantine and open chrome://newtab or close the quarantined tab (never google.com)
  const safetyBtn = document.getElementById('return-safety-btn');
  if (safetyBtn) {
    safetyBtn.addEventListener('click', () => {
      _sendClearQuarantine('return_to_safety', (_resp, info) => {
        if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.update) {
          const targetId = info.tabId;
          const navigateOrClose = (tid) => {
            chrome.tabs.update(tid, { url: 'chrome://newtab' }, () => {
              if (chrome.runtime && chrome.runtime.lastError && chrome.tabs.remove) {
                chrome.tabs.remove(tid, () => {});
              }
            });
          };
          if (targetId !== null) {
            navigateOrClose(targetId);
          } else if (chrome.tabs.query) {
            chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
              if (tabs && tabs[0] && tabs[0].id !== undefined) {
                navigateOrClose(tabs[0].id);
              } else {
                window.close();
              }
            });
          }
        } else {
          window.location.href = 'chrome://newtab';
        }
      });
    });
  }

  // Report false positive & continue -> log override + clear quarantine + 60s grace period + return to original URL
  const fpBtn = document.getElementById('false-positive-btn');
  if (fpBtn) {
    fpBtn.addEventListener('click', () => {
      _sendClearQuarantine('false_positive', (_resp, info) => {
        const dest = info.safeReturnUrl || 'chrome://newtab';
        if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.update && info.tabId !== null) {
          chrome.tabs.update(info.tabId, { url: dest });
        } else {
          window.location.href = dest;
        }
      });
    });
  }

  const analysisBtn = document.getElementById('view-threat-analysis-btn');
  if (analysisBtn) {
    analysisBtn.addEventListener('click', () => {
      window.open('http://localhost:5173/alerts', '_blank', 'noopener');
    });
  }
});
