// Guardian Extension - Popup Controller
// Real-time multi-tab AI session status & SOC alerts

document.addEventListener('DOMContentLoaded', () => {
  const aiSessionsListEl = document.getElementById('aiSessionsList');
  const aiSessionsCountEl = document.getElementById('aiSessionsCount');
  const alertsListEl = document.getElementById('alertsList');
  const alertsCountEl = document.getElementById('alertsCount');
  const openDashboardBtn = document.getElementById('openDashboardBtn');

  // Open SOC Command Center on click
  if (openDashboardBtn) {
    openDashboardBtn.addEventListener('click', (e) => {
      e.preventDefault();
      const dashboardUrl = 'http://localhost:5173';
      if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.create) {
        chrome.tabs.create({ url: dashboardUrl });
      } else {
        window.open(dashboardUrl, '_blank');
      }
    });
  }

  // Helper for model icon
  function getModelIcon(name) {
    const n = (name || '').toLowerCase();
    if (n.includes('chatgpt') || n.includes('openai')) return '🤖';
    if (n.includes('claude')) return '🧠';
    if (n.includes('gemini') || n.includes('bard')) return '✨';
    if (n.includes('deepseek')) return '⚡';
    if (n.includes('perplexity')) return '🔍';
    if (n.includes('copilot')) return '💻';
    return '🤖';
  }

  // Get current active tab ID in the active window
  function getActiveTabId() {
    return new Promise((resolve) => {
      if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.query) {
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
          if (tabs && tabs.length > 0) {
            resolve(tabs[0].id);
          } else {
            resolve(null);
          }
        });
      } else {
        resolve(null);
      }
    });
  }

  // 1. FETCH & RENDER DETECTED AI TABS
  async function refreshAISessions() {
    try {
      const activeTabId = await getActiveTabId();
      let models = [];

      // Primary source: Extension server port 5000 /api/models
      try {
        const res = await fetch('http://localhost:5000/api/models');
        if (res.ok) {
          const data = await res.json();
          models = data.models || [];
        }
      } catch (err) {
        // Fallback to direct background script query
      }

      // If server returned 0 or was unreachable, query extension background worker
      if (models.length === 0 && typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
        const bgRes = await new Promise((resolve) => {
          chrome.runtime.sendMessage({ action: 'getDetectedAIs' }, (resp) => {
            if (chrome.runtime.lastError) resolve(null);
            else resolve(resp);
          });
        });
        if (bgRes && bgRes.ais) {
          models = bgRes.ais.map((ai) => ({
            model_name: ai.name,
            url: ai.url,
            tab_id: ai.tab_id,
            title: ai.title,
            timestamp: ai.detected_at,
          }));
        }
      }

      aiSessionsCountEl.textContent = `${models.length} ${models.length === 1 ? 'Session' : 'Sessions'}`;

      if (models.length === 0) {
        aiSessionsListEl.innerHTML = `
          <div class="empty-state">
            🌐 No AI tabs detected.<br/>
            Open ChatGPT, Claude, Gemini, or DeepSeek in a tab.
          </div>
        `;
        return;
      }

      aiSessionsListEl.innerHTML = '';

      models.forEach((model) => {
        const isActive = activeTabId !== null && Number(model.tab_id) === Number(activeTabId);
        const card = document.createElement('div');
        card.className = `ai-session-item ${isActive ? 'active-tab' : ''}`;
        card.title = `Click to switch to this tab (Tab #${model.tab_id || 'N/A'})`;

        const icon = getModelIcon(model.model_name);
        const name = model.model_name || 'AI Assistant';
        const urlClean = (model.url || '').replace(/^https?:\/\//, '');

        card.innerHTML = `
          <div class="ai-session-info">
            <span class="ai-icon">${icon}</span>
            <div class="ai-meta">
              <div class="ai-name">
                <span>${escapeHtml(name)}</span>
                ${isActive ? '<span style="font-size: 8px; color: #10b981;">●</span>' : ''}
              </div>
              <div class="ai-url" title="${escapeHtml(model.url || '')}">${escapeHtml(urlClean || 'Active AI Web Session')}</div>
            </div>
          </div>
          <span class="tab-status-pill ${isActive ? 'active' : 'background'}">
            ${isActive ? 'Active' : 'Background'}
          </span>
        `;

        // Switch to tab on click if available
        if (model.tab_id && typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.update) {
          card.addEventListener('click', () => {
            chrome.tabs.update(Number(model.tab_id), { active: true }, () => {
              window.close(); // Close popup once tab focused
            });
          });
        }

        aiSessionsListEl.appendChild(card);
      });
    } catch (e) {
      aiSessionsCountEl.textContent = 'Offline';
      aiSessionsListEl.innerHTML = `
        <div class="empty-state" style="color: #f43f5e;">
          ⚠️ Cannot reach Sentinel API on port 5000.
        </div>
      `;
    }
  }

  // 2. FETCH & RENDER RECENT ALERTS
  async function refreshAlerts() {
    try {
      const res = await fetch('http://localhost:5003/api/v1/alerts');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const alerts = data.alerts || [];

      alertsCountEl.textContent = `${alerts.length} Total`;

      if (alerts.length === 0) {
        alertsListEl.innerHTML = `
          <div class="empty-state">
            🛡️ Zero active threats detected.<br/>
            All AI agent perimeters intact.
          </div>
        `;
        return;
      }

      // Display top 8 recent alerts
      const topAlerts = alerts.slice(0, 8);
      alertsListEl.innerHTML = '';

      topAlerts.forEach((alt) => {
        const card = document.createElement('div');
        const severity = (alt.severity || 'medium').toLowerCase();
        card.className = `alert-card ${severity}`;

        const timeStr = alt.timestamp || alt.created_at || 'Recent';
        const formattedTime = timeStr.includes('T')
          ? new Date(timeStr).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
          : timeStr;

        const actionText = alt.action || alt.alert_type || 'unauthorized_action';
        const targetText = alt.target ? `target: ${alt.target}` : (alt.agent_id ? `agent: ${alt.agent_id}` : '');

        card.innerHTML = `
          <div class="alert-top">
            <span class="alert-sev ${severity}">${severity}</span>
            <span class="alert-time">${formattedTime}</span>
          </div>
          <div class="alert-msg">${escapeHtml(alt.message || 'Suspicious agent activity detected')}</div>
          <div class="alert-meta">
            <span>action: <strong>${escapeHtml(actionText)}</strong></span>
            <span>${escapeHtml(targetText)}</span>
          </div>
        `;
        alertsListEl.appendChild(card);
      });
    } catch (err) {
      alertsCountEl.textContent = 'Offline';
      alertsListEl.innerHTML = `
        <div class="empty-state" style="color: #f43f5e;">
          ⚠️ Cannot connect to SOC Backend (Port 5003).
        </div>
      `;
    }
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  // Initial fetch
  refreshAISessions();
  refreshAlerts();

  // Auto-refresh every 2.5 seconds while popup is open
  setInterval(() => {
    refreshAISessions();
    refreshAlerts();
  }, 2500);
});
