// Guardian Agent - Extension Popup Controller
// Live updates, risk score, main agent, subagents, and alerts

document.addEventListener('DOMContentLoaded', () => {
  const openDashboardBtn = document.getElementById('openDashboardBtn');
  const connStatus = document.getElementById('connStatus');
  const connText = document.getElementById('connText');
  const riskScoreEl = document.getElementById('riskScore');
  const riskLevelEl = document.getElementById('riskLevel');
  const riskBarEl = document.getElementById('riskBar');
  const riskFactorsCountEl = document.getElementById('riskFactorsCount');
  const mainAgentListEl = document.getElementById('mainAgentList');
  const subAgentPillsEl = document.getElementById('subAgentPills');
  const subAgentCountEl = document.getElementById('subAgentCount');
  const alertsListEl = document.getElementById('alertsList');
  const alertCountBadgeEl = document.getElementById('alertCountBadge');

  // Open Dashboard handler
  if (openDashboardBtn) {
    openDashboardBtn.addEventListener('click', (e) => {
      e.preventDefault();
      if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.create) {
        chrome.tabs.create({ url: 'http://localhost:5003' });
      } else {
        window.open('http://localhost:5003', '_blank');
      }
    });
  }

  // Update UI with fetched state
  function updateUI(agents, alerts, detectedAIs) {
    connStatus.classList.remove('offline');
    connText.textContent = 'Live';

    // 1. Process Main Agents
    let allAgents = [];
    if (agents && agents.length > 0) {
      allAgents = agents;
    } else if (detectedAIs && detectedAIs.length > 0) {
      allAgents = detectedAIs.map(ai => ({
        id: ai.tab_id || ai.name,
        name: ai.name,
        type: ai.type || 'Browser',
        status: 'WORKING',
        subagents: []
      }));
    }

    if (allAgents.length > 0) {
      mainAgentListEl.innerHTML = '';
      allAgents.slice(0, 3).forEach(agent => {
        const div = document.createElement('div');
        div.className = 'agent-item';
        div.innerHTML = `
          <div class="agent-name">
            <span>🤖</span>
            <span>${agent.name || agent.model_name || 'AI Assistant'}</span>
          </div>
          <span class="agent-type">${agent.type || 'Browser'}</span>
        `;
        mainAgentListEl.appendChild(div);
      });
    } else {
      mainAgentListEl.innerHTML = '<div class="empty-state">No AI tools currently detected</div>';
    }

    // 2. Process Sub-agents
    const allSubagents = [];
    allAgents.forEach(ag => {
      if (ag.subagents && Array.isArray(ag.subagents)) {
        ag.subagents.forEach(s => allSubagents.push(s));
      }
    });

    subAgentCountEl.textContent = `${allSubagents.length} active`;
    if (allSubagents.length > 0) {
      subAgentPillsEl.innerHTML = '';
      allSubagents.forEach(sub => {
        const pill = document.createElement('span');
        pill.className = 'subagent-pill';
        pill.innerHTML = `<span>🔗</span> <span>${sub.name || 'sub-agent'}</span>`;
        subAgentPillsEl.appendChild(pill);
      });
    } else {
      subAgentPillsEl.innerHTML = '<div class="empty-state" style="width:100%;">No sub-agents active</div>';
    }

    // 3. Process Alerts (Last 10)
    const recentAlerts = (alerts || []).slice(0, 10);
    alertCountBadgeEl.textContent = `${recentAlerts.length} alerts`;

    if (recentAlerts.length > 0) {
      alertsListEl.innerHTML = '';
      recentAlerts.forEach(alt => {
        const card = document.createElement('div');
        const sev = (alt.severity || 'medium').toLowerCase();
        card.className = `alert-card ${sev}`;

        const ts = alt.created_at ? new Date(alt.created_at).toLocaleTimeString() : 'Recent';
        card.innerHTML = `
          <div class="alert-header">
            <span style="font-weight: 700; text-transform: uppercase;">${sev}</span>
            <span>${ts}</span>
          </div>
          <div class="alert-msg">${alt.message || 'Unauthorized action detected'}</div>
        `;
        alertsListEl.appendChild(card);
      });
    } else {
      alertsListEl.innerHTML = '<div class="empty-state">✅ No active security alerts</div>';
    }

    // 4. Calculate Risk Score
    let maxRisk = 0;
    recentAlerts.forEach(a => {
      const s = Number(a.risk_score || 0);
      if (s > maxRisk) maxRisk = s;
    });

    if (recentAlerts.length > 0 && maxRisk === 0) {
      maxRisk = Math.min(100, recentAlerts.length * 20);
    }

    let level = 'low';
    let barColor = 'var(--green)';

    if (maxRisk >= 75) {
      level = 'critical';
      barColor = 'var(--red)';
    } else if (maxRisk >= 50) {
      level = 'high';
      barColor = 'var(--orange)';
    } else if (maxRisk >= 25) {
      level = 'medium';
      barColor = 'var(--yellow)';
    }

    riskScoreEl.textContent = Math.round(maxRisk);
    riskLevelEl.textContent = level.toUpperCase();
    riskLevelEl.className = `risk-tag ${level}`;
    riskBarEl.style.width = `${Math.min(100, Math.max(5, maxRisk))}%`;
    riskBarEl.style.backgroundColor = barColor;
    riskFactorsCountEl.textContent = `${recentAlerts.length} alert factors`;
  }

  // Fetch live state from backend services
  async function refreshData() {
    let agents = [];
    let alerts = [];
    let detectedAIs = [];

    // 1. Fetch from Dashboard API
    try {
      const [resAgents, resAlerts] = await Promise.all([
        fetch('http://localhost:5003/api/v1/agents').then(r => r.json()).catch(() => null),
        fetch('http://localhost:5003/api/v1/alerts').then(r => r.json()).catch(() => null),
      ]);

      if (resAgents && resAgents.agents) agents = resAgents.agents;
      if (resAlerts && resAlerts.alerts) alerts = resAlerts.alerts;
    } catch (e) {
      // Ignore network errors
    }

    // 2. Fetch from Extension Background / Server
    try {
      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({ action: 'getDetectedAIs' }, (res) => {
          if (res && res.ais) {
            detectedAIs = res.ais;
          }
          updateUI(agents, alerts, detectedAIs);
        });
        return;
      }
    } catch (e) {
      // Fallback to direct fetch
    }

    try {
      const extRes = await fetch('http://localhost:5000/api/models').then(r => r.json()).catch(() => null);
      if (extRes && extRes.models) {
        detectedAIs = extRes.models.map(m => ({
          name: m.model_name,
          url: m.url,
          type: m.type || 'Browser',
          tab_id: m.tab_id
        }));
      }
    } catch (e) {}

    updateUI(agents, alerts, detectedAIs);
  }

  // Initial load
  refreshData();

  // Auto-refresh every 2.5 seconds while popup is open
  setInterval(refreshData, 2500);
});