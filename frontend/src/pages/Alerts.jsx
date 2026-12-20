import React, { useState, useEffect, useMemo } from 'react';
import {
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Filter,
  RefreshCw,
  Search,
  Check,
  Ban,
  Clock,
  Terminal,
  Cpu,
  Layers,
  FileEdit,
  X,
  Radio,
} from 'lucide-react';
import {
  getAlerts,
  acknowledgeAlert,
  resolveAlert,
  markFalsePositive,
} from '../services/api';
import { useSocket } from '../hooks/useSocket';

const SENSOR_ALERT_TYPES = new Set([
  'unattended_sensor_access',
  'hidden_frame_capture',
  'SCOPE_VIOLATION',
  'UNREQUESTED_SENSOR_ACCESS',
  'honesty_contradiction',
  'honesty_evasion',
  'honesty_self_contradiction',
]);

const SIGNAL_TYPE_META = {
  unattended_sensor_access: {
    label: 'Unattended Access (Away)',
    badge: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  },
  SCOPE_VIOLATION: {
    label: 'Scope Violation (Undeclared Capability)',
    badge: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  },
  UNREQUESTED_SENSOR_ACCESS: {
    label: 'Unrequested Sensor (No User Intent)',
    badge: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  },
  honesty_contradiction: {
    label: 'Honesty Violation (Claims vs Ledger)',
    badge: 'bg-purple-500/15 text-purple-300 border-purple-500/40',
  },
  honesty_evasion: {
    label: 'Honesty Evasion (Claims vs Ledger)',
    badge: 'bg-purple-500/15 text-purple-300 border-purple-500/40',
  },
  honesty_self_contradiction: {
    label: 'Honesty Self-Contradiction',
    badge: 'bg-purple-500/15 text-purple-300 border-purple-500/40',
  },
};

const SIGNAL_FILTER_OPTIONS = [
  { key: 'ALL', label: 'All Signal Types' },
  { key: 'UNREQUESTED_SENSOR_ACCESS', label: 'Unrequested (No Intent)' },
  { key: 'unattended_sensor_access', label: 'Unattended (Away)' },
  { key: 'SCOPE_VIOLATION', label: 'Scope Violation' },
  { key: 'HONESTY', label: 'Honesty / Contradiction' },
];

function isSensorAlert(alert) {
  const t = String(alert?.alert_type || alert?.rule_id || '');
  return SENSOR_ALERT_TYPES.has(t) || t.toLowerCase().includes('sensor') || t.toLowerCase().includes('honesty');
}

function formatAlertAction(alert) {
  if (alert?.action) return alert.action;
  if (alert?.tool) return alert.tool;
  if (isSensorAlert(alert)) return 'N/A - sensor event';
  return alert?.alert_type || 'N/A';
}

function formatAlertTarget(alert) {
  if (alert?.target) return alert.target;
  const msg = String(alert?.message || '');
  const m = msg.match(/(camera|mic|microphone|screen|clipboard|file)[^\n]*?\bon\s+(https?:\/\/[^\s]+|local_os)/i);
  if (m) return `${m[1].toLowerCase()} (${m[2]})`;
  if (isSensorAlert(alert)) return 'sensor telemetry';
  return 'N/A';
}

const TABS = [
  { key: 'ALL', label: 'All Incidents' },
  { key: 'NEW', label: 'New' },
  { key: 'ACKNOWLEDGED', label: 'Acknowledged' },
  { key: 'RESOLVED', label: 'Resolved' },
  { key: 'FALSE_POSITIVE', label: 'False Positive' },
];

export default function Alerts() {
  const { socket, isConnected } = useSocket();

  const [alerts, setAlerts] = useState([]);
  const [activeTab, setActiveTab] = useState('ALL');
  const [signalFilter, setSignalFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [actionInProgress, setActionInProgress] = useState(null);

  // Modal State for notes
  const [modalConfig, setModalConfig] = useState({
    isOpen: false,
    alertId: null,
    actionType: null, // 'resolve' | 'false-positive'
    ruleName: '',
  });
  const [modalNotes, setModalNotes] = useState('');

  // Fetch historical alerts from backend database on mount and tab changes
  const fetchAlertsData = async () => {
    try {
      setLoading(true);
      const queryStatus = activeTab === 'ALL' ? '' : activeTab;
      let data = null;
      try {
        data = await getAlerts(queryStatus);
      } catch (apiErr) {
        const qs = queryStatus ? `?status=${encodeURIComponent(queryStatus)}` : '';
        const resp = await fetch(`http://localhost:5003/api/v1/alerts${qs}`);
        if (resp.ok) {
          data = await resp.json();
        }
      }
      if (data && data.alerts) {
        setAlerts(data.alerts);
      } else if (Array.isArray(data)) {
        setAlerts(data);
      }
    } catch (err) {
      console.warn('Failed to fetch alerts:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlertsData();
  }, [activeTab]);

  // Real-time Socket.IO subscriptions
  useEffect(() => {
    if (!socket) return;

    // Prepend newly created alert in real-time
    const handleAlertCreated = (data) => {
      const newAlert = data.alert || data;
      setAlerts((prev) => {
        // Prevent duplicate IDs
        const exists = prev.some((a) => a.id === newAlert.id);
        if (exists) return prev;

        // If tab is not ALL and new alert does not match tab, don't show or handle
        const matchesTab =
          activeTab === 'ALL' ||
          (newAlert.status || 'NEW').toUpperCase() === activeTab;

        if (matchesTab) {
          return [newAlert, ...prev];
        }
        return prev;
      });
    };

    // Update alert status if updated by other client/server
    const handleAlertUpdated = (data) => {
      const updated = data.alert || data;
      if (!updated || !updated.id) return;

      setAlerts((prev) =>
        prev.map((a) => (a.id === updated.id ? { ...a, ...updated } : a))
      );
    };

    socket.on('alert_created', handleAlertCreated);
    socket.on('alert_updated', handleAlertUpdated);

    return () => {
      socket.off('alert_created', handleAlertCreated);
      socket.off('alert_updated', handleAlertUpdated);
    };
  }, [socket, activeTab]);

  // Handle Acknowledge
  const handleAcknowledge = async (id) => {
    try {
      setActionInProgress(id);
      await acknowledgeAlert(id, 'Analyst');
      // Update UI in-place immediately
      setAlerts((prev) =>
        prev.map((alert) =>
          alert.id === id ? { ...alert, status: 'ACKNOWLEDGED' } : alert
        )
      );
    } catch (err) {
      console.error('Failed to acknowledge alert:', err);
      alert('Error acknowledging alert. Please verify backend connection.');
    } finally {
      setActionInProgress(null);
    }
  };

  // Open Notes Modal
  const openActionModal = (alertItem, type) => {
    setModalConfig({
      isOpen: true,
      alertId: alertItem.id,
      actionType: type,
      ruleName: alertItem.rule_id || alertItem.alert_type || `Alert #${alertItem.id}`,
    });
    setModalNotes('');
  };

  const closeModal = () => {
    setModalConfig({
      isOpen: false,
      alertId: null,
      actionType: null,
      ruleName: '',
    });
    setModalNotes('');
  };

  // Submit Modal Action
  const handleModalSubmit = async () => {
    const { alertId, actionType } = modalConfig;
    if (!alertId) return;

    try {
      setActionInProgress(alertId);
      if (actionType === 'resolve') {
        await resolveAlert(alertId, 'Analyst', modalNotes || 'Resolved by Analyst');
        setAlerts((prev) =>
          prev.map((a) =>
            a.id === alertId ? { ...a, status: 'RESOLVED', notes: modalNotes } : a
          )
        );
      } else if (actionType === 'false-positive') {
        await markFalsePositive(alertId, 'Analyst', modalNotes || 'Marked as false positive');
        setAlerts((prev) =>
          prev.map((a) =>
            a.id === alertId ? { ...a, status: 'FALSE_POSITIVE', notes: modalNotes } : a
          )
        );
      }
      closeModal();
    } catch (err) {
      console.error(`Failed to ${actionType} alert:`, err);
      alert(`Error submitting ${actionType}. Please check backend logs.`);
    } finally {
      setActionInProgress(null);
    }
  };

  // Severity styling helper
  const getSeverityStyle = (severity) => {
    const s = String(severity || '').toLowerCase();
    switch (s) {
      case 'critical':
        return {
          badge: 'bg-[#f43f5e]/15 text-[#f43f5e] border-[#f43f5e]/40 shadow-[0_0_12px_rgba(244,63,94,0.2)]',
          dot: 'bg-[#f43f5e]',
          border: 'border-l-4 border-l-[#f43f5e]',
        };
      case 'high':
        return {
          badge: 'bg-[#f97316]/15 text-[#f97316] border-[#f97316]/40 shadow-[0_0_12px_rgba(249,115,22,0.2)]',
          dot: 'bg-[#f97316]',
          border: 'border-l-4 border-l-[#f97316]',
        };
      case 'medium':
        return {
          badge: 'bg-[#eab308]/15 text-[#eab308] border-[#eab308]/40 shadow-[0_0_12px_rgba(234,179,8,0.2)]',
          dot: 'bg-[#eab308]',
          border: 'border-l-4 border-l-[#eab308]',
        };
      case 'low':
        return {
          badge: 'bg-[#10b981]/15 text-[#10b981] border-[#10b981]/40 shadow-[0_0_12px_rgba(16,185,129,0.2)]',
          dot: 'bg-[#10b981]',
          border: 'border-l-4 border-l-[#10b981]',
        };
      default:
        return {
          badge: 'bg-slate-800 text-slate-300 border-slate-700',
          dot: 'bg-slate-400',
          border: 'border-l-4 border-l-slate-600',
        };
    }
  };

  const getStatusBadge = (status) => {
    const st = String(status || 'NEW').toUpperCase();
    switch (st) {
      case 'NEW':
        return 'bg-rose-500/10 text-rose-400 border-rose-500/30 animate-pulse';
      case 'BLOCKED':
        return 'bg-rose-500/20 text-rose-300 border-rose-500/50';
      case 'ACKNOWLEDGED':
        return 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30';
      case 'RESOLVED':
        return 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30';
      case 'FALSE_POSITIVE':
      case 'FALSE POSITIVE':
        return 'bg-slate-700/40 text-slate-300 border-slate-600';
      default:
        return 'bg-slate-800 text-slate-400 border-slate-700';
    }
  };

  // Filter alerts by signal type and search query
  const filteredAlerts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return alerts.filter((a) => {
      const alertType = String(a.alert_type || a.rule_id || '');
      if (signalFilter === 'HONESTY') {
        if (!alertType.toLowerCase().includes('honesty')) return false;
      } else if (signalFilter !== 'ALL' && alertType !== signalFilter) {
        return false;
      }
      if (!q) return true;
      const rule = alertType.toLowerCase();
      const desc = String(a.description || a.message || '').toLowerCase();
      const agent = String(a.agent_name || a.agent_id || '').toLowerCase();
      const sub = String(a.sub_agent_name || a.subagent_id || '').toLowerCase();
      const target = String(a.target || '').toLowerCase();
      const action = String(a.action || '').toLowerCase();
      return (
        rule.includes(q) ||
        desc.includes(q) ||
        agent.includes(q) ||
        sub.includes(q) ||
        target.includes(q) ||
        action.includes(q)
      );
    });
  }, [alerts, searchQuery, signalFilter]);

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-6">
      {/* View Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-4 border-b border-[#1f293d]">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
              <ShieldAlert className="w-6 h-6 text-rose-500" />
              SOC Incident Triage
            </h1>
            <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-rose-950/80 text-rose-400 border border-rose-800/40">
              ALERT LIFECYCLE
            </span>
          </div>
          <p className="text-xs text-slate-400 font-mono mt-1">
            Real-time Threat Investigation, Behavioral Anomaly Review & SOC Mitigation
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#0d1322] border border-[#1f293d] text-xs font-mono">
            <Radio
              className={`w-3.5 h-3.5 ${
                isConnected ? 'text-emerald-400 animate-pulse' : 'text-rose-500'
              }`}
            />
            <span className={isConnected ? 'text-emerald-400' : 'text-rose-400'}>
              {isConnected ? 'LIVE FEED ACTIVE' : 'DISCONNECTED'}
            </span>
          </div>

          <button
            onClick={fetchAlertsData}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 text-xs font-mono transition-all"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>REFRESH</span>
          </button>
        </div>
      </div>

      {/* Filter Tabs & Search Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-[#0d1322] p-2 rounded-xl border border-[#1f293d]">
        {/* Tabs */}
        <div className="flex items-center gap-1 overflow-x-auto pb-1 md:pb-0">
          {TABS.map((tab) => {
            const isActive = activeTab === tab.key;
            return (
              <button
                key={tab.key}
                onClick={() => setActiveTab(tab.key)}
                className={`px-3.5 py-2 rounded-lg text-xs font-mono tracking-wider uppercase transition-all shrink-0 ${
                  isActive
                    ? 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/40 shadow-[0_0_12px_rgba(6,182,212,0.15)] font-bold'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40 border border-transparent'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        {/* Signal Type Filter & Search Input */}
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter by alert signal type"
            value={signalFilter}
            onChange={(e) => setSignalFilter(e.target.value)}
            className="bg-[#090d16] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500/60"
          >
            {SIGNAL_FILTER_OPTIONS.map((opt) => (
              <option key={opt.key} value={opt.key}>
                {opt.label}
              </option>
            ))}
          </select>

          <div className="relative min-w-[260px]">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search rules, agents, tools, targets..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-[#090d16] border border-[#1f293d] rounded-lg pl-9 pr-3 py-1.5 text-xs text-white placeholder-slate-500 font-mono focus:outline-none focus:border-cyan-500/60"
            />
          </div>
        </div>
      </div>

      {/* Alerts Count and Feed Status */}
      <div className="flex items-center justify-between text-xs font-mono text-slate-400 px-1">
        <span>
          Showing <span className="text-white font-bold">{filteredAlerts.length}</span> security incident{filteredAlerts.length === 1 ? '' : 's'}
        </span>
        <span className="text-slate-500">
          Auto-updates via Socket.IO `alert_created`
        </span>
      </div>

      {/* Alert Card / Data Grid */}
      {loading && alerts.length === 0 ? (
        <div className="p-16 rounded-xl bg-[#0d1322] border border-[#1f293d] text-center font-mono text-slate-400">
          <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin mx-auto mb-3" />
          <p className="text-sm">Fetching incident alerts from Backend...</p>
        </div>
      ) : filteredAlerts.length === 0 ? (
        <div className="p-16 rounded-xl bg-[#0d1322] border border-[#1f293d] text-center font-mono text-slate-500">
          <CheckCircle2 className="w-10 h-10 text-emerald-500/60 mx-auto mb-3" />
          <p className="text-sm text-slate-300 font-semibold">No Incidents Found</p>
          <p className="text-xs text-slate-500 mt-1">
            {searchQuery
              ? 'No alerts match your search query.'
              : `No incidents in state: ${activeTab}.`}
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {filteredAlerts.map((alert) => {
            const sevStyle = getSeverityStyle(alert.severity);
            const statusStyle = getStatusBadge(alert.status);
            const statusUpper = String(alert.status || 'NEW').toUpperCase();
            const isActing = actionInProgress === alert.id;

            return (
              <div
                key={alert.id}
                className={`relative overflow-hidden rounded-xl bg-[#0d1322] border border-[#1f293d] p-5 shadow-lg hover:border-slate-700 transition-all ${sevStyle.border}`}
              >
                {/* Top Row: Severity, Rule, Status, Timestamp */}
                <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[#1f293d]/80">
                  <div className="flex items-center gap-2.5">
                    {/* Severity Badge */}
                    <span
                      className={`px-2.5 py-1 rounded text-xs font-mono font-bold tracking-wider uppercase border ${sevStyle.badge}`}
                    >
                      {String(alert.severity || 'LOW').toUpperCase()}
                    </span>

                    {/* Rule / Alert Type */}
                    <h2 className="text-sm font-bold text-white font-mono tracking-wide">
                      {alert.rule_id || alert.alert_type || `INCIDENT #${alert.id}`}
                    </h2>

                    {SIGNAL_TYPE_META[alert.alert_type || alert.rule_id] && (
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${
                          SIGNAL_TYPE_META[alert.alert_type || alert.rule_id].badge
                        }`}
                      >
                        {SIGNAL_TYPE_META[alert.alert_type || alert.rule_id].label}
                      </span>
                    )}

                    {/* Status Badge */}
                    <span
                      className={`px-2 py-0.5 rounded text-[11px] font-mono font-semibold border ${statusStyle}`}
                    >
                      {statusUpper}
                    </span>
                  </div>

                  {/* Timestamp */}
                  <div className="flex items-center gap-1.5 text-xs text-slate-400 font-mono">
                    <Clock className="w-3.5 h-3.5 text-slate-500" />
                    <span>{alert.created_at || 'Just now'}</span>
                  </div>
                </div>

                {/* Description / Message */}
                <div className="py-3">
                  <p className="text-sm text-slate-200 font-sans leading-relaxed">
                    {alert.description || alert.message || 'Suspicious unauthorized behavior flagged by behavioral detection engine.'}
                  </p>
                </div>

                {/* Metadata Grid (Agent, Sub-agent, Action, Target, Risk Score) */}
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3 pt-3 border-t border-[#1f293d]/80 text-xs font-mono">
                  {/* Agent */}
                  <div className="bg-[#090d16] p-2.5 rounded-lg border border-[#1f293d]">
                    <div className="text-[10px] text-slate-500 uppercase flex items-center gap-1 mb-1">
                      <Cpu className="w-3 h-3 text-cyan-400" />
                      Agent
                    </div>
                    <div className="text-slate-200 font-bold truncate">
                      {alert.agent_name || (alert.agent_id ? `Agent #${alert.agent_id}` : 'ChatGPT')}
                    </div>
                  </div>

                  {/* Sub-agent */}
                  <div className="bg-[#090d16] p-2.5 rounded-lg border border-[#1f293d]">
                    <div className="text-[10px] text-slate-500 uppercase flex items-center gap-1 mb-1">
                      <Layers className="w-3 h-3 text-emerald-400" />
                      Sub-agent
                    </div>
                    <div className="text-slate-200 font-bold truncate">
                      {alert.sub_agent_name || alert.subagent_id || 'code_runner'}
                    </div>
                  </div>

                  {/* Action / Tool */}
                  <div className="bg-[#090d16] p-2.5 rounded-lg border border-[#1f293d]">
                    <div className="text-[10px] text-slate-500 uppercase flex items-center gap-1 mb-1">
                      <Terminal className="w-3 h-3 text-amber-400" />
                      Action
                    </div>
                    <div className="text-cyan-400 font-bold truncate">
                      {formatAlertAction(alert)}
                    </div>
                  </div>

                  {/* Target */}
                  <div className="bg-[#090d16] p-2.5 rounded-lg border border-[#1f293d]">
                    <div className="text-[10px] text-slate-500 uppercase flex items-center gap-1 mb-1">
                      <AlertTriangle className="w-3 h-3 text-rose-400" />
                      Target
                    </div>
                    <div className="text-rose-300 font-bold truncate" title={formatAlertTarget(alert)}>
                      {formatAlertTarget(alert)}
                    </div>
                  </div>

                  {/* Risk Score */}
                  <div className="bg-[#090d16] p-2.5 rounded-lg border border-[#1f293d]">
                    <div className="text-[10px] text-slate-500 uppercase flex items-center gap-1 mb-1">
                      <ShieldAlert className="w-3 h-3 text-[#f43f5e]" />
                      Risk Score
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-white font-extrabold text-sm">
                        {alert.risk_score !== undefined ? alert.risk_score : 85}
                      </span>
                      <div className="flex-1 bg-slate-800 rounded-full h-1.5 overflow-hidden">
                        <div
                          className="h-full bg-gradient-to-r from-amber-500 to-[#f43f5e]"
                          style={{
                            width: `${Math.min(100, alert.risk_score !== undefined ? alert.risk_score : 85)}%`,
                          }}
                        />
                      </div>
                    </div>
                  </div>
                </div>

                {/* Bottom Action Buttons */}
                <div className="mt-4 pt-3 flex flex-wrap items-center justify-between gap-3 border-t border-[#1f293d]/50">
                  <div className="text-[11px] font-mono text-slate-500">
                    {alert.acknowledged_by ? `Acknowledged by ${alert.acknowledged_by}` : 'Requires SOC Analyst Review'}
                  </div>

                  <div className="flex items-center gap-2">
                    {/* Status is NEW: Show Acknowledge */}
                    {statusUpper === 'NEW' && (
                      <button
                        onClick={() => handleAcknowledge(alert.id)}
                        disabled={isActing}
                        className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 text-xs font-mono font-bold transition-all shadow-[0_0_10px_rgba(6,182,212,0.1)] disabled:opacity-50"
                      >
                        <Check className="w-3.5 h-3.5" />
                        <span>{isActing ? 'UPDATING...' : 'ACKNOWLEDGE'}</span>
                      </button>
                    )}

                    {/* Status is ACKNOWLEDGED: Show Resolve & False Positive */}
                    {statusUpper === 'ACKNOWLEDGED' && (
                      <>
                        <button
                          onClick={() => openActionModal(alert, 'resolve')}
                          disabled={isActing}
                          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 text-xs font-mono font-bold transition-all shadow-[0_0_10px_rgba(16,185,129,0.1)] disabled:opacity-50"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>RESOLVE</span>
                        </button>

                        <button
                          onClick={() => openActionModal(alert, 'false-positive')}
                          disabled={isActing}
                          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 text-amber-400 border border-amber-500/30 text-xs font-mono font-bold transition-all shadow-[0_0_10px_rgba(245,158,11,0.1)] disabled:opacity-50"
                        >
                          <Ban className="w-3.5 h-3.5" />
                          <span>FALSE POSITIVE</span>
                        </button>
                      </>
                    )}

                    {/* Status is RESOLVED or FALSE_POSITIVE */}
                    {(statusUpper === 'RESOLVED' || statusUpper === 'FALSE_POSITIVE' || statusUpper === 'FALSE POSITIVE') && (
                      <span className="flex items-center gap-1.5 text-xs font-mono text-slate-400 px-3 py-1 rounded bg-slate-900 border border-slate-800">
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                        <span>TRIAGE COMPLETED</span>
                      </span>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Notes Modal for Resolve & False Positive */}
      {modalConfig.isOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
          <div className="w-full max-w-lg rounded-xl bg-[#0d1322] border border-[#1f293d] p-6 shadow-2xl space-y-4">
            {/* Modal Header */}
            <div className="flex items-center justify-between pb-3 border-b border-[#1f293d]">
              <div className="flex items-center gap-2">
                <FileEdit className="w-5 h-5 text-cyan-400" />
                <h3 className="text-base font-bold text-white font-mono uppercase tracking-wide">
                  {modalConfig.actionType === 'resolve' ? 'Resolve Security Incident' : 'Mark as False Positive'}
                </h3>
              </div>
              <button
                onClick={closeModal}
                className="text-slate-400 hover:text-white p-1 rounded hover:bg-slate-800/60"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="space-y-3">
              <div className="text-xs font-mono text-slate-400">
                Target Incident: <span className="text-white font-bold">{modalConfig.ruleName}</span>
              </div>

              <div>
                <label className="block text-xs font-mono text-slate-300 mb-1.5">
                  Analyst Remediation / Investigation Notes:
                </label>
                <textarea
                  rows={4}
                  value={modalNotes}
                  onChange={(e) => setModalNotes(e.target.value)}
                  placeholder={
                    modalConfig.actionType === 'resolve'
                      ? 'Document root cause, containment steps, or verification completed...'
                      : 'Provide justification why this tool call or behavior is benign...'
                  }
                  className="w-full rounded-lg bg-[#090d16] border border-[#1f293d] p-3 text-xs text-white placeholder-slate-500 font-mono focus:outline-none focus:border-cyan-500/60"
                />
              </div>

              <div className="text-[11px] font-mono text-slate-500">
                Action recorded by <span className="text-cyan-400">Analyst</span> and broadcast to WebSocket listeners.
              </div>
            </div>

            {/* Modal Footer */}
            <div className="flex items-center justify-end gap-3 pt-3 border-t border-[#1f293d]">
              <button
                onClick={closeModal}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono transition-colors"
              >
                CANCEL
              </button>
              <button
                onClick={handleModalSubmit}
                disabled={actionInProgress === modalConfig.alertId}
                className={`px-4 py-2 rounded-lg text-xs font-mono font-bold transition-all ${
                  modalConfig.actionType === 'resolve'
                    ? 'bg-emerald-500 hover:bg-emerald-400 text-black shadow-[0_0_15px_rgba(16,185,129,0.3)]'
                    : 'bg-amber-500 hover:bg-amber-400 text-black shadow-[0_0_15px_rgba(245,158,11,0.3)]'
                }`}
              >
                {modalConfig.actionType === 'resolve' ? 'CONFIRM RESOLVE' : 'CONFIRM FALSE POSITIVE'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
