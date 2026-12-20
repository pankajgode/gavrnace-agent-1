import React, { useState, useEffect, useRef } from 'react';
import {
  ShieldAlert,
  Users,
  Activity,
  Server,
  Terminal,
  Radio,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  RefreshCw,
  Trash2,
  ArrowDownCircle,
  X,
  ExternalLink,
} from 'lucide-react';
import { getStatus, getAgents, getAlerts, getSystemHealth } from '../services/api';
import { useSocket } from '../hooks/useSocket';

export default function Overview() {
  const { socket, isConnected } = useSocket();

  // Stats state
  const [totalAgents, setTotalAgents] = useState(0);
  const [activeSubagents, setActiveSubagents] = useState(0);
  const subagentIdsRef = useRef(new Set());
  const [criticalAlertsCount, setCriticalAlertsCount] = useState(0);
  const [siemStatus, setSiemStatus] = useState('Active');
  const [systemTimestamp, setSystemTimestamp] = useState(null);
  const [sysHealth, setSysHealth] = useState(null);

  // Live Terminal state
  const [actions, setActions] = useState([]);
  const [autoScroll, setAutoScroll] = useState(true);
  const terminalEndRef = useRef(null);

  // Urgent Critical Alert state
  const [urgentAlert, setUrgentAlert] = useState(null);
  const [recentAlerts, setRecentAlerts] = useState([]);

  // Loading & refresh indicator
  const [loading, setLoading] = useState(true);

  // Initial data fetch
  const fetchData = async () => {
    try {
      setLoading(true);

      const [statusRes, agentsRes, alertsRes, healthRes] = await Promise.allSettled([
        getStatus(),
        getAgents(),
        getAlerts(),
        getSystemHealth(),
      ]);

      if (healthRes.status === 'fulfilled' && healthRes.value) {
        setSysHealth(healthRes.value);
      }

      if (statusRes.status === 'fulfilled' && statusRes.value) {
        setSystemTimestamp(statusRes.value.timestamp);
        setSiemStatus(statusRes.value.status === 'running' ? 'Active' : 'Standby');
      }

      if (agentsRes.status === 'fulfilled' && agentsRes.value) {
        const agentList = agentsRes.value.agents || [];
        setTotalAgents(agentList.length);
        const ids = new Set();
        agentList.forEach((curr) => {
          (curr.subagents || []).forEach((s) => {
            if (s && s.id) ids.add(s.id);
          });
        });
        subagentIdsRef.current = ids;
        const computedCount = typeof agentsRes.value.active_subagents === 'number'
          ? agentsRes.value.active_subagents
          : (typeof agentsRes.value.total_subagents === 'number' ? agentsRes.value.total_subagents : ids.size);
        setActiveSubagents(computedCount);
      }

      if (alertsRes.status === 'fulfilled' && alertsRes.value) {
        const alertList = alertsRes.value.alerts || [];
        setRecentAlerts(alertList.slice(0, 5));

        const criticalList = alertList.filter(
          (a) => String(a.severity).toLowerCase() === 'critical'
        );
        setCriticalAlertsCount(criticalList.length);

        if (criticalList.length > 0 && !urgentAlert) {
          const latestCritical = criticalList[0];
          setUrgentAlert({
            id: latestCritical.id,
            rule_id: latestCritical.rule_id || 'CRITICAL_THREAT',
            description: latestCritical.description || 'Critical shadow agent violation detected',
            timestamp: latestCritical.created_at || new Date().toISOString(),
          });
        }
      }
    } catch (err) {
      console.warn('Initial telemetry fetch warning:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  // Socket.IO event listeners
  useEffect(() => {
    if (!socket) return;

    // 1. Listen for real-time actions
    const handleActionTracked = (data) => {
      const actionItem = data.action || data;
      const formatted = {
        id: actionItem.id || Date.now() + Math.random(),
        timestamp: actionItem.timestamp || new Date().toLocaleTimeString(),
        agent: actionItem.agent_name || actionItem.agent || 'Agent-Core',
        subagent: actionItem.sub_agent_name || actionItem.subagent || null,
        tool: actionItem.action || actionItem.tool || actionItem.tool_name || 'execution',
        target: actionItem.target || '-',
        is_authorized: actionItem.is_authorized !== undefined ? actionItem.is_authorized : true,
      };

      setActions((prev) => [...prev.slice(-150), formatted]);
    };

    // 2. Listen for new alerts
    const handleAlertCreated = (data) => {
      const alertItem = data.alert || data;
      const sev = String(alertItem.severity || '').toLowerCase();

      if (sev === 'critical') {
        setCriticalAlertsCount((prev) => prev + 1);
        setUrgentAlert({
          id: alertItem.id || Date.now(),
          rule_id: alertItem.rule_id || 'CRITICAL_ALERT',
          description: alertItem.description || 'Critical anomaly detected by Guardian Agent',
          timestamp: alertItem.created_at || new Date().toISOString(),
        });
      }

      setRecentAlerts((prev) => [alertItem, ...prev.slice(0, 4)]);
    };

    // 3. Listen for agent/subagent discoveries
    const handleAgentDiscovered = () => {
      setTotalAgents((prev) => prev + 1);
    };

    const handleSubagentDiscovered = (data) => {
      const sub = data?.subagent || data;
      const sid = sub?.id || sub?.name;
      if (sid && subagentIdsRef.current.has(sid)) return;
      if (sid) subagentIdsRef.current.add(sid);
      setActiveSubagents(subagentIdsRef.current.size);
    };

    socket.on('action_tracked', handleActionTracked);
    socket.on('alert_created', handleAlertCreated);
    socket.on('agent_discovered', handleAgentDiscovered);
    socket.on('subagent_discovered', handleSubagentDiscovered);

    return () => {
      socket.off('action_tracked', handleActionTracked);
      socket.off('alert_created', handleAlertCreated);
      socket.off('agent_discovered', handleAgentDiscovered);
      socket.off('subagent_discovered', handleSubagentDiscovered);
    };
  }, [socket]);

  // Auto-scroll terminal
  useEffect(() => {
    if (autoScroll && terminalEndRef.current) {
      terminalEndRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [actions, autoScroll]);

  const clearTerminal = () => {
    setActions([]);
  };

  const getSeverityBadge = (severity) => {
    const s = String(severity || '').toLowerCase();
    switch (s) {
      case 'critical':
        return 'bg-[#f43f5e]/15 text-[#f43f5e] border-[#f43f5e]/30';
      case 'high':
        return 'bg-[#f97316]/15 text-[#f97316] border-[#f97316]/30';
      case 'medium':
        return 'bg-[#eab308]/15 text-[#eab308] border-[#eab308]/30';
      case 'low':
        return 'bg-[#10b981]/15 text-[#10b981] border-[#10b981]/30';
      default:
        return 'bg-slate-800 text-slate-300 border-slate-700';
    }
  };

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-6">
      {/* Header bar */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-4 border-b border-[#1f293d]">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-bold tracking-tight text-white">
              SOC Command Center
            </h1>
            <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-cyan-950/80 text-cyan-400 border border-cyan-800/40">
              LIVE MONITOR
            </span>
          </div>
          <p className="text-xs text-slate-400 font-mono mt-1">
            Real-time Autonomous AI Governance, Shadow Agent Discovery & Threat Mitigation
          </p>
        </div>

        <div className="flex items-center gap-3">
          {/* Socket status badge */}
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#0d1322] border border-[#1f293d] text-xs font-mono">
            <span
              className={`w-2.5 h-2.5 rounded-full ${
                isConnected
                  ? 'bg-emerald-400 shadow-[0_0_10px_#10b981]'
                  : 'bg-rose-500 shadow-[0_0_10px_#f43f5e] animate-pulse'
              }`}
            />
            <span className={isConnected ? 'text-emerald-400' : 'text-rose-400'}>
              {isConnected ? 'PORT 5003 CONNECTED' : 'DISCONNECTED'}
            </span>
          </div>

          <button
            onClick={fetchData}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 text-xs font-mono transition-all"
            title="Refresh Telemetry"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>SYNC</span>
          </button>
        </div>
      </div>

      {/* Urgent Critical Alert Banner */}
      {urgentAlert && (
        <div className="relative overflow-hidden rounded-xl border border-[#f43f5e] bg-gradient-to-r from-[#f43f5e]/20 via-[#f43f5e]/10 to-transparent p-4 shadow-[0_0_30px_rgba(244,63,94,0.25)] animate-in fade-in duration-300">
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              <div className="p-2 rounded-lg bg-[#f43f5e]/20 border border-[#f43f5e]/40 text-[#f43f5e] mt-0.5 shadow-[0_0_15px_rgba(244,63,94,0.3)] animate-pulse">
                <AlertTriangle className="w-5 h-5" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-xs font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-[#f43f5e] text-white">
                    CRITICAL SECURITY ALERT
                  </span>
                  <span className="text-xs font-mono text-rose-300">
                    RULE ID: {urgentAlert.rule_id}
                  </span>
                  <span className="text-[11px] font-mono text-slate-400">
                    {urgentAlert.timestamp}
                  </span>
                </div>
                <p className="text-sm text-slate-100 font-medium mt-1.5">
                  {urgentAlert.description}
                </p>
              </div>
            </div>

            <button
              onClick={() => setUrgentAlert(null)}
              className="text-slate-400 hover:text-white p-1 rounded-md hover:bg-slate-800/60 transition-colors"
              title="Acknowledge / Dismiss"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>
      )}

      {/* Top Stats Bar: 4 Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* 1. Total Agents */}
        <div className="relative overflow-hidden rounded-xl bg-[#0d1322] border border-[#1f293d] p-5 shadow-lg group hover:border-cyan-500/40 transition-all">
          <div className="absolute top-0 left-0 right-0 h-0.5 bg-gradient-to-r from-cyan-500/0 via-cyan-500 to-cyan-500/0 opacity-0 group-hover:opacity-100 transition-opacity" />
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider text-slate-400">
              Total Agents
            </span>
            <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
              <Users className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-4 flex items-baseline justify-between">
            <span className="text-3xl font-extrabold tracking-tight text-white font-mono">
              {totalAgents}
            </span>
            <span className="text-[11px] font-mono text-cyan-400 bg-cyan-950/60 px-2 py-0.5 rounded border border-cyan-800/40">
              Monitored
            </span>
          </div>
          <p className="text-[11px] text-slate-500 mt-2 font-mono">
            Active browser & local agents
          </p>
        </div>

        {/* 2. Active Sub-agents */}
        <div className="relative overflow-hidden rounded-xl bg-[#0d1322] border border-[#1f293d] p-5 shadow-lg group hover:border-emerald-500/40 transition-all">
          <div className="absolute top-0 left-0 right-0 h-0.5 bg-gradient-to-r from-emerald-500/0 via-emerald-500 to-emerald-500/0 opacity-0 group-hover:opacity-100 transition-opacity" />
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider text-slate-400">
              Active Sub-agents
            </span>
            <div className="p-2 rounded-lg bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              <Activity className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-4 flex items-baseline justify-between">
            <span className="text-3xl font-extrabold tracking-tight text-white font-mono">
              {activeSubagents}
            </span>
            <span className="text-[11px] font-mono text-emerald-400 bg-emerald-950/60 px-2 py-0.5 rounded border border-emerald-800/40">
              Delegated
            </span>
          </div>
          <p className="text-[11px] text-slate-500 mt-2 font-mono">
            Discovered spawned tools & workers
          </p>
        </div>

        {/* 3. Critical Alerts */}
        <div className="relative overflow-hidden rounded-xl bg-[#0d1322] border border-[#1f293d] p-5 shadow-lg group hover:border-[#f43f5e]/40 transition-all">
          <div className="absolute top-0 left-0 right-0 h-0.5 bg-gradient-to-r from-[#f43f5e]/0 via-[#f43f5e] to-[#f43f5e]/0 opacity-0 group-hover:opacity-100 transition-opacity" />
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider text-slate-400">
              Critical Alerts
            </span>
            <div className="p-2 rounded-lg bg-[#f43f5e]/10 text-[#f43f5e] border border-[#f43f5e]/20">
              <ShieldAlert className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-4 flex items-baseline justify-between">
            <span
              className={`text-3xl font-extrabold tracking-tight font-mono ${
                criticalAlertsCount > 0 ? 'text-[#f43f5e]' : 'text-slate-100'
              }`}
            >
              {criticalAlertsCount}
            </span>
            <span
              className={`text-[11px] font-mono px-2 py-0.5 rounded border ${
                criticalAlertsCount > 0
                  ? 'text-[#f43f5e] bg-rose-950/60 border-rose-800/40'
                  : 'text-slate-400 bg-slate-900 border-slate-700'
              }`}
            >
              Severity #f43f5e
            </span>
          </div>
          <p className="text-[11px] text-slate-500 mt-2 font-mono">
            Requires immediate mitigation
          </p>
        </div>

        {/* 4. SIEM Status */}
        <div className="relative overflow-hidden rounded-xl bg-[#0d1322] border border-[#1f293d] p-5 shadow-lg group hover:border-cyan-500/40 transition-all">
          <div className="absolute top-0 left-0 right-0 h-0.5 bg-gradient-to-r from-cyan-500/0 via-cyan-500 to-cyan-500/0 opacity-0 group-hover:opacity-100 transition-opacity" />
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider text-slate-400">
              SIEM Status
            </span>
            <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
              <Server className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-4 flex items-baseline justify-between">
            <span className="text-2xl font-bold tracking-tight text-white font-mono flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
              {siemStatus}
            </span>
            <span className="text-[11px] font-mono text-emerald-400 bg-emerald-950/60 px-2 py-0.5 rounded border border-emerald-800/40">
              CEF / Syslog
            </span>
          </div>
          <p className="text-[11px] text-slate-500 mt-2 font-mono truncate">
            {systemTimestamp ? `Updated ${new Date(systemTimestamp).toLocaleTimeString()}` : 'Forwarder Online'}
          </p>
        </div>
      </div>

      {/* System Health Bar (Active LLM Tier + Fallback Counter + Ledger Status) */}
      <div className="rounded-xl bg-[#0d1322] border border-[#1f293d] px-5 py-3.5 flex flex-wrap items-center justify-between gap-4 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-3">
          <span className="text-slate-400 uppercase tracking-wider font-semibold">System Health</span>
          <span
            className={`px-2.5 py-0.5 rounded border font-bold uppercase ${
              (sysHealth?.active_tier || 'groq') === 'groq'
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                : sysHealth?.active_tier === 'ollama'
                  ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                  : 'bg-rose-500/15 text-rose-300 border-rose-500/40'
            }`}
          >
            Active LLM Tier: {(sysHealth?.active_tier || 'groq').toUpperCase()}
          </span>
          <span className="px-2.5 py-0.5 rounded bg-slate-900 text-slate-300 border border-slate-700">
            Fallbacks: {sysHealth?.fallback_count ?? 0}
          </span>
          <span className="px-2.5 py-0.5 rounded bg-slate-900 text-cyan-300 border border-slate-700">
            Cache Hits: {sysHealth?.cache_hits ?? 0}
          </span>
          <span className="px-2.5 py-0.5 rounded bg-slate-900 text-slate-300 border border-slate-700">
            Ollama: {sysHealth?.ollama_reachable ? 'Online' : 'Offline'}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <span
            className={`px-2 py-0.5 rounded border ${
              sysHealth?.ledger?.valid !== false
                ? 'bg-emerald-950/60 text-emerald-300 border-emerald-800/50'
                : 'bg-rose-950/70 text-rose-300 border-rose-700/60'
            }`}
          >
            Ledger: {sysHealth?.ledger?.valid !== false ? `VALID (${sysHealth?.ledger?.count ?? 0})` : 'TAMPERED'}
          </span>
        </div>
      </div>

      {/* Main Grid: Live Terminal & Recent Threat Detections */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Live Terminal: Takes 2 Columns */}
        <div className="lg:col-span-2 rounded-xl bg-[#111827] border border-[#1f2937] flex flex-col h-[520px] shadow-2xl overflow-hidden font-mono text-xs">
          {/* Terminal Title Bar */}
          <div className="px-4 py-3 bg-[#0d1322] border-b border-[#1f2937] flex items-center justify-between select-none shrink-0">
            <div className="flex items-center gap-2.5">
              <div className="flex items-center gap-1.5">
                <span className="w-3 h-3 rounded-full bg-rose-500/80 inline-block" />
                <span className="w-3 h-3 rounded-full bg-amber-500/80 inline-block" />
                <span className="w-3 h-3 rounded-full bg-emerald-500/80 inline-block" />
              </div>
              <span className="text-slate-400 font-mono text-xs ml-2 flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                LIVE ACTION STREAM // AUDIT LOG
              </span>
            </div>

            <div className="flex items-center gap-3">
              <label className="flex items-center gap-1.5 text-slate-400 cursor-pointer hover:text-slate-200">
                <input
                  type="checkbox"
                  checked={autoScroll}
                  onChange={(e) => setAutoScroll(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-900 text-cyan-500 focus:ring-0 w-3.5 h-3.5"
                />
                <span className="text-[11px]">Auto-scroll</span>
              </label>

              <button
                onClick={clearTerminal}
                className="p-1 text-slate-400 hover:text-rose-400 transition-colors"
                title="Clear Terminal Output"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {/* Terminal Content Area */}
          <div className="flex-1 p-4 overflow-y-auto space-y-2 bg-[#111827] text-slate-300">
            {actions.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-slate-500 space-y-2">
                <Radio className="w-6 h-6 text-slate-600 animate-pulse" />
                <div className="text-center font-mono">
                  [KERNEL] Listening for real-time agent tool executions (`action_tracked`)...
                </div>
                <div className="text-[11px] text-slate-600">
                  Tool invocations from extension or background agents will render here.
                </div>
              </div>
            ) : (
              actions.map((act) => (
                <div
                  key={act.id}
                  className="flex items-start gap-3 py-1 px-2 rounded hover:bg-slate-800/40 transition-colors font-mono"
                >
                  <span className="text-slate-500 shrink-0 text-[11px]">
                    [{act.timestamp}]
                  </span>

                  <span className="text-cyan-400 font-semibold shrink-0">
                    {act.agent}
                    {act.subagent ? ` > ${act.subagent}` : ''}
                  </span>

                  <span className="text-slate-400 shrink-0">
                    ::
                  </span>

                  <span className="text-slate-200 shrink-0">
                    {act.tool}
                  </span>

                  <span className="text-slate-400 truncate flex-1 font-mono text-[11px]">
                    → {act.target}
                  </span>

                  <span
                    className={`shrink-0 px-1.5 py-0.5 rounded text-[10px] font-bold uppercase border ${
                      act.is_authorized
                        ? 'bg-[#10b981]/15 text-[#10b981] border-[#10b981]/30'
                        : 'bg-[#f43f5e]/15 text-[#f43f5e] border-[#f43f5e]/30'
                    }`}
                  >
                    {act.is_authorized ? 'AUTH' : 'UNAUTH'}
                  </span>
                </div>
              ))
            )}
            <div ref={terminalEndRef} />
          </div>

          {/* Terminal Status Footer */}
          <div className="px-4 py-2 bg-[#0d1322] border-t border-[#1f2937] flex items-center justify-between text-[11px] text-slate-500 font-mono">
            <span>
              BUFFER: {actions.length} / 150 EVENTS
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
              SOC SOCKET LISTENER ACTIVE
            </span>
          </div>
        </div>

        {/* Right Column: Security Alerts & Threat Summary */}
        <div className="rounded-xl bg-[#0d1322] border border-[#1f293d] p-5 flex flex-col h-[520px] shadow-lg">
          <div className="flex items-center justify-between pb-3 border-b border-[#1f293d] mb-4">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono">
                Recent Security Alerts
              </h2>
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              Total: {recentAlerts.length}
            </span>
          </div>

          <div className="flex-1 overflow-y-auto space-y-3 pr-1">
            {recentAlerts.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-slate-500 text-center">
                <CheckCircle2 className="w-8 h-8 text-emerald-500/60 mb-2" />
                <p className="text-xs font-mono text-slate-400">No active alerts recorded</p>
                <p className="text-[11px] text-slate-600 mt-1">All agent actions comply with baseline policy</p>
              </div>
            ) : (
              recentAlerts.map((alert) => (
                <div
                  key={alert.id}
                  className="p-3 rounded-lg bg-[#090d16] border border-[#1f293d] hover:border-slate-700 transition-all space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold text-white font-mono truncate">
                      {alert.rule_id || 'RULE_DETECT'}
                    </span>
                    <span
                      className={`text-[10px] font-mono font-bold px-1.5 py-0.5 rounded border ${getSeverityBadge(
                        alert.severity
                      )}`}
                    >
                      {String(alert.severity || 'LOW').toUpperCase()}
                    </span>
                  </div>

                  <p className="text-xs text-slate-300 line-clamp-2">
                    {alert.description || 'Behavioral violation triggered'}
                  </p>

                  <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 pt-1">
                    <span>Agent #{alert.agent_id || 1}</span>
                    <span>{alert.status || 'NEW'}</span>
                  </div>
                </div>
              ))
            )}
          </div>

          {/* Quick Severity Legend */}
          <div className="pt-3 border-t border-[#1f293d] mt-2">
            <div className="text-[10px] font-mono text-slate-400 uppercase tracking-wider mb-2">
              Blueprint Severity Palette
            </div>
            <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
              <div className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#f43f5e]" />
                <span className="text-slate-300">Critical (#f43f5e)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#f97316]" />
                <span className="text-slate-300">High (#f97316)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#eab308]" />
                <span className="text-slate-300">Medium (#eab308)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#10b981]" />
                <span className="text-slate-300">Low (#10b981)</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
