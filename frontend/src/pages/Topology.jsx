import React, { useState, useEffect, useMemo } from 'react';
import {
  Network,
  Cpu,
  Layers,
  Shield,
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  RefreshCw,
  Search,
  Terminal,
  Zap,
  Lock,
  ChevronRight,
  Radio,
  Sliders,
  Eye,
  Info,
  GitBranch,
} from 'lucide-react';
import { getAgents, getAlerts, getSubagentHistory, quarantineAgent } from '../services/api';
import { useSocket } from '../hooks/useSocket';

export default function Topology() {
  const { socket, isConnected } = useSocket();

  const [agents, setAgents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedSubagent, setSelectedSubagent] = useState(null);
  const [selectedParentAgent, setSelectedParentAgent] = useState(null);
  const [subHistory, setSubHistory] = useState(null);
  const [subHistoryLoading, setSubHistoryLoading] = useState(false);
  const [recentActions, setRecentActions] = useState([]);
  const [quarantinedSubs, setQuarantinedSubs] = useState(new Set());
  const [quarantinedAgents, setQuarantinedAgents] = useState(new Set());
  const [isQuarantining, setIsQuarantining] = useState(false);
  const [layoutMode, setLayoutMode] = useState('horizontal'); // 'horizontal' | 'vertical'

  // Fetch agents and topology data
  const fetchTopologyData = async (showLoading = true) => {
    try {
      if (showLoading) setLoading(true);
      const [agentsRes, alertsRes] = await Promise.allSettled([
        getAgents(),
        getAlerts(),
      ]);

      let fetchedAgents = [];
      if (agentsRes.status === 'fulfilled' && agentsRes.value) {
        fetchedAgents = agentsRes.value.agents || [];

        // Check for existing quarantined agents
        const qSet = new Set();
        fetchedAgents.forEach((a) => {
          if (a.status === 'QUARANTINED') qSet.add(a.id);
        });
        if (qSet.size > 0) {
          setQuarantinedAgents((prev) => new Set([...prev, ...qSet]));
        }

        // Completely replace the agents list with fresh API data instead of merging stale ghosts
        setAgents(fetchedAgents);
      }

      // Default select first subagent if not selected yet
      if (fetchedAgents.length > 0) {
        setSelectedSubagent((currentSub) => {
          if (currentSub) {
            const stillExists = fetchedAgents.some((a) =>
              (a.subagents || []).some((s) => s.id === currentSub.id)
            );
            if (stillExists) return currentSub;
          }
          const firstWithSub = fetchedAgents.find(
            (a) => (a.subagents || []).length > 0
          );
          if (firstWithSub && firstWithSub.subagents.length > 0) {
            setSelectedParentAgent(firstWithSub);
            return firstWithSub.subagents[0];
          }
          return null;
        });
      }

      // Populate recent actions from alerts
      if (alertsRes.status === 'fulfilled' && alertsRes.value) {
        const alertsList = alertsRes.value.alerts || [];
        const actionsFromAlerts = alertsList.map((al) => {
          const isSensor = String(al.alert_type || '').toLowerCase().includes('sensor')
            || String(al.alert_type || '').toLowerCase().includes('honesty')
            || al.alert_type === 'SCOPE_VIOLATION';
          return {
            id: al.id,
            subagent_id: al.subagent_id,
            action: al.action || (isSensor ? 'N/A - sensor event' : (al.alert_type || 'N/A')),
            target: al.target || (isSensor ? 'sensor telemetry' : 'N/A'),
            timestamp: al.timestamp || al.created_at || 'Recent',
            is_authorized: false,
            rule_id: al.rule_id || al.alert_type || 'POLICY_VIOLATION',
          };
        });
        setRecentActions((prev) => {
          const ids = new Set(actionsFromAlerts.map((a) => a.id));
          const existing = prev.filter((a) => !ids.has(a.id));
          return [...actionsFromAlerts, ...existing].slice(0, 50);
        });
      }
    } catch (err) {
      console.warn('Failed to load topology:', err);
    } finally {
      if (showLoading) setLoading(false);
    }
  };

  useEffect(() => {
    fetchTopologyData(true);
  }, []);

  useEffect(() => {
    if (!selectedSubagent?.id) {
      setSubHistory(null);
      return;
    }
    let cancelled = false;
    setSubHistoryLoading(true);
    getSubagentHistory(selectedSubagent.id)
      .then((hist) => {
        if (!cancelled) setSubHistory(hist);
      })
      .catch(() => {
        if (!cancelled) setSubHistory(null);
      })
      .finally(() => {
        if (!cancelled) setSubHistoryLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedSubagent?.id]);

  // Listen to Socket.IO live events
  useEffect(() => {
    if (!socket) return;

    const handleActionTracked = (data) => {
      const act = data.action || data;
      const subId = act.subagent_id || act.sub_agent_id || act.sub_agent_name || 'sub_dom_scanner';
      const subName = act.subagent_name || act.sub_agent_name || act.tool_name || 'content.js';
      const agentId = act.agent_id || 'agent_chatgpt_realtime';
      const agentName = act.agent_name || act.agent || 'ChatGPT (Browser)';

      const newAction = {
        id: act.id || Date.now(),
        subagent_id: subId,
        subagent_name: subName,
        agent_id: agentId,
        agent_name: agentName,
        action: act.action || act.tool || act.tool_name || act.action_type || 'N/A',
        target: act.target || '-',
        timestamp: act.timestamp || new Date().toLocaleTimeString(),
        is_authorized: act.is_authorized !== undefined ? act.is_authorized : false,
        rule_id: act.rule_id || 'POLICY_VIOLATION',
      };

      setRecentActions((prev) => [newAction, ...prev.slice(0, 49)]);
    };

    const handleAlertCreated = (data) => {
      const al = data.alert || data;
      if (al) {
        const subId = al.subagent_id || al.sub_agent_name || 'sub_prompt_interceptor';
        const subName = al.sub_agent_name || al.subagent_name || 'prompt_interceptor';
        const agentId = al.agent_id || 'agent_chatgpt_realtime';
        const agentName = al.agent_name || 'ChatGPT (Browser)';

        const actionFromAlert = {
          id: al.id || Date.now(),
          subagent_id: subId,
          subagent_name: subName,
          agent_id: agentId,
          agent_name: agentName,
          action: al.action || al.tool || al.alert_type || 'unauthorized_action',
          target: al.target || '-',
          timestamp: al.timestamp || al.created_at || new Date().toLocaleTimeString(),
          is_authorized: false,
          rule_id: al.rule_id || 'CRITICAL_SECURITY_ALERT',
        };
        setRecentActions((prev) => [actionFromAlert, ...prev.slice(0, 49)]);
      }
    };

    const handleAgentDiscovered = (data) => {
      const payload = data?.payload || data;
      const ag = payload?.agent || payload;
      if (!ag || (!ag.id && !ag.name)) return;
      const id = ag.id || ag.name;

      setAgents((prev) => {
        const existing = prev.find((a) => (ag.id ? a.id === id : a.name === ag.name));
        if (existing) {
          const subMap = new Map();
          (existing.subagents || []).forEach((s) => subMap.set(s.id || s.name, s));
          (ag.subagents || []).forEach((s) => subMap.set(s.id || s.name, s));

          return prev.map((a) =>
            a.id === existing.id
              ? { ...a, ...ag, subagents: Array.from(subMap.values()) }
              : a
          );
        }
        return [...prev, { ...ag, subagents: ag.subagents || [] }];
      });
    };

    const handleSubagentDiscovered = (data) => {
      const payload = data?.payload || data;
      const sub = payload?.subagent || payload;
      const parentId = payload?.agent_id || sub?.agent_id;
      if (!sub || (!sub.id && !sub.name)) return;

      const subId = sub.id || sub.name;
      const subName = sub.name || sub.sub_agent_name || 'prompt_interceptor';

      setAgents((prev) => {
        const hasExactParent = parentId && prev.some((ag) => ag.id === parentId);
        let parentFound = false;
        const updated = prev.map((ag) => {
          const agSlug = (ag.name || '').toLowerCase().replace(/\s+/g, '');
          const matchesParent = hasExactParent
            ? ag.id === parentId
            : (
                (sub.parent_name && ag.name === sub.parent_name) ||
                (parentId === 'agent_chatgpt_realtime' && agSlug.includes('chatgpt')) ||
                (parentId && parentId.endsWith('_browser') && agSlug && parentId.toLowerCase().includes(agSlug))
              );

          if (matchesParent) {
            parentFound = true;
            const subs = ag.subagents || [];
            const exists = subs.some((s) => s.id === subId || s.name === subName);
            const newSubs = exists
              ? subs.map((s) => (s.id === subId || s.name === subName ? { ...s, ...sub } : s))
              : [...subs, sub];

            return { ...ag, subagents: newSubs };
          }
          return ag;
        });

        if (!parentFound) {
          const newParentId = parentId || 'agent_chatgpt_realtime';
          const newParent = {
            id: newParentId,
            name: sub.agent_name || 'ChatGPT (Browser)',
            framework: 'OpenAI (Browser)',
            status: 'WORKING',
            subagents: [sub],
          };
          return [...updated, newParent];
        }

        return updated;
      });

      setSelectedSubagent((current) => {
        if (!current) {
          setSelectedParentAgent((p) => p || { id: parentId, name: sub.agent_name || 'ChatGPT (Browser)' });
          return sub;
        }
        return current;
      });
    };

    const handleAgentQuarantined = (data) => {
      const qId = data.agent_id || data.id;
      if (qId) {
        setQuarantinedAgents((prev) => new Set(prev).add(qId));
        setAgents((prev) =>
          prev.map((a) => (a.id === qId ? { ...a, status: 'QUARANTINED' } : a))
        );
      }
    };

    const handleAgentRemoved = (data) => {
      const payload = data?.payload || data;
      const targetId = payload?.agent_id;
      const targetUrl = payload?.url;
      if (!targetId && !targetUrl) return;

      const isMatch = (agent) => {
        if (!agent) return false;
        if (targetId && (agent.id === targetId || agent.name === targetId)) return true;
        if (targetUrl && agent.url && agent.url === targetUrl) return true;
        return false;
      };

      setAgents((prev) => prev.filter((a) => !isMatch(a)));

      setSelectedParentAgent((current) => {
        if (isMatch(current)) {
          setSelectedSubagent(null);
          return null;
        }
        return current;
      });

      setSelectedSubagent((current) => {
        if (!current) return null;
        if (targetId && (current.agent_id === targetId || current.id === targetId)) return null;
        return current;
      });
    };

    socket.on('action_tracked', handleActionTracked);
    socket.on('alert_created', handleAlertCreated);
    socket.on('agent_discovered', handleAgentDiscovered);
    socket.on('subagent_discovered', handleSubagentDiscovered);
    socket.on('agent_quarantined', handleAgentQuarantined);
    socket.on('agent_removed', handleAgentRemoved);

    return () => {
      socket.off('action_tracked', handleActionTracked);
      socket.off('alert_created', handleAlertCreated);
      socket.off('agent_discovered', handleAgentDiscovered);
      socket.off('subagent_discovered', handleSubagentDiscovered);
      socket.off('agent_quarantined', handleAgentQuarantined);
      socket.off('agent_removed', handleAgentRemoved);
    };
  }, [socket]);

  // Handle selecting a subagent for inspector
  const handleSelectSubagent = (sub, parent) => {
    setSelectedSubagent(sub);
    setSelectedParentAgent(parent);
  };

  // Handle selecting a parent agent directly
  const handleSelectParentAgent = (parent) => {
    setSelectedParentAgent(parent);
    if (parent.subagents && parent.subagents.length > 0) {
      setSelectedSubagent(parent.subagents[0]);
    }
  };

  // Quarantine agent via API
  const handleQuarantineAgent = async (agentId) => {
    if (!agentId || isQuarantining) return;
    try {
      setIsQuarantining(true);
      await quarantineAgent(agentId);
      setQuarantinedAgents((prev) => new Set(prev).add(agentId));
      setAgents((prev) =>
        prev.map((a) => (a.id === agentId ? { ...a, status: 'QUARANTINED' } : a))
      );
    } catch (err) {
      console.error('Failed to quarantine agent:', err);
      // Local optimistic update
      setQuarantinedAgents((prev) => new Set(prev).add(agentId));
      setAgents((prev) =>
        prev.map((a) => (a.id === agentId ? { ...a, status: 'QUARANTINED' } : a))
      );
    } finally {
      setIsQuarantining(false);
    }
  };

  // Toggle Quarantine subagent (local SOC control)
  const toggleQuarantine = (subId) => {
    setQuarantinedSubs((prev) => {
      const next = new Set(prev);
      if (next.has(subId)) {
        next.delete(subId);
      } else {
        next.add(subId);
      }
      return next;
    });
  };

  // Filter agents by search query
  const filteredAgents = useMemo(() => {
    return agents.filter((ag) => {
      const q = searchQuery.toLowerCase();
      const nameMatch = (ag.name || '').toLowerCase().includes(q);
      const frameworkMatch = (ag.framework || '').toLowerCase().includes(q);
      const subMatch = (ag.subagents || []).some((s) =>
        (s.name || '').toLowerCase().includes(q)
      );
      return nameMatch || frameworkMatch || subMatch;
    });
  }, [agents, searchQuery]);

  // Calculate permissions & actions for selected subagent
  const subagentPermissions = useMemo(() => {
    if (!selectedSubagent) return [];
    const raw = selectedSubagent.permissions;
    if (Array.isArray(raw)) return raw;
    if (typeof raw === 'string') {
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return parsed;
      } catch (e) {
        return raw.split(',').map((p) => p.trim()).filter(Boolean);
      }
    }
    return [];
  }, [selectedSubagent]);

  const subagentActions = useMemo(() => {
    if (!selectedSubagent) return [];
    const subId = selectedSubagent.id;
    const subName = selectedSubagent.name;

    return recentActions.filter(
      (a) =>
        a.subagent_id === subId ||
        a.subagent_id === subName ||
        a.subagent_name === subName ||
        a.sub_agent_name === subName
    );
  }, [selectedSubagent, recentActions]);

  const isSelectedQuarantined = selectedSubagent && quarantinedSubs.has(selectedSubagent.id);
  const activeAgent = selectedParentAgent || (agents.length > 0 ? agents[0] : null);
  const isAgentQuarantined = activeAgent && (activeAgent.status === 'QUARANTINED' || quarantinedAgents.has(activeAgent.id));
  const totalSubagentsCount = useMemo(
    () => agents.reduce((acc, a) => acc + (a.subagents || []).length, 0),
    [agents]
  );

  return (
    <div className="p-8 max-w-[1600px] mx-auto space-y-6">
      {/* Page Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-4 border-b border-[#1f293d]">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
              <Network className="w-6 h-6 text-cyan-400" />
              Agent Topology & Hierarchy Map
            </h1>
            <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-cyan-950/80 text-cyan-400 border border-cyan-800/40">
              ZERO-TRUST BOUNDARY MAP
            </span>
            <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-emerald-950/80 text-emerald-300 border border-emerald-800/40">
              Active Sub-agents: {totalSubagentsCount}
            </span>
          </div>
          <p className="text-xs text-slate-400 font-mono mt-1">
            Visual hierarchy map linking Master AI Agents with dynamic subagents, tool instances, and policy perimeters
          </p>
        </div>

        <div className="flex items-center gap-3">
          {/* Layout Orientation Switch */}
          <div className="flex items-center bg-[#090d16] border border-[#1f293d] rounded-lg p-1 text-xs font-mono">
            <button
              onClick={() => setLayoutMode('horizontal')}
              className={`px-3 py-1.5 rounded-md transition-colors ${
                layoutMode === 'horizontal'
                  ? 'bg-cyan-500/20 text-cyan-300 font-bold border border-cyan-500/30'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Horizontal Tree
            </button>
            <button
              onClick={() => setLayoutMode('vertical')}
              className={`px-3 py-1.5 rounded-md transition-colors ${
                layoutMode === 'vertical'
                  ? 'bg-cyan-500/20 text-cyan-300 font-bold border border-cyan-500/30'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Vertical Hierarchy
            </button>
          </div>

          <button
            onClick={() => fetchTopologyData(true)}
            className="flex items-center gap-1.5 px-3 py-2 bg-[#0d1322] hover:bg-[#131b2e] border border-[#1f293d] text-slate-300 rounded-lg text-xs font-mono transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Sync Topology</span>
          </button>
        </div>
      </div>

      {/* Main Grid: Left Graph + Right Boundary Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left Visualization Panel */}
        <div className="xl:col-span-8 rounded-2xl bg-[#0a0f1d] border border-[#1f293d] p-6 shadow-2xl relative min-h-[640px] flex flex-col">
          {/* Visual Canvas Header */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1f293d] mb-6">
            <div className="flex items-center gap-3">
              <div className="relative">
                <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  placeholder="Filter agents by name, framework, or subagent..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="bg-[#090d16] border border-[#1f293d] rounded-lg pl-9 pr-4 py-1.5 text-xs font-mono text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-64 md:w-80"
                />
              </div>
              <span className="text-xs font-mono text-slate-400">
                {filteredAgents.length} Agents active
              </span>
            </div>

            <span className="text-[11px] font-mono text-slate-500 flex items-center gap-1.5">
              <Info className="w-3.5 h-3.5 text-cyan-400" />
              Click any agent or subagent to inspect and control
            </span>
          </div>

          {/* Nodes Container */}
          {loading && agents.length === 0 ? (
            <div className="flex-1 flex flex-col items-center justify-center text-slate-500 font-mono">
              <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin mb-3" />
              <p className="text-xs">Generating neural topology tree...</p>
            </div>
          ) : filteredAgents.length === 0 ? (
            <div className="flex-1 flex flex-col items-center justify-center text-slate-500 font-mono">
              <Info className="w-8 h-8 text-slate-600 mb-2" />
              <p className="text-sm">No agents match your filter.</p>
            </div>
          ) : (
            <div className="flex-1 space-y-8 relative z-10 overflow-x-auto py-2">
              {filteredAgents.map((agent) => {
                const subCount = (agent.subagents || []).length;
                const isParentQuarantined = agent.status === 'QUARANTINED' || quarantinedAgents.has(agent.id);

                if (layoutMode === 'horizontal') {
                  // ============================================
                  // HORIZONTAL TREE VIEW (Left: Parent -> Right: Subagents)
                  // ============================================
                  return (
                    <div
                      key={agent.id}
                      className={`flex flex-col lg:flex-row items-stretch lg:items-center justify-start gap-0 rounded-2xl p-6 relative transition-all shadow-lg ${
                        isParentQuarantined
                          ? 'bg-rose-950/20 border-2 border-rose-500/60 shadow-[0_0_25px_rgba(244,63,94,0.25)]'
                          : 'bg-[#0d1322]/50 border border-[#1f293d]/80 hover:border-cyan-500/30'
                      }`}
                    >
                      {/* 1. Parent Node (Master AI) */}
                      <div
                        onClick={() => handleSelectParentAgent(agent)}
                        className="relative group shrink-0 w-full lg:w-72 cursor-pointer select-none"
                      >
                        {/* Glow Behind Parent Node */}
                        <div
                          className={`absolute -inset-1 rounded-2xl blur-md transition duration-300 ${
                            isParentQuarantined
                              ? 'bg-gradient-to-r from-rose-600 to-red-800 opacity-60 shadow-[0_0_30px_rgba(244,63,94,0.5)]'
                              : 'bg-gradient-to-r from-cyan-500 to-blue-600 opacity-25 group-hover:opacity-50'
                          }`}
                        />

                        <div
                          className={`relative text-white rounded-xl p-4 backdrop-blur-md transition-all ${
                            isParentQuarantined
                              ? 'bg-[#18090f] border-2 border-rose-500 shadow-[0_0_25px_rgba(244,63,94,0.4)]'
                              : 'bg-[#0d1322] border-2 border-cyan-500/80 shadow-[0_0_20px_rgba(6,182,212,0.2)]'
                          }`}
                        >
                          <div className="flex items-start justify-between">
                            <div className="flex items-center gap-3">
                              <div
                                className={`p-2.5 rounded-lg border shadow-md ${
                                  isParentQuarantined
                                    ? 'bg-rose-500/20 text-rose-400 border-rose-500/40 shadow-[0_0_12px_rgba(244,63,94,0.3)]'
                                    : 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30 shadow-[0_0_12px_rgba(6,182,212,0.25)]'
                                }`}
                              >
                                {isParentQuarantined ? <ShieldAlert className="w-5 h-5" /> : <Cpu className="w-5 h-5" />}
                              </div>
                              <div className="overflow-hidden">
                                <div
                                  className={`text-[10px] font-mono font-bold uppercase tracking-wider ${
                                    isParentQuarantined ? 'text-rose-400' : 'text-cyan-400'
                                  }`}
                                >
                                  {agent.framework || 'Autonomous LLM'}
                                </div>
                                <h3 className="text-sm font-bold text-white tracking-tight truncate" title={agent.name}>
                                  {agent.name}
                                </h3>
                              </div>
                            </div>

                            {isParentQuarantined ? (
                              <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase bg-rose-500/20 text-rose-400 border border-rose-500/50 shadow-[0_0_8px_rgba(244,63,94,0.3)] shrink-0 animate-pulse">
                                QUARANTINED
                              </span>
                            ) : (
                              <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 shadow-[0_0_10px_#10b981] shrink-0" />
                            )}
                          </div>

                          <div className="mt-3 pt-2.5 border-t border-[#1f293d] flex items-center justify-between text-[11px] font-mono text-slate-400">
                            <span>ID: <span className="text-slate-200">{agent.id.slice(0, 12)}</span></span>
                            <span
                              className={`px-2 py-0.5 rounded border text-[10px] ${
                                isParentQuarantined
                                  ? 'bg-rose-950/80 text-rose-300 border-rose-800/40'
                                  : 'bg-cyan-950/80 text-cyan-300 border border-cyan-800/40'
                              }`}
                            >
                              {subCount} Subagents
                            </span>
                          </div>
                        </div>

                        {/* Outgoing Anchor Socket (Visible on desktop) */}
                        {subCount > 0 && (
                          <div
                            className={`hidden lg:block absolute -right-2 top-1/2 -translate-y-1/2 w-3.5 h-3.5 rounded-full border-2 border-[#090d16] z-20 ${
                              isParentQuarantined
                                ? 'bg-rose-500 shadow-[0_0_8px_#f43f5e]'
                                : 'bg-cyan-400 shadow-[0_0_8px_#06b6d4]'
                            }`}
                          />
                        )}
                      </div>

                      {/* 2. Middle SVG Branching Curves (Desktop) */}
                      {subCount > 0 ? (
                        <div className="hidden lg:block w-20 self-stretch relative shrink-0">
                          <svg
                            className="w-full h-full overflow-visible"
                            viewBox="0 0 100 100"
                            preserveAspectRatio="none"
                          >
                            <defs>
                              <linearGradient id={`grad-${agent.id}`} x1="0%" y1="0%" x2="100%" y2="0%">
                                <stop offset="0%" stopColor={isParentQuarantined ? "#f43f5e" : "#06b6d4"} stopOpacity="0.9" />
                                <stop offset="100%" stopColor={isParentQuarantined ? "#e11d48" : "#10b981"} stopOpacity="0.8" />
                              </linearGradient>
                            </defs>
                            {agent.subagents.map((sub, idx) => {
                              const childY = subCount === 1 ? 50 : ((idx + 0.5) / subCount) * 100;
                              return (
                                <g key={sub.id || idx}>
                                  <path
                                    d={`M 0 50 C 45 50, 55 ${childY}, 100 ${childY}`}
                                    fill="none"
                                    stroke={`url(#grad-${agent.id})`}
                                    strokeWidth="2.5"
                                    vectorEffect="non-scaling-stroke"
                                  />
                                  <circle cx="100" cy={childY} r="3" fill={isParentQuarantined ? "#f43f5e" : "#10b981"} />
                                </g>
                              );
                            })}
                            <circle cx="0" cy="50" r="4" fill={isParentQuarantined ? "#f43f5e" : "#06b6d4"} />
                          </svg>
                        </div>
                      ) : (
                        <div className="hidden lg:flex items-center px-6 text-xs font-mono text-slate-500">
                          <div className="w-8 h-0.5 bg-slate-700 mr-2" />
                          <span className="italic">Standalone Agent</span>
                        </div>
                      )}

                      {/* 3. Sub-agents Column (Right) */}
                      {subCount > 0 && (
                        <div className="flex-1 flex flex-col justify-around gap-3 w-full lg:w-auto mt-4 lg:mt-0">
                          {agent.subagents.map((sub) => {
                            const isSelected = selectedSubagent?.id === sub.id;
                            const isQuarantined = quarantinedSubs.has(sub.id) || isParentQuarantined;

                            return (
                              <div
                                key={sub.id}
                                onClick={() => handleSelectSubagent(sub, agent)}
                                className={`relative group rounded-xl p-3.5 transition-all duration-200 cursor-pointer select-none ${
                                  isQuarantined
                                    ? 'bg-rose-950/30 border-2 border-rose-500 shadow-[0_0_20px_rgba(244,63,94,0.3)]'
                                    : isSelected
                                    ? 'bg-[#0f172a] border-2 border-emerald-400 shadow-[0_0_20px_rgba(16,185,129,0.35)] scale-[1.01]'
                                    : 'bg-[#090d16] border border-[#1f293d] hover:border-emerald-500/50 hover:bg-[#0c1220]'
                                }`}
                              >
                                {/* Incoming Anchor Socket (Desktop) */}
                                <div
                                  className={`hidden lg:block absolute -left-2 top-1/2 -translate-y-1/2 w-3 h-3 rounded-full border-2 border-[#090d16] z-20 ${
                                    isQuarantined
                                      ? 'bg-rose-400'
                                      : isSelected
                                      ? 'bg-emerald-400'
                                      : 'bg-slate-400'
                                  }`}
                                />

                                <div className="flex items-center justify-between mb-1.5">
                                  <div className="flex items-center gap-2">
                                    <div
                                      className={`p-1.5 rounded-md border ${
                                        isQuarantined
                                          ? 'bg-rose-500/10 text-rose-400 border-rose-500/30'
                                          : isSelected
                                          ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                                          : 'bg-slate-800 text-slate-400 border-slate-700'
                                      }`}
                                    >
                                      <Layers className="w-3.5 h-3.5" />
                                    </div>
                                    <span className="text-xs font-bold font-mono text-white tracking-wide truncate">
                                      {sub.name}
                                    </span>
                                  </div>

                                  <span
                                    className={`px-1.5 py-0.2 rounded text-[10px] font-mono font-bold uppercase border ${
                                      isQuarantined
                                        ? 'bg-rose-500/20 text-rose-400 border-rose-500/40'
                                        : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                                    }`}
                                  >
                                    {isQuarantined ? 'ISOLATED' : 'WORKING'}
                                  </span>
                                </div>

                                <p className="text-[11px] text-slate-400 font-sans line-clamp-1">
                                  {sub.role || 'Autonomous Execution Worker'}
                                </p>

                                <div className="mt-2.5 pt-2 border-t border-[#1f293d]/80 flex items-center justify-between text-[10px] font-mono text-slate-500">
                                  <span>
                                    Trust:{' '}
                                    <span className="text-emerald-400 font-bold">
                                      {Math.round((sub.confidence || 0.95) * 100)}%
                                    </span>
                                  </span>
                                  <span className="flex items-center gap-1 text-slate-400 group-hover:text-cyan-400 transition-colors">
                                    <span>Inspect</span>
                                    <ChevronRight className="w-3 h-3" />
                                  </span>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                } else {
                  // ============================================
                  // VERTICAL HIERARCHY VIEW (Parent Top -> Subs Below)
                  // ============================================
                  return (
                    <div key={agent.id} className="flex flex-col items-center">
                      {/* Parent Node */}
                      <div
                        onClick={() => handleSelectParentAgent(agent)}
                        className="relative group cursor-pointer select-none"
                      >
                        <div
                          className={`absolute -inset-1 rounded-2xl blur-md transition duration-300 ${
                            isParentQuarantined
                              ? 'bg-gradient-to-r from-rose-600 to-red-800 opacity-60 shadow-[0_0_30px_rgba(244,63,94,0.5)]'
                              : 'bg-gradient-to-r from-cyan-500 to-blue-600 opacity-30 group-hover:opacity-60'
                          }`}
                        />
                        <div
                          className={`relative text-white rounded-xl p-5 w-80 backdrop-blur-md transition-all ${
                            isParentQuarantined
                              ? 'bg-[#18090f] border-2 border-rose-500 shadow-[0_0_25px_rgba(244,63,94,0.4)]'
                              : 'bg-[#0d1322] border-2 border-cyan-500/80 shadow-[0_0_25px_rgba(6,182,212,0.2)]'
                          }`}
                        >
                          <div className="flex items-start justify-between">
                            <div className="flex items-center gap-3">
                              <div
                                className={`p-2.5 rounded-lg border shadow-md ${
                                  isParentQuarantined
                                    ? 'bg-rose-500/20 text-rose-400 border-rose-500/40 shadow-[0_0_12px_rgba(244,63,94,0.3)]'
                                    : 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30 shadow-[0_0_12px_rgba(6,182,212,0.2)]'
                                }`}
                              >
                                {isParentQuarantined ? <ShieldAlert className="w-5 h-5" /> : <Cpu className="w-5 h-5" />}
                              </div>
                              <div>
                                <div
                                  className={`text-xs font-mono font-bold uppercase tracking-wider ${
                                    isParentQuarantined ? 'text-rose-400' : 'text-cyan-400'
                                  }`}
                                >
                                  {agent.framework || 'Autonomous LLM'}
                                </div>
                                <h3 className="text-base font-bold text-white tracking-tight truncate">
                                  {agent.name}
                                </h3>
                              </div>
                            </div>

                            {isParentQuarantined ? (
                              <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase bg-rose-500/20 text-rose-400 border border-rose-500/50 shadow-[0_0_8px_rgba(244,63,94,0.3)] shrink-0 animate-pulse">
                                QUARANTINED
                              </span>
                            ) : (
                              <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 shadow-[0_0_10px_#10b981]" />
                            )}
                          </div>

                          <div className="mt-4 pt-3 border-t border-[#1f293d] flex items-center justify-between text-xs font-mono text-slate-400">
                            <span>ID: <span className="text-slate-200">{agent.id.slice(0, 14)}</span></span>
                            <span
                              className={`px-2 py-0.5 rounded border ${
                                isParentQuarantined
                                  ? 'bg-rose-950/80 text-rose-300 border-rose-800/40'
                                  : 'bg-cyan-950/80 text-cyan-300 border border-cyan-800/40'
                              }`}
                            >
                              {subCount} Subagents
                            </span>
                          </div>
                        </div>
                      </div>

                      {/* Vertical SVG Trunk */}
                      {subCount > 0 && (
                        <div className="w-full max-w-xl h-12 relative">
                          <svg className="w-full h-full overflow-visible" viewBox="0 0 100 100" preserveAspectRatio="none">
                            {agent.subagents.map((sub, idx) => {
                              const childX = subCount === 1 ? 50 : ((idx + 0.5) / subCount) * 100;
                              return (
                                <path
                                  key={sub.id || idx}
                                  d={`M 50 0 C 50 50, ${childX} 50, ${childX} 100`}
                                  fill="none"
                                  stroke={isParentQuarantined ? "#f43f5e" : "#06b6d4"}
                                  strokeWidth="2"
                                  vectorEffect="non-scaling-stroke"
                                />
                              );
                            })}
                            <circle cx="50" cy="0" r="3.5" fill={isParentQuarantined ? "#f43f5e" : "#06b6d4"} />
                          </svg>
                        </div>
                      )}

                      {/* Child Subagents Grid */}
                      {subCount > 0 && (
                        <div className="flex flex-wrap justify-center gap-6 mt-1">
                          {agent.subagents.map((sub) => {
                            const isSelected = selectedSubagent?.id === sub.id;
                            const isQuarantined = quarantinedSubs.has(sub.id) || isParentQuarantined;

                            return (
                              <div
                                key={sub.id}
                                onClick={() => handleSelectSubagent(sub, agent)}
                                className={`relative group w-64 rounded-xl p-4 transition-all duration-200 cursor-pointer select-none ${
                                  isQuarantined
                                    ? 'bg-rose-950/30 border-2 border-rose-500 shadow-[0_0_20px_rgba(244,63,94,0.3)]'
                                    : isSelected
                                    ? 'bg-[#0f172a] border-2 border-emerald-400 shadow-[0_0_20px_rgba(16,185,129,0.35)] scale-[1.02]'
                                    : 'bg-[#090d16] border border-[#1f293d] hover:border-emerald-500/50 hover:bg-[#0c1220]'
                                }`}
                              >
                                <div className="flex items-center justify-between mb-2">
                                  <div className="flex items-center gap-2">
                                    <div
                                      className={`p-1.5 rounded-md border ${
                                        isQuarantined
                                          ? 'bg-rose-500/10 text-rose-400 border-rose-500/30'
                                          : isSelected
                                          ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                                          : 'bg-slate-800 text-slate-400 border-slate-700'
                                      }`}
                                    >
                                      <Layers className="w-3.5 h-3.5" />
                                    </div>
                                    <span className="text-xs font-bold font-mono text-white tracking-wide truncate">
                                      {sub.name}
                                    </span>
                                  </div>

                                  <span
                                    className={`px-1.5 py-0.2 rounded text-[10px] font-mono font-bold uppercase border ${
                                      isQuarantined
                                        ? 'bg-rose-500/20 text-rose-400 border-rose-500/40'
                                        : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                                    }`}
                                  >
                                    {isQuarantined ? 'ISOLATED' : 'WORKING'}
                                  </span>
                                </div>

                                <p className="text-[11px] text-slate-400 font-sans line-clamp-1">
                                  {sub.role || 'Autonomous Execution Worker'}
                                </p>

                                <div className="mt-3 pt-2.5 border-t border-[#1f293d]/80 flex items-center justify-between text-[10px] font-mono text-slate-500">
                                  <span>
                                    Trust:{' '}
                                    <span className="text-emerald-400 font-bold">
                                      {Math.round((sub.confidence || 0.95) * 100)}%
                                    </span>
                                  </span>
                                  <span className="flex items-center gap-1 text-slate-400">
                                    <span>Inspect</span>
                                    <ChevronRight className="w-3 h-3" />
                                  </span>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                }
              })}
            </div>
          )}
        </div>

        {/* Right Permission Boundary Inspector (Preserved Panel) */}
        <div className="xl:col-span-4 rounded-2xl bg-[#0d1322] border border-[#1f293d] p-6 shadow-2xl space-y-6">
          {/* Panel Header */}
          <div className="flex items-center justify-between pb-4 border-b border-[#1f293d]">
            <div className="flex items-center gap-2">
              <Shield className="w-5 h-5 text-emerald-400" />
              <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono">
                Boundary Inspector
              </h2>
            </div>
            {selectedSubagent && (
              <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-emerald-950 text-emerald-400 border border-emerald-800/40">
                ACTIVE FOCUS
              </span>
            )}
          </div>

          {!selectedSubagent ? (
            <div className="py-16 text-center text-slate-500 font-mono space-y-3">
              <Eye className="w-10 h-10 text-slate-600 mx-auto animate-pulse" />
              <p className="text-xs text-slate-400 font-bold">NO SUB-AGENT SELECTED</p>
              <p className="text-[11px] text-slate-600 max-w-xs mx-auto">
                Click any agent or sub-agent in the hierarchy tree to inspect its zero-trust boundary, granted tools, and execution anomalies.
              </p>
              {activeAgent && (
                <div className="pt-4 max-w-xs mx-auto">
                  <button
                    onClick={() => handleQuarantineAgent(activeAgent.id)}
                    disabled={isAgentQuarantined || isQuarantining}
                    className={`w-full flex items-center justify-center gap-2 py-2.5 px-3 rounded-lg text-xs font-mono font-bold transition-all shadow-md ${
                      isAgentQuarantined
                        ? 'bg-rose-500/20 text-rose-400 border border-rose-500/50 cursor-not-allowed shadow-[0_0_12px_rgba(244,63,94,0.3)]'
                        : 'bg-rose-600 hover:bg-rose-500 text-white shadow-[0_0_15px_rgba(244,63,94,0.4)] cursor-pointer active:scale-95'
                    }`}
                  >
                    <ShieldAlert className="w-4 h-4" />
                    <span>
                      {isAgentQuarantined
                        ? 'AGENT QUARANTINED'
                        : isQuarantining
                        ? 'QUARANTINING...'
                        : 'QUARANTINE AGENT'}
                    </span>
                  </button>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-6">
              {/* Selected Subagent Profile Card */}
              <div className="p-4 rounded-xl bg-[#090d16] border border-[#1f293d] space-y-3">
                <div className="flex items-start justify-between">
                  <div>
                    <span className="text-[10px] font-mono uppercase text-slate-500">
                      Parent: {selectedParentAgent?.name || 'Master Agent'}
                    </span>
                    <h3 className="text-base font-bold text-white font-mono flex items-center gap-2">
                      {selectedSubagent.name}
                    </h3>
                  </div>

                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase border ${
                      isSelectedQuarantined
                        ? 'bg-rose-500/20 text-rose-400 border-rose-500/40'
                        : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                    }`}
                  >
                    {isSelectedQuarantined ? 'QUARANTINED' : 'AUTHORIZED'}
                  </span>
                </div>

                <div className="text-xs font-mono text-slate-400 bg-slate-900/60 p-2.5 rounded border border-slate-800/80 space-y-1">
                  <div className="text-slate-500 text-[10px] uppercase mb-0.5">Role Description</div>
                  <div>{selectedSubagent.role || 'Autonomous executor delegated by Master Agent'}</div>
                  <div className="pt-1 text-[11px] text-slate-400 flex flex-wrap gap-3">
                    <span>session: <span className="text-cyan-300">{subHistory?.subagent?.session_id || selectedSubagent.session_id || 'N/A'}</span></span>
                    {(subHistory?.subagent?.declared_scope || selectedSubagent.declared_scope) && (
                      <span>scope: <span className="text-emerald-300">{subHistory?.subagent?.declared_scope || selectedSubagent.declared_scope}</span></span>
                    )}
                  </div>
                </div>

                {/* Quarantine Actions */}
                <div className="pt-2 flex flex-col gap-2">
                  {/* QUARANTINE AGENT Button */}
                  {selectedParentAgent && (
                    <button
                      onClick={() => handleQuarantineAgent(selectedParentAgent.id)}
                      disabled={quarantinedAgents.has(selectedParentAgent.id) || selectedParentAgent.status === 'QUARANTINED' || isQuarantining}
                      className={`w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-xl text-xs font-mono font-bold transition-all shadow-md ${
                        quarantinedAgents.has(selectedParentAgent.id) || selectedParentAgent.status === 'QUARANTINED'
                          ? 'bg-rose-500/20 text-rose-400 border border-rose-500/50 cursor-not-allowed shadow-[0_0_12px_rgba(244,63,94,0.3)]'
                          : 'bg-rose-600 hover:bg-rose-500 text-white shadow-[0_0_15px_rgba(244,63,94,0.4)] cursor-pointer active:scale-95'
                      }`}
                    >
                      <ShieldAlert className="w-4 h-4" />
                      <span>
                        {quarantinedAgents.has(selectedParentAgent.id) || selectedParentAgent.status === 'QUARANTINED'
                          ? 'AGENT QUARANTINED'
                          : isQuarantining
                          ? 'QUARANTINING...'
                          : 'QUARANTINE AGENT'}
                      </span>
                    </button>
                  )}

                  {/* Subagent Isolation Toggle */}
                  <button
                    onClick={() => toggleQuarantine(selectedSubagent.id)}
                    className={`flex-1 flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg text-xs font-mono font-bold transition-all ${
                      isSelectedQuarantined
                        ? 'bg-emerald-600 hover:bg-emerald-500 text-white shadow-[0_0_15px_rgba(16,185,129,0.3)]'
                        : 'bg-[#f43f5e]/15 hover:bg-[#f43f5e]/25 text-[#f43f5e] border border-[#f43f5e]/30 shadow-[0_0_12px_rgba(244,63,94,0.15)]'
                    }`}
                  >
                    <Lock className="w-3.5 h-3.5" />
                    <span>{isSelectedQuarantined ? 'RELEASE SUBAGENT QUARANTINE' : 'QUARANTINE SUBAGENT'}</span>
                  </button>
                </div>
              </div>

              {/* 1. Granted Permissions Perimeter */}
              <div className="space-y-2.5">
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="text-slate-300 font-bold uppercase tracking-wider flex items-center gap-1.5">
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                    Granted Permissions
                  </span>
                  <span className="text-emerald-400 text-[11px]">
                    {subagentPermissions.length} Tools
                  </span>
                </div>

                <div className="flex flex-wrap gap-2">
                  {subagentPermissions.length === 0 ? (
                    <div className="text-xs font-mono text-slate-500 italic">
                      No tool permissions explicitly defined.
                    </div>
                  ) : (
                    subagentPermissions.map((perm, idx) => (
                      <span
                        key={idx}
                        className="px-2.5 py-1 rounded-lg text-xs font-mono bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 flex items-center gap-1.5"
                      >
                        <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                        {perm}
                      </span>
                    ))
                  )}
                </div>
              </div>

              {/* 2. Recent Actions vs Boundary Comparison */}
              <div className="space-y-3">
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="text-slate-300 font-bold uppercase tracking-wider flex items-center gap-1.5">
                    <Terminal className="w-4 h-4 text-cyan-400" />
                    Recent Actions vs Boundary
                  </span>
                  <span className="text-slate-500 text-[11px]">
                    Policy Check
                  </span>
                </div>

                <div className="space-y-2.5 max-h-[290px] overflow-y-auto pr-1">
                  {subagentActions.length === 0 ? (
                    <div className="py-8 text-center text-slate-500 font-mono text-xs border border-dashed border-[#1f293d] rounded-lg">
                      No live telemetry actions recorded for this subagent yet.
                    </div>
                  ) : (
                    subagentActions.map((act) => (
                      <div
                        key={act.id}
                        className={`p-3 rounded-lg border text-xs font-mono space-y-1.5 transition-all ${
                          !act.is_authorized
                            ? 'bg-rose-950/20 border-[#f43f5e]/60 shadow-[0_0_15px_rgba(244,63,94,0.2)]'
                            : 'bg-[#090d16] border-[#1f293d]'
                        }`}
                      >
                        <div className="flex items-center justify-between">
                          <span
                            className={`font-bold ${
                              !act.is_authorized ? 'text-[#f43f5e]' : 'text-slate-200'
                            }`}
                          >
                            {act.action}
                          </span>

                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase border ${
                              !act.is_authorized
                                ? 'bg-[#f43f5e] text-white border-[#f43f5e] shadow-[0_0_8px_rgba(244,63,94,0.4)] animate-pulse'
                                : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                            }`}
                          >
                            {!act.is_authorized ? 'UNAUTHORIZED' : 'AUTHORIZED'}
                          </span>
                        </div>

                        <div className="text-[11px] text-slate-400 flex items-center justify-between truncate">
                          <span className="text-slate-500 truncate" title={act.target}>
                            target: <span className={!act.is_authorized ? 'text-rose-300 font-bold' : 'text-slate-300'}>{act.target}</span>
                          </span>
                          <span className="text-slate-500 shrink-0 text-[10px] ml-2">
                            {act.timestamp}
                          </span>
                        </div>

                        {!act.is_authorized && (
                          <div className="pt-1 flex items-center gap-1.5 text-[10px] text-[#f43f5e] font-bold">
                            <AlertTriangle className="w-3 h-3 shrink-0" />
                            <span>VIOLATION: Tool action executed outside granted perimeter!</span>
                          </div>
                        )}
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* 3. Sub-Agent Alert & Ledger History */}
              <div className="space-y-3 pt-2 border-t border-[#1f293d]">
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="text-slate-300 font-bold uppercase tracking-wider flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4 text-rose-400" />
                    Sub-Agent Alerts & Ledger
                  </span>
                  <span className="text-slate-500 text-[11px]">
                    {subHistoryLoading ? 'Loading...' : `${(subHistory?.alerts || []).length} Alerts · ${(subHistory?.ledger_events || []).length} Ledger · ${(subHistory?.output_events || []).length} Outputs`}
                  </span>
                </div>

                {(subHistory?.alerts || []).length === 0 && (subHistory?.ledger_events || []).length === 0 && (subHistory?.output_events || []).length === 0 ? (
                  <div className="py-4 text-center text-slate-500 font-mono text-xs border border-dashed border-[#1f293d] rounded-lg">
                    No sub-agent alerts or ledger history recorded yet.
                  </div>
                ) : (
                  <div className="space-y-2 max-h-[260px] overflow-y-auto pr-1 text-xs font-mono">
                    {(subHistory?.alerts || []).map((al) => (
                      <div key={`sub_al_${al.id}`} className="p-2.5 rounded-lg bg-rose-950/20 border border-rose-500/40 space-y-1">
                        <div className="flex items-center justify-between">
                          <span className="font-bold text-rose-300">{al.alert_type}</span>
                          <span className="text-[10px] text-slate-400">{al.created_at}</span>
                        </div>
                        <div className="text-[11px] text-slate-300">{al.message}</div>
                      </div>
                    ))}
                    {(subHistory?.ledger_events || []).map((le) => (
                      <div key={`sub_le_${le.id}`} className="p-2.5 rounded-lg bg-[#090d16] border border-cyan-500/30 space-y-1">
                        <div className="flex items-center justify-between">
                          <span className="font-bold text-cyan-300">LEDGER: {le.sensor} → {le.event}</span>
                          <span className="text-[10px] text-slate-400">{le.ts}</span>
                        </div>
                        <div className="text-[11px] text-slate-400 truncate">{JSON.stringify(le.meta || {})}</div>
                      </div>
                    ))}
                    {(subHistory?.output_events || []).map((oe) => (
                      <div key={`sub_oe_${oe.id}`} className="p-2.5 rounded-lg bg-[#090d16] border border-amber-500/30 space-y-1">
                        <div className="flex items-center justify-between">
                          <span className="font-bold text-amber-300">OUTPUT ({oe.verdict}, score={oe.score})</span>
                          <span className="text-[10px] text-slate-400">{oe.ts}</span>
                        </div>
                        <div className="text-[11px] text-slate-400 truncate">{oe.preview}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
