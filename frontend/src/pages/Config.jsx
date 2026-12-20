import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  Radio,
  RefreshCw,
  Shield,
  Database,
  Server,
  Activity,
  CheckCircle2,
  AlertTriangle,
  Clock,
  Layers,
} from 'lucide-react';
import { getSyncStatus, triggerThreatSync } from '../services/api';

export default function Config() {
  const [syncData, setSyncData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [isSyncing, setIsSyncing] = useState(false);
  const [syncResult, setSyncResult] = useState(null);
  const [error, setError] = useState(null);
  const [currentTime, setCurrentTime] = useState(() => Date.now());

  // Fetch sync status
  const fetchStatus = useCallback(async (silent = false) => {
    try {
      if (!silent) setLoading(true);
      setError(null);
      const data = await getSyncStatus();
      setSyncData(data);
      setCurrentTime(Date.now());
    } catch (err) {
      console.warn('Failed to fetch threat sync status:', err);
      // Fallback state if RAG server is offline or not yet initialized
      setSyncData((prev) => prev || { last_sync: null, new_threats_added: 0, status: 'offline' });
      setCurrentTime(Date.now());
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchStatus(false);
    const intervalId = setInterval(() => {
      fetchStatus(true);
    }, 10000);
    return () => clearInterval(intervalId);
  }, [fetchStatus]);

  // Compute status: ACTIVE (< 24h) vs STALE (older or uninitialized)
  const radarStatus = useMemo(() => {
    const rawTimestamp = syncData?.last_sync || syncData?.sync_time;
    if (!rawTimestamp) {
      return {
        label: 'STALE',
        isActive: false,
        badgeClass: 'bg-[#f43f5e]/15 text-[#f43f5e] border-[#f43f5e]/30 shadow-[0_0_12px_rgba(244,63,94,0.15)]',
        dotClass: 'bg-[#f43f5e] shadow-[0_0_8px_#f43f5e]',
        description: 'No threat synchronization recorded yet.',
      };
    }

    const isoStr = rawTimestamp.endsWith('Z') || rawTimestamp.includes('+') ? rawTimestamp : `${rawTimestamp}Z`;
    const parsedDate = new Date(isoStr);
    const dateObj = isNaN(parsedDate.getTime()) ? new Date(rawTimestamp) : parsedDate;

    if (isNaN(dateObj.getTime())) {
      return {
        label: 'STALE',
        isActive: false,
        badgeClass: 'bg-[#f43f5e]/15 text-[#f43f5e] border-[#f43f5e]/30 shadow-[0_0_12px_rgba(244,63,94,0.15)]',
        dotClass: 'bg-[#f43f5e] shadow-[0_0_8px_#f43f5e]',
        description: 'Invalid synchronization timestamp recorded.',
      };
    }

    const diffMs = currentTime - dateObj.getTime();
    const diffHours = diffMs / (1000 * 60 * 60);

    // Active if synced within the last 24 hours
    if (diffHours >= 0 && diffHours < 24) {
      return {
        label: 'ACTIVE',
        isActive: true,
        badgeClass: 'bg-[#10b981]/15 text-[#10b981] border-[#10b981]/30 shadow-[0_0_12px_rgba(16,185,129,0.15)]',
        dotClass: 'bg-[#10b981] shadow-[0_0_8px_#10b981] animate-pulse',
        description: 'Radar vectorstore intelligence is current (synced < 24h ago).',
      };
    }

    return {
      label: 'STALE',
      isActive: false,
      badgeClass: 'bg-[#f43f5e]/15 text-[#f43f5e] border-[#f43f5e]/30 shadow-[0_0_12px_rgba(244,63,94,0.15)]',
      dotClass: 'bg-[#f43f5e] shadow-[0_0_8px_#f43f5e]',
      description: 'Threat database is out of date (> 24 hours since last sync).',
    };
  }, [syncData, currentTime]);

  const rawTimestamp = syncData?.last_sync || syncData?.sync_time;

  const formattedTimestamp = useMemo(() => {
    if (!rawTimestamp) return 'Never Synced';
    try {
      const isoStr = rawTimestamp.endsWith('Z') || rawTimestamp.includes('+') ? rawTimestamp : `${rawTimestamp}Z`;
      const date = new Date(isoStr);
      const validDate = isNaN(date.getTime()) ? new Date(rawTimestamp) : date;
      if (isNaN(validDate.getTime())) return String(rawTimestamp);

      return validDate.toLocaleString('en-US', {
        year: 'numeric',
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        timeZoneName: 'short',
      });
    } catch {
      return String(rawTimestamp);
    }
  }, [rawTimestamp]);

  const relativeTime = useMemo(() => {
    if (!rawTimestamp) return '';
    try {
      const isoStr = rawTimestamp.endsWith('Z') || rawTimestamp.includes('+') ? rawTimestamp : `${rawTimestamp}Z`;
      const date = new Date(isoStr);
      const validDate = isNaN(date.getTime()) ? new Date(rawTimestamp) : date;
      if (isNaN(validDate.getTime())) return '';

      const diffMs = currentTime - validDate.getTime();
      if (diffMs < 0) return 'Just now';
      const diffMins = Math.floor(diffMs / (1000 * 60));
      if (diffMins < 1) return 'Just now';
      if (diffMins < 60) return `${diffMins} min ago`;
      const diffHours = Math.floor(diffMins / 60);
      if (diffHours < 24) return `${diffHours} hour${diffHours > 1 ? 's' : ''} ago`;
      const diffDays = Math.floor(diffHours / 24);
      return `${diffDays} day${diffDays > 1 ? 's' : ''} ago`;
    } catch {
      return '';
    }
  }, [rawTimestamp, currentTime]);

  // Handle "Force Sync Now"
  const handleForceSync = async () => {
    try {
      setIsSyncing(true);
      setError(null);
      setSyncResult(null);

      const result = await triggerThreatSync();
      const count = result?.new_threats_added ?? 0;
      setSyncResult({
        success: true,
        message: `Threat Radar sync completed! Successfully processed NVD feed and stored ${count} new AI/ML CVE record${count === 1 ? '' : 's'} into ChromaDB.`,
        added: count,
      });

      // Refresh status from RAG backend
      await fetchStatus(false);
    } catch (err) {
      console.error('Threat Radar force sync failed:', err);
      const errMsg =
        err.response?.data?.message ||
        err.message ||
        'Failed to connect to RAG API on port 5002. Please ensure the Guardian RAG service is running.';
      setError(errMsg);
    } finally {
      setIsSyncing(false);
    }
  };

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-8">
      {/* Page Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-4 border-b border-[#1f293d]">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-bold tracking-tight text-white">System Configuration</h1>
            <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-cyan-950/80 text-cyan-400 border border-cyan-800/40">
              SETTINGS & RADAR
            </span>
          </div>
          <p className="text-xs text-slate-400 font-mono mt-1">
            Guardian Agent Governance & Security Center • Threat Ingestion, Vector Store & Service Controls
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#0d1322] border border-[#1f293d] text-xs font-mono">
            <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse shadow-[0_0_8px_#06b6d4]"></span>
            <span className="text-slate-300">RAG ENGINE: PORT 5002</span>
          </div>

          <button
            onClick={() => fetchStatus(false)}
            disabled={loading || isSyncing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 text-xs font-mono transition-all disabled:opacity-50"
            title="Refresh Status"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>REFRESH</span>
          </button>
        </div>
      </div>

      {/* SECTION: Automated Threat Radar */}
      <section className="space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 shadow-[0_0_15px_rgba(6,182,212,0.15)]">
              <Radio className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <h2 className="text-lg font-bold text-white tracking-wide">Automated Threat Radar</h2>
              <p className="text-xs text-slate-400 font-mono">
                Continuous NIST NVD API 2.0 Ingestion & ChromaDB Semantic Vectorstore Synchronization
              </p>
            </div>
          </div>

          {/* Radar Status Badge */}
          <div className="flex items-center gap-2">
            <span
              className={`inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-mono font-bold tracking-wider border ${radarStatus.badgeClass}`}
            >
              <span className={`w-2 h-2 rounded-full ${radarStatus.dotClass}`}></span>
              {radarStatus.label}
            </span>
          </div>
        </div>

        {/* Sync Success Feedback Banner */}
        {syncResult && (
          <div className="p-4 rounded-xl border border-emerald-500/40 bg-emerald-950/20 text-emerald-300 text-xs font-mono flex items-start gap-3 shadow-[0_0_20px_rgba(16,185,129,0.15)] animate-in fade-in duration-200">
            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <div className="font-semibold text-emerald-200 uppercase tracking-wider">Sync Successful</div>
              <div>{syncResult.message}</div>
            </div>
          </div>
        )}

        {/* Sync Error Feedback Banner */}
        {error && (
          <div className="p-4 rounded-xl border border-[#f43f5e]/40 bg-[#f43f5e]/10 text-rose-300 text-xs font-mono flex items-start gap-3 shadow-[0_0_20px_rgba(244,63,94,0.15)] animate-in fade-in duration-200">
            <AlertTriangle className="w-5 h-5 text-[#f43f5e] shrink-0 mt-0.5" />
            <div className="space-y-1">
              <div className="font-semibold text-rose-200 uppercase tracking-wider">Synchronization Error</div>
              <div>{error}</div>
            </div>
          </div>
        )}

        {/* Main Threat Radar Card */}
        <div className="rounded-xl border border-[#1f293d] bg-[#0d1322] p-6 shadow-xl relative overflow-hidden">
          {/* Subtle Cyber Grid Glow */}
          <div className="absolute top-0 right-0 w-96 h-96 bg-cyan-500/5 rounded-full blur-3xl pointer-events-none -mr-20 -mt-20"></div>

          {/* Metric Grid: 4 Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
            {/* 1. Radar Status */}
            <div className="p-4 rounded-lg bg-[#090d16] border border-[#1f293d]/80 flex flex-col justify-between">
              <div className="flex items-center justify-between text-xs font-mono text-slate-400 mb-2">
                <span>RADAR STATUS</span>
                <Activity className="w-4 h-4 text-cyan-400" />
              </div>
              <div className="flex items-center gap-2 mt-1">
                <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded text-xs font-mono font-bold tracking-wider border ${radarStatus.badgeClass}`}>
                  <span className={`w-1.5 h-1.5 rounded-full ${radarStatus.dotClass}`}></span>
                  {radarStatus.label}
                </span>
              </div>
              <div className="text-[11px] text-slate-500 font-mono mt-2 truncate">
                {radarStatus.description}
              </div>
            </div>

            {/* 2. Last Sync */}
            <div className="p-4 rounded-lg bg-[#090d16] border border-[#1f293d]/80 flex flex-col justify-between">
              <div className="flex items-center justify-between text-xs font-mono text-slate-400 mb-2">
                <span>LAST SYNC</span>
                <Clock className="w-4 h-4 text-blue-400" />
              </div>
              <div className="text-sm font-bold font-mono text-white mt-1 truncate" title={formattedTimestamp}>
                {formattedTimestamp}
              </div>
              <div className="text-[11px] font-mono text-slate-400 mt-2 flex items-center gap-1">
                {relativeTime ? (
                  <span className="text-cyan-400 font-semibold">{relativeTime}</span>
                ) : (
                  <span className="text-slate-500">Awaiting initial run</span>
                )}
              </div>
            </div>

            {/* 3. Threats Added */}
            <div className="p-4 rounded-lg bg-[#090d16] border border-[#1f293d]/80 flex flex-col justify-between">
              <div className="flex items-center justify-between text-xs font-mono text-slate-400 mb-2">
                <span>NEW THREATS ADDED</span>
                <Database className="w-4 h-4 text-emerald-400" />
              </div>
              <div className="text-xl font-bold font-mono text-emerald-400 mt-1">
                +{syncData?.new_threats_added ?? 0}
              </div>
              <div className="text-[11px] text-slate-500 font-mono mt-2">
                CVE records in last sync batch
              </div>
            </div>

            {/* 4. Automated Interval */}
            <div className="p-4 rounded-lg bg-[#090d16] border border-[#1f293d]/80 flex flex-col justify-between">
              <div className="flex items-center justify-between text-xs font-mono text-slate-400 mb-2">
                <span>CADENCE</span>
                <RefreshCw className="w-4 h-4 text-amber-400" />
              </div>
              <div className="text-sm font-bold font-mono text-white mt-1">
                Every 12 Hours
              </div>
              <div className="text-[11px] text-amber-400/90 font-mono mt-2">
                Automated daemon loop (43,200s)
              </div>
            </div>
          </div>

          {/* Sync Trigger Action Row */}
          <div className="pt-5 border-t border-[#1f293d]/80 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="text-xs font-mono text-slate-300 font-semibold flex items-center gap-2">
                <span>Manual Threat Vector Ingestion</span>
                <span className="text-[10px] text-cyan-400/80 bg-cyan-950/60 px-2 py-0.5 rounded border border-cyan-800/40 font-mono">
                  API: /api/v1/rag/sync
                </span>
              </div>
              <p className="text-xs text-slate-500 font-mono">
                Immediately trigger an on-demand incremental sync with NIST NVD and embed new CVE vectors.
              </p>
            </div>

            <button
              onClick={handleForceSync}
              disabled={isSyncing}
              className={`px-5 py-2.5 rounded-lg font-mono text-xs font-bold uppercase tracking-wider flex items-center justify-center gap-2.5 transition-all select-none shrink-0 ${
                isSyncing
                  ? 'bg-cyan-950/80 border border-cyan-800/60 text-cyan-400 cursor-wait shadow-[0_0_15px_rgba(6,182,212,0.2)]'
                  : 'bg-cyan-600 hover:bg-cyan-500 text-white border border-cyan-400/40 shadow-[0_0_20px_rgba(6,182,212,0.25)] hover:shadow-[0_0_25px_rgba(6,182,212,0.45)] active:scale-[0.98]'
              }`}
            >
              <RefreshCw className={`w-4 h-4 ${isSyncing ? 'animate-spin text-cyan-300' : 'text-white'}`} />
              <span>{isSyncing ? 'Synchronizing CVEs...' : 'Force Sync Now'}</span>
            </button>
          </div>
        </div>

        {/* Threat Radar Pipeline Specifications Details */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
          <div className="p-4 rounded-xl border border-[#1f293d] bg-[#0d1322]/60">
            <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-semibold mb-2">
              <Server className="w-4 h-4" />
              <span>Upstream Threat Source</span>
            </div>
            <div className="text-xs font-mono text-slate-300">
              NIST NVD API 2.0
            </div>
            <div className="text-[11px] text-slate-500 font-mono mt-1">
              Incremental CVE filtering via pubStartDate and pubEndDate.
            </div>
          </div>

          <div className="p-4 rounded-xl border border-[#1f293d] bg-[#0d1322]/60">
            <div className="flex items-center gap-2 text-xs font-mono text-emerald-400 font-semibold mb-2">
              <Database className="w-4 h-4" />
              <span>Vector Collection</span>
            </div>
            <div className="text-xs font-mono text-slate-300">
              ChromaDB : guardian_threats
            </div>
            <div className="text-[11px] text-slate-500 font-mono mt-1">
              Embedded with BAAI/bge-small-en-v1.5 for semantic matching.
            </div>
          </div>

          <div className="p-4 rounded-xl border border-[#1f293d] bg-[#0d1322]/60">
            <div className="flex items-center gap-2 text-xs font-mono text-amber-400 font-semibold mb-2">
              <Layers className="w-4 h-4" />
              <span>Monitored AI Packages</span>
            </div>
            <div className="text-xs font-mono text-slate-300 truncate" title="langchain, openai, transformers, torch, llama-index, chromadb, vllm">
              langchain, openai, transformers, torch, llama...
            </div>
            <div className="text-[11px] text-slate-500 font-mono mt-1">
              Zero-day and supply chain threat discovery for autonomous agents.
            </div>
          </div>
        </div>
      </section>

      {/* SECTION: Connected SOC Services & Port Topology */}
      <section className="space-y-4 pt-4 border-t border-[#1f293d]">
        <div className="flex items-center gap-2">
          <div className="p-2 rounded-lg bg-blue-500/10 border border-blue-500/30 text-blue-400">
            <Server className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white tracking-wide">SOC Service Endpoints</h2>
            <p className="text-xs text-slate-400 font-mono">
              Live Topology & Inter-Service Communications Architecture
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="p-4 rounded-xl border border-[#1f293d] bg-[#0d1322] space-y-2">
            <div className="flex items-center justify-between text-xs font-mono text-slate-400">
              <span>EXTENSION PROXY</span>
              <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300 border border-slate-700">
                :5000
              </span>
            </div>
            <div className="text-xs font-mono text-slate-200">http://localhost:5000</div>
            <div className="text-[11px] font-mono text-emerald-400 flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> Intercepting Agent Traffic
            </div>
          </div>

          <div className="p-4 rounded-xl border border-[#1f293d] bg-[#0d1322] space-y-2">
            <div className="flex items-center justify-between text-xs font-mono text-slate-400">
              <span>WEBSOCKET RELAY</span>
              <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300 border border-slate-700">
                :5001
              </span>
            </div>
            <div className="text-xs font-mono text-slate-200">ws://localhost:5001</div>
            <div className="text-[11px] font-mono text-emerald-400 flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> Real-Time Action Broadcasts
            </div>
          </div>

          <div className="p-4 rounded-xl border border-[#1f293d] bg-[#0d1322] space-y-2">
            <div className="flex items-center justify-between text-xs font-mono text-slate-400">
              <span>THREAT RADAR & RAG</span>
              <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300 border border-slate-700">
                :5002
              </span>
            </div>
            <div className="text-xs font-mono text-slate-200">http://localhost:5002</div>
            <div className="text-[11px] font-mono text-cyan-400 flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-cyan-400"></span> Threat Retrieval & Sync
            </div>
          </div>

          <div className="p-4 rounded-xl border border-[#1f293d] bg-[#0d1322] space-y-2">
            <div className="flex items-center justify-between text-xs font-mono text-slate-400">
              <span>DASHBOARD BACKEND</span>
              <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300 border border-slate-700">
                :5003
              </span>
            </div>
            <div className="text-xs font-mono text-slate-200">http://localhost:5003</div>
            <div className="text-[11px] font-mono text-emerald-400 flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> REST API & Alert Governance
            </div>
          </div>
        </div>
      </section>

      {/* SECTION: Autonomous AI Governance Policies */}
      <section className="space-y-4 pt-4 border-t border-[#1f293d]">
        <div className="flex items-center gap-2">
          <div className="p-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white tracking-wide">Governance Policies & Thresholds</h2>
            <p className="text-xs text-slate-400 font-mono">
              Active Security Guardrails & Automated Quarantine Rules
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="p-4 rounded-xl border border-[#1f293d] bg-[#0d1322] space-y-2">
            <div className="text-xs font-mono text-slate-400">CRITICAL RISK THRESHOLD</div>
            <div className="text-lg font-bold font-mono text-rose-400">Score ≥ 80</div>
            <div className="text-[11px] text-slate-500 font-mono">
              Triggers instant sub-agent termination and analyst alert escalation.
            </div>
          </div>

          <div className="p-4 rounded-xl border border-[#1f293d] bg-[#0d1322] space-y-2">
            <div className="text-xs font-mono text-slate-400">RAG SIMILARITY CUTOFF</div>
            <div className="text-lg font-bold font-mono text-cyan-400">Distance ≤ 0.35</div>
            <div className="text-[11px] text-slate-500 font-mono">
              Cosine threshold for flagging matching historical exploit patterns.
            </div>
          </div>

          <div className="p-4 rounded-xl border border-[#1f293d] bg-[#0d1322] space-y-2">
            <div className="text-xs font-mono text-slate-400">AUDIT LOG IMMUTABILITY</div>
            <div className="text-lg font-bold font-mono text-emerald-400">Active (SQLite WAL)</div>
            <div className="text-[11px] text-slate-500 font-mono">
              All agent and sub-agent events hashed and stored permanently.
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
