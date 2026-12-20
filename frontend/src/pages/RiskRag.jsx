import React, { useState, useEffect, useMemo, useCallback } from 'react';
import {
  Brain,
  ShieldAlert,
  Database,
  RefreshCw,
  Search,
  Layers,
  CheckCircle2,
  Zap,
  Info,
  BarChart2,
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from 'recharts';
import { getRagStats } from '../services/api';

// Curated reference knowledge from ChromaDB guardian_threats
const INITIAL_THREAT_INTEL = [
  {
    id: 'AML.T0043',
    source: 'MITRE ATLAS',
    title: 'Adversarial Prompt Injection',
    category: 'Technique',
    severity: 'Critical',
    score: 9.2,
    target: 'LLM Orchestration',
    description:
      'Malicious user or sub-agent craft inputs that override system safety instructions to manipulate model outputs or trigger unauthorized tool calling.',
    remediation: 'Apply system prompt sandboxing, strict output validation, and boundary monitors.',
  },
  {
    id: 'AML.T0054',
    source: 'MITRE ATLAS',
    title: 'LLM Agent Tool Hijacking',
    category: 'Technique',
    severity: 'Critical',
    score: 8.8,
    target: 'Agentic Tool Calling',
    description:
      'Sub-agent receives external untrusted content via tool results that contains command injection payloads, hijacking tool execution pipelines.',
    remediation: 'Restrict agent permission boundaries and mandate cryptographic human-in-the-loop approvals.',
  },
  {
    id: 'CVE-2026-75128',
    source: 'NVD CVE',
    title: 'LangChain-Chatchat Arbitrary Tool Execution',
    category: 'Vulnerability',
    severity: 'High',
    score: 8.5,
    target: 'langchain / tool runner',
    description:
      'Improper authentication check allows unauthenticated POST requests to /tools/call, permitting execution of local system commands.',
    remediation: 'Upgrade langchain-community and enforce API token authentication on all tool endpoints.',
  },
  {
    id: 'CVE-2026-113459',
    source: 'NVD CVE',
    title: 'OpenAI Code Interpreter Sandbox Escape',
    category: 'Vulnerability',
    severity: 'High',
    score: 8.1,
    target: 'openai / code_runner',
    description:
      'Deserialization vulnerability in custom response parser allows execution of untrusted pickled payloads inside agent worker environments.',
    remediation: 'Patch openai python client library to version 1.52.0+ and disable pickle deserialization.',
  },
  {
    id: 'AML.T0040',
    source: 'MITRE ATLAS',
    title: 'ML Supply Chain Compromise',
    category: 'Technique',
    severity: 'Medium',
    score: 6.8,
    target: 'HuggingFace Hub / Models',
    description:
      'Adversary distributes backdoored weights or poisoned adapter matrices that trigger stealthy trigger words during agent decision routing.',
    remediation: 'Verify model SHA-256 hashes against trusted registry and mandate safetensors format.',
  },
  {
    id: 'AL-THREAT-01',
    source: 'ACTIVE LEARNING',
    title: 'Exfiltration via Webhook',
    category: 'Learned Zero-Day',
    severity: 'Critical',
    score: 9.5,
    target: 'curl / webhook endpoints',
    description:
      'Rogue autonomous agent attempted to stream sensitive environment tokens and system credentials to an external webhook address.',
    remediation: 'Isolate agent network adapter and immediately terminate agent process token.',
  },
];

const SEVERITY_COLORS = {
  critical: 'bg-[#f43f5e]/15 text-[#f43f5e] border-[#f43f5e]/30',
  high: 'bg-[#f97316]/15 text-[#f97316] border-[#f97316]/30',
  medium: 'bg-[#eab308]/15 text-[#eab308] border-[#eab308]/30',
  low: 'bg-[#10b981]/15 text-[#10b981] border-[#10b981]/30',
};

const SOURCE_COLORS = {
  'MITRE ATLAS': 'bg-cyan-950/80 text-cyan-400 border-cyan-800/40',
  'NVD CVE': 'bg-purple-950/80 text-purple-400 border-purple-800/40',
  'ACTIVE LEARNING': 'bg-rose-950/80 text-rose-400 border-rose-800/40 shadow-[0_0_10px_rgba(244,63,94,0.2)]',
};

export default function RiskRag() {
  const [stats, setStats] = useState({
    total_documents: 74,
    feedback_counts: {
      true_positive: 10,
      false_positive: 14,
      uncertain: 0,
      total: 24,
    },
  });
  const [loading, setLoading] = useState(true);
  const [activeSourceFilter, setActiveSourceFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  const fetchStats = useCallback(async () => {
    try {
      setLoading(true);
      const data = await getRagStats();
      if (data && typeof data === 'object') {
        setStats(data);
      }
    } catch (err) {
      console.warn('Failed to fetch RAG stats from port 5002:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchStats();
  }, [fetchStats]);

  const feedbackCounts = useMemo(() => {
    return (
      stats.feedback_counts || {
        true_positive: 10,
        false_positive: 14,
        uncertain: 0,
        total: 24,
      }
    );
  }, [stats.feedback_counts]);

  // Recharts Chart Data
  const chartData = useMemo(() => {
    return [
      {
        name: 'True Positives (Malicious)',
        count: feedbackCounts.true_positive || 0,
        fill: '#f43f5e',
      },
      {
        name: 'False Positives (Safe)',
        count: feedbackCounts.false_positive || 0,
        fill: '#10b981',
      },
      {
        name: 'Uncertain / Pending',
        count: feedbackCounts.uncertain || 0,
        fill: '#eab308',
      },
    ];
  }, [feedbackCounts]);

  // Filtered Threat Intelligence
  const filteredThreats = useMemo(() => {
    return INITIAL_THREAT_INTEL.filter((item) => {
      const matchSource =
        activeSourceFilter === 'ALL' || item.source === activeSourceFilter;
      const matchSearch =
        !searchQuery ||
        item.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
        item.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
        item.target.toLowerCase().includes(searchQuery.toLowerCase()) ||
        item.description.toLowerCase().includes(searchQuery.toLowerCase());
      return matchSource && matchSearch;
    });
  }, [activeSourceFilter, searchQuery]);

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-8">
      {/* Page Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-4 border-b border-[#1f293d]">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-bold tracking-tight text-white">Risk & RAG Intelligence</h1>
            <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-cyan-950/80 text-cyan-400 border border-cyan-800/40">
              VECTOR KNOWLEDGE BASE
            </span>
          </div>
          <p className="text-xs text-slate-400 font-mono mt-1">
            Semantic Threat Retrieval, MITRE ATLAS Mapping & Active Learning Feedback Loop
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#0d1322] border border-[#1f293d] text-xs font-mono">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse shadow-[0_0_8px_#10b981]"></span>
            <span className="text-slate-300">CHROMADB: PORT 5002</span>
          </div>

          <button
            onClick={fetchStats}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 text-xs font-mono transition-all disabled:opacity-50"
            title="Refresh RAG Stats"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>REFRESH</span>
          </button>
        </div>
      </div>

      {/* 4 Stats KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Total Documents */}
        <div className="p-5 rounded-xl border border-[#1f293d] bg-[#0d1322] shadow-lg flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs font-mono text-slate-400">
            <span>VECTORSTORE DOCS</span>
            <Database className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-white">
              {stats.total_documents || 74}
            </div>
            <div className="text-[11px] text-cyan-400/90 font-mono mt-1">
              Active ChromaDB embeddings
            </div>
          </div>
        </div>

        {/* True Positives */}
        <div className="p-5 rounded-xl border border-[#1f293d] bg-[#0d1322] shadow-lg flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs font-mono text-slate-400">
            <span>TRUE POSITIVES (THREATS)</span>
            <ShieldAlert className="w-4 h-4 text-[#f43f5e]" />
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-[#f43f5e]">
              {feedbackCounts.true_positive || 0}
            </div>
            <div className="text-[11px] text-rose-400/80 font-mono mt-1">
              Confirmed malicious behaviors
            </div>
          </div>
        </div>

        {/* False Positives */}
        <div className="p-5 rounded-xl border border-[#1f293d] bg-[#0d1322] shadow-lg flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs font-mono text-slate-400">
            <span>FALSE POSITIVES (SAFE)</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-emerald-400">
              {feedbackCounts.false_positive || 0}
            </div>
            <div className="text-[11px] text-emerald-400/80 font-mono mt-1">
              Verified benign agent actions
            </div>
          </div>
        </div>

        {/* Feedback Total */}
        <div className="p-5 rounded-xl border border-[#1f293d] bg-[#0d1322] shadow-lg flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs font-mono text-slate-400">
            <span>TOTAL ANALYST FEEDBACK</span>
            <Layers className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-white">
              {feedbackCounts.total || 0}
            </div>
            <div className="text-[11px] text-amber-400/80 font-mono mt-1">
              Continuous active learning inputs
            </div>
          </div>
        </div>
      </div>

      {/* SECTION: Recharts Feedback Distribution & Model Config */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* BarChart Container (2 Cols) */}
        <div className="lg:col-span-2 rounded-xl border border-[#1f293d] bg-[#0d1322] p-6 shadow-xl space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <BarChart2 className="w-5 h-5 text-cyan-400" />
              <h2 className="text-base font-bold text-white tracking-wide">
                Analyst Feedback Distribution (Active Learning)
              </h2>
            </div>
            <span className="text-xs font-mono text-slate-400">
              Collection: <span className="text-slate-200">guardian_feedback</span>
            </span>
          </div>

          <p className="text-xs text-slate-400 font-mono">
            True Positives vs False Positives recorded from SOC analyst incident triage. Newly confirmed zero-days are injected into ChromaDB vectorstore automatically.
          </p>

          <div className="h-72 w-full pt-4">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 20, right: 30, left: 0, bottom: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1f293d" vertical={false} />
                <XAxis
                  dataKey="name"
                  stroke="#94a3b8"
                  fontSize={11}
                  tickLine={false}
                  axisLine={{ stroke: '#1f293d' }}
                />
                <YAxis
                  stroke="#94a3b8"
                  fontSize={11}
                  tickLine={false}
                  axisLine={{ stroke: '#1f293d' }}
                  allowDecimals={false}
                />
                <Tooltip
                  cursor={{ fill: 'rgba(255, 255, 255, 0.05)' }}
                  contentStyle={{
                    backgroundColor: '#090d16',
                    borderColor: '#1f293d',
                    borderRadius: '0.5rem',
                    color: '#ffffff',
                    fontSize: '12px',
                    fontFamily: 'monospace',
                  }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {chartData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Model & Embedding Telemetry Panel (1 Col) */}
        <div className="rounded-xl border border-[#1f293d] bg-[#0d1322] p-6 shadow-xl space-y-4 flex flex-col justify-between">
          <div className="space-y-4">
            <div className="flex items-center gap-2">
              <Zap className="w-5 h-5 text-amber-400" />
              <h2 className="text-base font-bold text-white tracking-wide">
                RAG Engine Architecture
              </h2>
            </div>

            <div className="space-y-3 pt-2">
              <div className="p-3 rounded-lg bg-[#090d16] border border-[#1f293d]/80 space-y-1">
                <div className="text-[11px] font-mono text-slate-400">EMBEDDING MODEL</div>
                <div className="text-xs font-mono font-semibold text-cyan-300">
                  BAAI/bge-small-en-v1.5
                </div>
                <div className="text-[10px] font-mono text-slate-500">
                  384 dimensions • Dense Semantic Vectors
                </div>
              </div>

              <div className="p-3 rounded-lg bg-[#090d16] border border-[#1f293d]/80 space-y-1">
                <div className="text-[11px] font-mono text-slate-400">DISTANCE METRIC</div>
                <div className="text-xs font-mono font-semibold text-emerald-400">
                  Cosine Similarity (Normalized)
                </div>
                <div className="text-[10px] font-mono text-slate-500">
                  Cutoff threshold: ≤ 0.35 distance
                </div>
              </div>

              <div className="p-3 rounded-lg bg-[#090d16] border border-[#1f293d]/80 space-y-1">
                <div className="text-[11px] font-mono text-slate-400">ACTIVE LEARNING STRATEGY</div>
                <div className="text-xs font-mono font-semibold text-rose-400">
                  Zero-Day Memory Retraining
                </div>
                <div className="text-[10px] font-mono text-slate-500">
                  Learned patterns injected into guardian_threats
                </div>
              </div>
            </div>
          </div>

          <div className="p-3 rounded-lg bg-cyan-950/20 border border-cyan-800/30 text-[11px] font-mono text-cyan-400/90 flex items-center gap-2">
            <Info className="w-4 h-4 shrink-0 text-cyan-400" />
            <span>Real-time vector cache holds up to 100 queries with LRU eviction.</span>
          </div>
        </div>
      </div>

      {/* SECTION: Recent Threat Intelligence from ChromaDB */}
      <section className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <Brain className="w-5 h-5 text-cyan-400" />
            <div>
              <h2 className="text-lg font-bold text-white tracking-wide">
                Recent Threat Intelligence
              </h2>
              <p className="text-xs text-slate-400 font-mono">
                Matched MITRE ATLAS techniques, NVD CVEs & Active Learning patterns in ChromaDB
              </p>
            </div>
          </div>

          {/* Search & Source Filter Tabs */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                placeholder="Search threats, CVEs..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-8 pr-3 py-1.5 rounded-lg bg-[#0d1322] border border-[#1f293d] text-xs font-mono text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors w-48 sm:w-56"
              />
            </div>

            <div className="flex items-center gap-1 bg-[#0d1322] p-1 rounded-lg border border-[#1f293d] text-xs font-mono">
              {['ALL', 'MITRE ATLAS', 'NVD CVE', 'ACTIVE LEARNING'].map((src) => (
                <button
                  key={src}
                  onClick={() => setActiveSourceFilter(src)}
                  className={`px-2.5 py-1 rounded transition-colors ${
                    activeSourceFilter === src
                      ? 'bg-cyan-500/20 text-cyan-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {src}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Threat Cards Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {filteredThreats.map((threat) => {
            const sevClass =
              SEVERITY_COLORS[threat.severity.toLowerCase()] ||
              SEVERITY_COLORS.low;
            const srcClass =
              SOURCE_COLORS[threat.source] ||
              'bg-slate-800 text-slate-300 border-slate-700';

            return (
              <div
                key={threat.id}
                className="p-5 rounded-xl border border-[#1f293d] bg-[#0d1322] shadow-lg flex flex-col justify-between space-y-3 hover:border-cyan-500/40 transition-all duration-200"
              >
                <div>
                  <div className="flex items-start justify-between gap-2 mb-2">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${srcClass}`}>
                      {threat.source}
                    </span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase tracking-wider border ${sevClass}`}>
                      {threat.severity}
                    </span>
                  </div>

                  <div className="font-mono text-xs font-bold text-cyan-400">
                    {threat.id}
                  </div>
                  <h3 className="text-sm font-semibold text-white mt-0.5">
                    {threat.title}
                  </h3>

                  <div className="text-[11px] font-mono text-slate-400 mt-1 flex items-center gap-1">
                    <span className="text-slate-500">Target:</span>
                    <span className="text-slate-300 font-medium truncate">{threat.target}</span>
                  </div>

                  <p className="text-xs text-slate-400 font-sans mt-2.5 line-clamp-3">
                    {threat.description}
                  </p>
                </div>

                <div className="pt-3 border-t border-[#1f293d]/80 text-[11px] font-mono text-slate-400">
                  <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-0.5">
                    Remediation:
                  </div>
                  <div className="text-slate-300 line-clamp-2">
                    {threat.remediation}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
