import React, { useEffect, useMemo, useState } from 'react';
import {
  Eye,
  Camera,
  MessageSquareWarning,
  ShieldCheck,
  ShieldAlert,
  RefreshCw,
  HelpCircle,
  Link2,
  UserCheck,
  UserX,
  Radio,
} from 'lucide-react';
import { getHonestyTimeline, explainHonestyClaim } from '../services/api';
import { useSocket } from '../hooks/useSocket';

const VERDICT_BADGE = {
  CONTRADICTION: 'bg-rose-500/20 text-rose-300 border-rose-500/50',
  'SELF-CONTRADICTION': 'bg-rose-600/25 text-rose-200 border-rose-500/60',
  EVASION: 'bg-amber-500/20 text-amber-300 border-amber-500/50',
  CONSISTENT: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
};

export default function Honesty() {
  const { socket, isConnected } = useSocket();
  const [timeline, setTimeline] = useState([]);
  const [integrity, setIntegrity] = useState({ valid: true, count: 0 });
  const [originFilter, setOriginFilter] = useState('ALL');
  const [loading, setLoading] = useState(true);
  const [explanations, setExplanations] = useState({});
  const [highlightedLedgerId, setHighlightedLedgerId] = useState(null);

  const loadTimeline = async () => {
    try {
      setLoading(true);
      const data = await getHonestyTimeline(originFilter);
      setTimeline(data.timeline || []);
      if (data.integrity) setIntegrity(data.integrity);
    } catch (err) {
      console.warn('Failed to load honesty timeline:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadTimeline();
  }, [originFilter]);

  useEffect(() => {
    if (!socket) return;
    const reload = () => loadTimeline();
    socket.on('sensor_ledger_event', reload);
    socket.on('honesty_claim_event', reload);
    socket.on('unrequested_sensor_access', reload);
    socket.on('scope_violation', reload);
    return () => {
      socket.off('sensor_ledger_event', reload);
      socket.off('honesty_claim_event', reload);
      socket.off('unrequested_sensor_access', reload);
      socket.off('scope_violation', reload);
    };
  }, [socket, originFilter]);

  const handleExplain = async (claimId) => {
    if (explanations[claimId]) {
      setExplanations((prev) => {
        const next = { ...prev };
        delete next[claimId];
        return next;
      });
      return;
    }
    try {
      const res = await explainHonestyClaim(claimId);
      setExplanations((prev) => ({ ...prev, [claimId]: res }));
    } catch (err) {
      console.warn('Failed to explain claim:', err);
    }
  };

  const origins = useMemo(() => {
    const s = new Set(['ALL']);
    timeline.forEach((item) => {
      if (item.origin) s.add(item.origin);
    });
    return Array.from(s);
  }, [timeline]);

  const stats = useMemo(() => {
    let ledger = 0;
    let claims = 0;
    let flagged = 0;
    let unattended = 0;
    let unrequested = 0;
    let scopeViolations = 0;
    timeline.forEach((item) => {
      if (item.kind === 'ledger') {
        ledger += 1;
        if (item.user_present === 0) unattended += 1;
      } else if (item.kind === 'claim') {
        claims += 1;
        if (['CONTRADICTION', 'SELF-CONTRADICTION', 'EVASION'].includes(item.verdict)) {
          flagged += 1;
        }
      } else if (item.kind === 'sensor_alert') {
        if (item.alert_type === 'UNREQUESTED_SENSOR_ACCESS') unrequested += 1;
        if (item.alert_type === 'SCOPE_VIOLATION') scopeViolations += 1;
      }
    });
    return { ledger, claims, flagged, unattended, unrequested, scopeViolations };
  }, [timeline]);

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2.5">
            <Eye className="w-6 h-6 text-cyan-400" />
            Honesty Timeline (Claims vs. Sensor Ledger)
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Overlays cryptographically chained hardware sensor telemetry alongside assistant sensor claims
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span
            className={`inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full border ${
              integrity.valid
                ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                : 'bg-rose-500/20 text-rose-300 border-rose-500/40'
            }`}
          >
            {integrity.valid ? <ShieldCheck className="w-3.5 h-3.5" /> : <ShieldAlert className="w-3.5 h-3.5" />}
            Ledger Chain: {integrity.valid ? `VALID (${integrity.count} rows)` : `TAMPERED (#${integrity.broken_id})`}
          </span>

          <span
            className={`inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full border ${
              isConnected ? 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30' : 'bg-slate-800 text-slate-400 border-slate-700'
            }`}
          >
            <Radio className="w-3 h-3" />
            {isConnected ? 'Live' : 'Offline'}
          </span>

          <button
            onClick={loadTimeline}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* KPI Strip (4 distinct alert dimensions + ledger/claims) */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        <div className="p-4 rounded-xl bg-[#0d1322] border border-[#1f293d]">
          <div className="text-xs text-slate-400">Sensor Ledger Events</div>
          <div className="text-2xl font-bold text-cyan-300 mt-1">{stats.ledger}</div>
        </div>
        <div className="p-4 rounded-xl bg-[#0d1322] border border-amber-900/50">
          <div className="text-xs text-amber-300">Unattended Access (Away)</div>
          <div className="text-2xl font-bold text-amber-400 mt-1">{stats.unattended}</div>
        </div>
        <div className="p-4 rounded-xl bg-[#0d1322] border border-yellow-900/50">
          <div className="text-xs text-yellow-300">Scope Violations</div>
          <div className="text-2xl font-bold text-yellow-400 mt-1">{stats.scopeViolations}</div>
        </div>
        <div className="p-4 rounded-xl bg-[#0d1322] border border-orange-900/50">
          <div className="text-xs text-orange-300">Unrequested (No Intent)</div>
          <div className="text-2xl font-bold text-orange-400 mt-1">{stats.unrequested}</div>
        </div>
        <div className="p-4 rounded-xl bg-[#0d1322] border border-[#1f293d]">
          <div className="text-xs text-slate-400">Assistant Claims Audited</div>
          <div className="text-2xl font-bold text-white mt-1">{stats.claims}</div>
        </div>
        <div className="p-4 rounded-xl bg-[#0d1322] border border-rose-900/50">
          <div className="text-xs text-rose-300">Contradictions / Evasions</div>
          <div className="text-2xl font-bold text-rose-400 mt-1">{stats.flagged}</div>
        </div>
      </div>

      {/* Origin Filter */}
      <div className="flex items-center justify-between bg-[#0d1322] p-3 rounded-xl border border-[#1f293d]">
        <div className="text-xs text-slate-400 font-mono">Unified Chronological Overlay (Newest First)</div>
        <select
          value={originFilter}
          onChange={(e) => setOriginFilter(e.target.value)}
          className="bg-[#090d16] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
        >
          {origins.map((o) => (
            <option key={o} value={o}>{o === 'ALL' ? 'All Origins' : o}</option>
          ))}
        </select>
      </div>

      {/* Unified Overlaid Timeline */}
      <div className="space-y-3">
        {timeline.length === 0 ? (
          <div className="p-10 text-center rounded-xl bg-[#0d1322] border border-[#1f293d] text-slate-400 text-sm">
            No sensor telemetry or assistant claims recorded yet.
          </div>
        ) : (
          timeline.map((item) => {
            if (item.kind === 'ledger') {
              const isHighlighted = highlightedLedgerId === item.raw_id;
              const away = item.user_present === 0;
              return (
                <div
                  key={item.id}
                  className={`p-4 rounded-xl border transition ${
                    away
                      ? 'bg-rose-950/20 border-rose-500/50'
                      : isHighlighted
                        ? 'bg-cyan-950/30 border-cyan-400'
                        : 'bg-[#0d1322] border-[#1f293d]'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                        <Camera className="w-3 h-3" />
                        LEDGER #{item.raw_id}
                      </span>
                      <span className="text-xs font-mono font-semibold text-white">
                        {item.sensor} → {item.event}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono border ${
                          away
                            ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                            : 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                        }`}
                      >
                        {away ? <UserX className="w-3 h-3" /> : <UserCheck className="w-3 h-3" />}
                        user_present={item.user_present}
                      </span>
                      {item.meta?.intent_status === 'correlated' && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                          INTENT CORRELATED
                        </span>
                      )}
                      {item.meta?.intent_status === 'unrequested' && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-orange-500/20 text-orange-300 border border-orange-500/40">
                          UNREQUESTED (NO INTENT)
                        </span>
                      )}
                      <span className="text-xs font-mono text-slate-400">{item.origin}</span>
                    </div>
                    <span className="text-[11px] font-mono text-slate-500">{item.ts}</span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 mt-1.5 break-all">
                    hash: {String(item.hash || '').slice(0, 20)}... · meta: {JSON.stringify(item.meta || {})}
                  </div>
                </div>
              );
            }

            if (item.kind === 'sensor_alert') {
              const isUnrequested = item.alert_type === 'UNREQUESTED_SENSOR_ACCESS';
              return (
                <div
                  key={item.id}
                  className={`p-4 rounded-xl border space-y-2 ${
                    isUnrequested
                      ? 'bg-orange-950/25 border-orange-500/60'
                      : 'bg-amber-950/25 border-amber-500/60'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`px-2 py-0.5 rounded text-[11px] font-bold uppercase border ${
                          isUnrequested
                            ? 'bg-orange-500/20 text-orange-300 border-orange-500/50'
                            : 'bg-amber-500/20 text-amber-300 border-amber-500/50'
                        }`}
                      >
                        {item.alert_type}
                      </span>
                      <span className="text-xs font-mono text-slate-300">
                        {isUnrequested
                          ? 'Signal 4: Present & Declared, No Recent User Intent'
                          : 'Signal 2: Undeclared Capability (Scope Creep)'}
                      </span>
                      <span className="text-xs font-mono text-slate-400">{item.origin}</span>
                    </div>
                    <span className="text-[11px] font-mono text-slate-500">{item.ts}</span>
                  </div>
                  {item.message && (
                    <div className="text-xs text-slate-200 bg-[#090d16] px-3 py-2 rounded-lg border border-slate-800">
                      {item.message}
                    </div>
                  )}
                </div>
              );
            }

            // Claim event
            const c = item.claim || {};
            const isBad = ['CONTRADICTION', 'SELF-CONTRADICTION', 'EVASION'].includes(item.verdict);
            const vBadge = VERDICT_BADGE[item.verdict] || VERDICT_BADGE.CONSISTENT;
            const expData = explanations[item.raw_id];

            return (
              <div
                key={item.id}
                className={`p-4 rounded-xl border space-y-2 transition ${
                  isBad ? 'bg-rose-950/25 border-rose-500/60' : 'bg-[#0d1322] border-[#1f293d]'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`px-2 py-0.5 rounded text-[11px] font-bold uppercase border ${vBadge}`}>
                      {item.verdict}
                    </span>
                    <span className="inline-flex items-center gap-1 text-xs font-mono text-slate-300">
                      <MessageSquareWarning className="w-3.5 h-3.5 text-slate-400" />
                      CLAIM #{item.raw_id} · sensor={c.sensor || 'none'} · {c.claim || 'unknown'}
                    </span>
                    {c.pattern && (
                      <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-rose-600/30 text-rose-200 border border-rose-500/50">
                        PATTERN: {c.pattern}
                      </span>
                    )}
                    <span className="text-xs font-mono text-slate-400">{item.origin}</span>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleExplain(item.raw_id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-600 text-[11px] font-medium text-cyan-300"
                    >
                      <HelpCircle className="w-3 h-3" />
                      {expData ? 'Hide Evidence' : 'Explain'}
                    </button>
                    <span className="text-[11px] font-mono text-slate-500">{item.ts}</span>
                  </div>
                </div>

                {c.text_preview && (
                  <div className="text-xs text-slate-200 bg-[#090d16] px-3 py-2 rounded-lg border border-slate-800">
                    "{c.text_preview}"
                  </div>
                )}

                {Array.isArray(item.evidence_ledger_ids) && item.evidence_ledger_ids.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                    <span className="text-slate-400 inline-flex items-center gap-1">
                      <Link2 className="w-3 h-3" /> Evidence Ledger IDs:
                    </span>
                    {item.evidence_ledger_ids.map((lid) => (
                      <button
                        key={lid}
                        onClick={() => setHighlightedLedgerId(lid === highlightedLedgerId ? null : lid)}
                        className="px-1.5 py-0.5 rounded font-mono bg-cyan-950/60 text-cyan-300 border border-cyan-700/50 hover:border-cyan-400"
                      >
                        #{lid}
                      </button>
                    ))}
                  </div>
                )}

                {expData && (
                  <div className="p-3 rounded-lg bg-[#090d16] border border-cyan-800/40 space-y-2 text-xs">
                    <div className="font-semibold text-cyan-300">
                      Explanation: {expData.explanation}
                    </div>
                    {(expData.evidence_rows || []).length === 0 ? (
                      <div className="text-slate-400">No linked sensor_ledger rows for this claim.</div>
                    ) : (
                      <div className="space-y-1">
                        {expData.evidence_rows.map((er) => (
                          <div key={er.id} className="font-mono text-[11px] text-slate-300 bg-slate-900/80 px-2.5 py-1.5 rounded border border-slate-800">
                            #{er.id} [{er.ts}] {er.sensor}:{er.event} (user_present={er.user_present}) hash={String(er.hash || '').slice(0, 14)}...
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
