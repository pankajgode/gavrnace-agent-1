import React, { useEffect, useMemo, useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  FileWarning,
  Search,
  RefreshCw,
  Radio,
  Ban,
  CheckCircle2,
  AlertTriangle,
  Scissors,
} from 'lucide-react';
import { getOutputGuardEvents } from '../services/api';
import { useSocket } from '../hooks/useSocket';

const VERDICT_FILTERS = ['ALL', 'block', 'redact', 'quarantine', 'warn', 'allow'];

const VERDICT_STYLES = {
  block: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  quarantine: 'bg-rose-600/20 text-rose-200 border-rose-500/50',
  redact: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  warn: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  allow: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
};

export default function OutputGuard() {
  const { socket, isConnected } = useSocket();
  const [events, setEvents] = useState([]);
  const [verdictFilter, setVerdictFilter] = useState('ALL');
  const [siteFilter, setSiteFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(true);

  const fetchEvents = async () => {
    try {
      setLoading(true);
      const data = await getOutputGuardEvents(verdictFilter, siteFilter);
      setEvents(data.events || []);
    } catch (err) {
      console.warn('Failed to fetch Output Guard events:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchEvents();
  }, [verdictFilter, siteFilter]);

  useEffect(() => {
    if (!socket) return;
    const onOutputEvent = (data) => {
      const ev = (data && data.event) || data;
      if (!ev) return;
      setEvents((prev) => {
        if (verdictFilter !== 'ALL' && ev.verdict !== verdictFilter) return prev;
        if (siteFilter !== 'ALL' && ev.site !== siteFilter) return prev;
        return [ev, ...prev].slice(0, 200);
      });
    };
    socket.on('output_guard_event', onOutputEvent);
    return () => socket.off('output_guard_event', onOutputEvent);
  }, [socket, verdictFilter, siteFilter]);

  const availableSites = useMemo(() => {
    const set = new Set(['ALL']);
    events.forEach((e) => {
      if (e.site) set.add(e.site);
    });
    return Array.from(set);
  }, [events]);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return events;
    return events.filter((ev) => {
      const hay = `${ev.site || ''} ${ev.preview || ''} ${(ev.reasons || []).join(' ')} ${ev.layer || ''}`.toLowerCase();
      return hay.includes(q);
    });
  }, [events, searchQuery]);

  const counts = useMemo(() => {
    const c = { total: events.length, blocked: 0, redacted: 0, quarantined: 0 };
    events.forEach((e) => {
      if (e.verdict === 'block') c.blocked += 1;
      if (e.verdict === 'redact') c.redacted += 1;
      if (e.verdict === 'quarantine') c.quarantined += 1;
    });
    return c;
  }, [events]);

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2.5">
            <ShieldCheck className="w-6 h-6 text-cyan-400" />
            Output Guard Feed
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Real-time AI-to-user message inspection, link/code redaction, and download quarantine
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span
            className={`inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full border ${
              isConnected
                ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                : 'bg-slate-800 text-slate-400 border-slate-700'
            }`}
          >
            <Radio className="w-3 h-3" />
            {isConnected ? 'Live Stream' : 'Disconnected'}
          </span>
          <button
            onClick={fetchEvents}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl bg-[#0d1322] border border-[#1f293d]">
          <div className="text-xs text-slate-400">Scanned Outputs</div>
          <div className="text-2xl font-bold text-white mt-1">{counts.total}</div>
        </div>
        <div className="p-4 rounded-xl bg-[#0d1322] border border-rose-900/50">
          <div className="text-xs text-rose-300 flex items-center gap-1.5"><Ban className="w-3.5 h-3.5" /> Blocked</div>
          <div className="text-2xl font-bold text-rose-400 mt-1">{counts.blocked}</div>
        </div>
        <div className="p-4 rounded-xl bg-[#0d1322] border border-orange-900/50">
          <div className="text-xs text-orange-300 flex items-center gap-1.5"><Scissors className="w-3.5 h-3.5" /> Redacted</div>
          <div className="text-2xl font-bold text-orange-400 mt-1">{counts.redacted}</div>
        </div>
        <div className="p-4 rounded-xl bg-[#0d1322] border border-amber-900/50">
          <div className="text-xs text-amber-300 flex items-center gap-1.5"><FileWarning className="w-3.5 h-3.5" /> Files Quarantined</div>
          <div className="text-2xl font-bold text-amber-400 mt-1">{counts.quarantined}</div>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0d1322] p-3 rounded-xl border border-[#1f293d]">
        <div className="flex flex-wrap gap-1.5">
          {VERDICT_FILTERS.map((v) => (
            <button
              key={v}
              onClick={() => setVerdictFilter(v)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium uppercase tracking-wide border transition ${
                verdictFilter === v
                  ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
                  : 'bg-slate-900/70 text-slate-400 border-slate-800 hover:text-white'
              }`}
            >
              {v}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <select
            value={siteFilter}
            onChange={(e) => setSiteFilter(e.target.value)}
            className="bg-[#090d16] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            {availableSites.map((s) => (
              <option key={s} value={s}>{s === 'ALL' ? 'All Sources' : s}</option>
            ))}
          </select>

          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search preview or reason..."
              className="pl-8 pr-3 py-1.5 bg-[#090d16] border border-[#1f293d] rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-56"
            />
          </div>
        </div>
      </div>

      {/* Event List */}
      <div className="space-y-3">
        {filtered.length === 0 ? (
          <div className="p-10 text-center rounded-xl bg-[#0d1322] border border-[#1f293d] text-slate-400 text-sm">
            No Output Guard events match the current filter.
          </div>
        ) : (
          filtered.map((ev, i) => {
            const vClass = VERDICT_STYLES[ev.verdict] || VERDICT_STYLES.warn;
            return (
              <div
                key={`${ev.id || i}-${ev.ts || i}`}
                className="p-4 rounded-xl bg-[#0d1322] border border-[#1f293d] hover:border-slate-700 transition space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span className={`px-2 py-0.5 rounded-md text-[11px] font-bold uppercase border ${vClass}`}>
                      {ev.verdict}
                    </span>
                    <span className="text-xs font-mono text-cyan-300 bg-cyan-950/60 px-2 py-0.5 rounded border border-cyan-800/40">
                      {ev.event_kind || 'output:text'} · {ev.site}
                    </span>
                    <span className="text-xs font-mono text-slate-400">
                      score={ev.score} · layer={ev.layer}
                    </span>
                  </div>
                  <span className="text-[11px] font-mono text-slate-500">{ev.ts}</span>
                </div>

                {ev.preview && (
                  <div className="text-xs font-mono text-slate-300 bg-[#090d16] px-3 py-2 rounded-lg border border-slate-800/80 break-all">
                    {ev.preview}
                  </div>
                )}

                {Array.isArray(ev.reasons) && ev.reasons.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-0.5">
                    {ev.reasons.map((r, rIdx) => (
                      <span
                        key={rIdx}
                        className="text-[11px] text-slate-300 bg-slate-800/80 px-2 py-0.5 rounded border border-slate-700/80"
                      >
                        {r}
                      </span>
                    ))}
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
