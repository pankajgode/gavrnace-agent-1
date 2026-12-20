import React, { useEffect, useState } from 'react';
import { NavLink } from 'react-router-dom';
import {
  Activity,
  Network,
  ShieldAlert,
  ShieldCheck,
  Eye,
  Brain,
  FileText,
  Settings,
  Shield,
  Radio,
} from 'lucide-react';
import { getSystemHealth } from '../services/api';

const navItems = [
  { name: 'Overview', path: '/', icon: Activity },
  { name: 'Topology', path: '/topology', icon: Network },
  { name: 'Alerts', path: '/alerts', icon: ShieldAlert },
  { name: 'Output Guard', path: '/output-guard', icon: ShieldCheck },
  { name: 'Honesty', path: '/honesty', icon: Eye },
  { name: 'Risk & RAG', path: '/risk-rag', icon: Brain },
  { name: 'Reports', path: '/reports', icon: FileText },
  { name: 'Config', path: '/config', icon: Settings },
];

export default function Sidebar() {
  const [sysHealth, setSysHealth] = useState(null);

  useEffect(() => {
    let active = true;
    const poll = () => {
      getSystemHealth()
        .then((d) => {
          if (active && d) setSysHealth(d);
        })
        .catch(() => {});
    };
    poll();
    const id = setInterval(poll, 10000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, []);

  const tier = (sysHealth?.active_tier || 'groq').toUpperCase();

  return (
    <aside className="w-64 min-h-screen bg-[#0d1322] border-r border-[#1f293d] flex flex-col justify-between select-none shrink-0">
      <div>
        {/* Brand Header */}
        <div className="px-6 py-6 border-b border-[#1f293d]/80 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 shadow-[0_0_15px_rgba(6,182,212,0.15)]">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="font-bold text-sm tracking-wider uppercase text-white flex items-center gap-1.5">
                Guardian <span className="text-cyan-400">SOC</span>
              </div>
              <div className="text-[10px] text-slate-400 tracking-wider uppercase font-mono">
                AI Defense Console
              </div>
            </div>
          </div>
        </div>

        {/* Navigation Items */}
        <nav className="px-3 py-5 space-y-1.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                end={item.path === '/'}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-all duration-150 ${
                    isActive
                      ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 shadow-[0_0_12px_rgba(6,182,212,0.1)]'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    <Icon className={`w-4 h-4 ${isActive ? 'text-cyan-400' : 'text-slate-400'}`} />
                    <span>{item.name}</span>
                  </>
                )}
              </NavLink>
            );
          })}
        </nav>
      </div>

      {/* Footer / System Connection Status */}
      <div className="p-4 m-3 rounded-lg bg-[#090d16]/80 border border-[#1f293d] text-xs">
        <div className="flex items-center justify-between text-slate-400 mb-1.5">
          <span className="flex items-center gap-1.5 text-[11px] font-mono text-slate-300">
            <Radio className="w-3 h-3 text-emerald-400 animate-pulse" />
            SOC ONLINE
          </span>
          <span className="text-[10px] text-cyan-400/90 font-mono bg-cyan-950/60 px-1.5 py-0.5 rounded border border-cyan-800/40">
            :5003
          </span>
        </div>
        <div className="text-[10px] text-slate-500 font-mono truncate">
          Backend REST & WS Relay
        </div>
        <div className="mt-2 pt-2 border-t border-[#1f293d]/80 flex items-center justify-between text-[10px] font-mono">
          <span className="text-slate-400">LLM: <strong className="text-cyan-300">{tier}</strong></span>
          <span className="text-slate-400">FB: <strong className="text-amber-300">{sysHealth?.fallback_count ?? 0}</strong></span>
        </div>
      </div>
    </aside>
  );
}
