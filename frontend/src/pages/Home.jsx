import React from 'react';
import { useHealthCheck } from '../hooks/useHealthCheck';
import { StatusCard } from '../components/StatusCard';
import { ShieldCheck, Info, Cpu, Layers } from 'lucide-react';

export const Home = () => {
  const { loading, connected, data, error, lastChecked, refresh } = useHealthCheck(10000);

  const statusItems = [
    {
      label: 'Backend Connected',
      active: connected,
      statusText: connected ? 'ONLINE (200 OK)' : 'OFFLINE / UNREACHABLE',
    },
    {
      label: 'Database Configuration Ready',
      active: true, // SQL Engine & Alembic setup ready
      statusText: 'SQLAlchemy & Alembic Ready',
    },
  ];

  return (
    <div className="space-y-8">
      {/* Hero Header */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-8 shadow-2xl relative overflow-hidden">
        <div className="absolute top-0 right-0 w-96 h-96 bg-cyan-500/5 rounded-full blur-3xl pointer-events-none"></div>

        <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 relative z-10">
          <div>
            <div className="inline-flex items-center space-x-2 px-3 py-1 bg-cyan-500/10 border border-cyan-500/30 rounded-full text-cyan-400 text-xs font-mono mb-4">
              <Cpu className="w-3.5 h-3.5" />
              <span>MODULE 1 FOUNDATION & ARCHITECTURE</span>
            </div>
            <h1 className="text-3xl sm:text-4xl font-extrabold tracking-tight text-white font-mono">
              AI SOC ASSISTANT
            </h1>
            <p className="mt-2 text-slate-400 max-w-2xl text-sm leading-relaxed">
              Enterprise AI Security Operations Center platform designed for automated threat detection, log correlation, and incident investigation.
            </p>
          </div>

          <div className="flex items-center space-x-3 bg-[#0a0d14]/80 border border-slate-800 p-4 rounded-xl font-mono text-xs">
            <Layers className="w-5 h-5 text-cyan-400" />
            <div>
              <div className="text-slate-400">Target Framework</div>
              <div className="text-slate-200 font-semibold">FastAPI + React + PostgreSQL</div>
            </div>
          </div>
        </div>
      </div>

      {/* Main Grid — System Status */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        <div className="lg:col-span-2">
          <StatusCard
            title="System Status"
            subtitle="Real-time backend API connectivity and database infrastructure monitor"
            items={statusItems}
            lastChecked={lastChecked}
            onRefresh={refresh}
            loading={loading}
          />
        </div>

        {/* Info Box */}
        <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center space-x-2 text-cyan-400 font-mono text-sm mb-4">
              <Info className="w-4 h-4" />
              <span>MODULE 1 SCOPE</span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed mb-4">
              Module 1 establishes project architecture, API foundation, database ORM engine, Alembic migrations, environment variables, frontend service layer, and basic unit testing.
            </p>
            <div className="p-3 bg-[#0a0d14] border border-slate-800 rounded-lg text-xs font-mono space-y-1">
              <div className="text-slate-400">API Endpoint: <span className="text-slate-200">GET /health</span></div>
              <div className="text-slate-400">Backend Service: <span className="text-cyan-400">{data?.service || 'AI SOC Assistant'}</span></div>
              <div className="text-slate-400">Status Response: <span className="text-emerald-400">{data?.status || (connected ? 'healthy' : 'disconnected')}</span></div>
            </div>
          </div>

          <div className="mt-6 pt-4 border-t border-slate-800 text-xs text-slate-500 font-mono flex items-center justify-between">
            <span>Next Modules: Log Ingestion & Threat Detection</span>
          </div>
        </div>
      </div>
    </div>
  );
};
