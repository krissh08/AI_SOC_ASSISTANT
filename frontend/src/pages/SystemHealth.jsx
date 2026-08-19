import React, { useState, useEffect, useCallback } from 'react';
import api from '../services/api';
import {
  Activity,
  Server,
  Database,
  Cpu,
  BookOpen,
  ShieldAlert,
  Zap,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Clock,
  Layers,
} from 'lucide-react';

export const SystemHealth = () => {
  const [health, setHealth] = useState(null);
  const [readiness, setReadiness] = useState(null);
  const [metricsText, setMetricsText] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const loadHealthData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [hRes, rRes, mRes] = await Promise.all([
        api.get('/api/health'),
        api.get('/api/health/ready'),
        api.get('/metrics'),
      ]);

      setHealth(hRes.data);
      setReadiness(rRes.data);
      setMetricsText(mRes.data || '');
    } catch (err) {
      setError(err.response?.data?.detail?.reason || err.message || 'Failed to load system health.');
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    loadHealthData();
  }, [loadHealthData]);

  const parseMetricValue = (metricName) => {
    if (!metricsText) return '0';
    const regex = new RegExp(`^${metricName}\\s+(\\d+(?:\\.\\d+)?)$`, 'm');
    const match = metricsText.match(regex);
    return match ? match[1] : '0';
  };

  return (
    <div className="space-y-8 font-sans">
      {/* Top Header */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-center space-x-3">
            <div className="p-3 bg-cyan-500/10 border border-cyan-500/30 rounded-xl text-cyan-400">
              <Activity className="w-6 h-6 animate-pulse" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-wider text-slate-100">
                SYSTEM HEALTH & OBSERVABILITY CONSOLE
              </h1>
              <p className="text-xs text-slate-400">
                Platform Liveness, Dependency Readiness & Operational Prometheus Metrics
              </p>
            </div>
          </div>

          <button
            onClick={() => loadHealthData()}
            disabled={loading}
            className="p-2 bg-[#0a0d14] hover:bg-slate-800 text-slate-300 text-xs rounded-xl transition-colors border border-slate-800 flex items-center space-x-2"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Refresh Health Probes</span>
          </button>
        </div>

        {error && (
          <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400 text-xs flex items-center space-x-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Overview Metrics Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-xs">
        <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-1">
          <div className="text-slate-400 font-bold uppercase tracking-wider">Overall Platform Status</div>
          <div className="text-2xl font-extrabold text-emerald-400 flex items-center space-x-2">
            <CheckCircle2 className="w-6 h-6" />
            <span className="uppercase">{health?.status || 'Healthy'}</span>
          </div>
          <div className="text-[10px] text-slate-500">v{health?.version || '1.0.0'} • Env: {health?.environment || 'dev'}</div>
        </div>

        <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-1">
          <div className="text-slate-400 font-bold uppercase tracking-wider">Database Engine</div>
          <div className="text-2xl font-extrabold text-cyan-400 flex items-center space-x-2">
            <Database className="w-6 h-6" />
            <span className="uppercase">{health?.database || 'Healthy'}</span>
          </div>
          <div className="text-[10px] text-slate-500">PostgreSQL / SQLAlchemy Pool</div>
        </div>

        <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-1">
          <div className="text-slate-400 font-bold uppercase tracking-wider">Logs Ingested</div>
          <div className="text-2xl font-extrabold text-white">
            {parseMetricValue('soc_logs_ingested_total')}
          </div>
          <div className="text-[10px] text-slate-500">Total Security Event Records</div>
        </div>

        <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-1">
          <div className="text-slate-400 font-bold uppercase tracking-wider">Incidents Correlated</div>
          <div className="text-2xl font-extrabold text-amber-400">
            {parseMetricValue('soc_incidents_created_total')}
          </div>
          <div className="text-[10px] text-slate-500">Correlated High-Level Incidents</div>
        </div>
      </div>

      {/* Component Dependency Health Grid */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
        <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center space-x-2">
          <Server className="w-4 h-4 text-cyan-400" />
          <span>System Subsystem Dependency Health</span>
        </h2>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="p-4 bg-[#0a0d14] border border-slate-800 rounded-xl space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-bold text-slate-200 flex items-center space-x-2">
                <Cpu className="w-4 h-4 text-cyan-400" />
                <span>LLM Engine ({health?.llm_provider})</span>
              </span>
              <span className="px-2 py-0.5 rounded text-[10px] uppercase font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                {readiness?.llm || 'Available'}
              </span>
            </div>
            <p className="text-[11px] text-slate-400">Structured AI Incident Security Analysis</p>
          </div>

          <div className="p-4 bg-[#0a0d14] border border-slate-800 rounded-xl space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-bold text-slate-200 flex items-center space-x-2">
                <ShieldAlert className="w-4 h-4 text-rose-400" />
                <span>Threat Intelligence Engine</span>
              </span>
              <span className="px-2 py-0.5 rounded text-[10px] uppercase font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                {readiness?.threat_intel || 'Available'}
              </span>
            </div>
            <p className="text-[11px] text-slate-400">IOC Extraction & External Lookup Provider</p>
          </div>

          <div className="p-4 bg-[#0a0d14] border border-slate-800 rounded-xl space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-bold text-slate-200 flex items-center space-x-2">
                <Zap className="w-4 h-4 text-amber-400" />
                <span>SOAR Automation Engine</span>
              </span>
              <span className="px-2 py-0.5 rounded text-[10px] uppercase font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                {health?.soar_enabled ? 'Active' : 'Disabled'}
              </span>
            </div>
            <p className="text-[11px] text-slate-400">Allowlisted Action Execution Layer</p>
          </div>
        </div>
      </div>

      {/* Raw Prometheus Metrics Exposition View */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
        <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center space-x-2">
          <Layers className="w-4 h-4 text-cyan-400" />
          <span>Prometheus Plain Text Operational Metrics Exposition</span>
        </h2>
        <pre className="p-4 bg-[#0a0d14] border border-slate-800 rounded-xl text-[11px] text-emerald-400 font-mono overflow-x-auto max-h-80">
          {metricsText || '# No Prometheus metrics recorded yet.\n'}
        </pre>
      </div>
    </div>
  );
};
