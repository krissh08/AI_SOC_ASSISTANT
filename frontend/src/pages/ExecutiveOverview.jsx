import React, { useState, useEffect } from 'react';
import { fetchExecutiveOverview, generateExecutiveAISummary, exportExecutiveReport } from '../services/api';

export default function ExecutiveOverview() {
  const [timeRange, setTimeRange] = useState('7d');
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // AI Briefing State
  const [aiBriefing, setAiBriefing] = useState(null);
  const [aiLoading, setAiLoading] = useState(false);

  useEffect(() => {
    loadExecutiveData();
  }, [timeRange]);

  const loadExecutiveData = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchExecutiveOverview(timeRange);
      if (res.success) {
        setData(res.data);
      } else {
        setError(res.error || 'Failed to load executive overview');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleGenerateAIBriefing = async () => {
    setAiLoading(true);
    try {
      const res = await generateExecutiveAISummary(timeRange);
      if (res.success) {
        setAiBriefing(res.data);
      }
    } finally {
      setAiLoading(false);
    }
  };

  const handleExport = async (format) => {
    const res = await exportExecutiveReport(timeRange, format);
    if (res.success) {
      const blob = new Blob([res.data], { type: format === 'json' ? 'application/json' : 'text/plain' });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `executive_security_report_${timeRange}.${format}`;
      a.click();
    }
  };

  const getRiskBadge = (level) => {
    const l = (level || '').toLowerCase();
    if (l === 'critical') return 'bg-red-950 text-red-400 border-red-800';
    if (l === 'high') return 'bg-rose-950 text-rose-400 border-rose-800';
    if (l === 'moderate') return 'bg-amber-950 text-amber-400 border-amber-800';
    return 'bg-emerald-950 text-emerald-400 border-emerald-800';
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-100 p-6 flex items-center justify-center">
        <div className="text-cyan-400 text-base font-mono animate-pulse">Loading Executive Intelligence Overview...</div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6 space-y-6">
      {/* Header Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-cyan-400 flex items-center gap-2">
            <span>🏛️ Executive Security Intelligence Overview</span>
          </h1>
          <p className="text-sm text-slate-400">
            High-level security posture summary, business risk indicators, and CISO decision support.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {['24h', '7d', '30d', '90d'].map((tr) => (
            <button
              key={tr}
              onClick={() => setTimeRange(tr)}
              className={`px-3 py-1.5 rounded text-xs font-semibold uppercase border transition ${
                timeRange === tr
                  ? 'bg-cyan-600 text-white border-cyan-500 shadow'
                  : 'bg-slate-900 text-slate-400 border-slate-800 hover:bg-slate-800 hover:text-slate-200'
              }`}
            >
              {tr}
            </button>
          ))}
          <button
            onClick={() => handleExport('json')}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-xs font-semibold border border-slate-700 transition"
          >
            📥 Export JSON
          </button>
          <button
            onClick={() => handleExport('text')}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-xs font-semibold border border-slate-700 transition"
          >
            📄 Export Report
          </button>
          <button
            onClick={handleGenerateAIBriefing}
            disabled={aiLoading}
            className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-bold shadow transition flex items-center gap-1"
          >
            {aiLoading ? '🤖 Briefing...' : '🤖 AI Executive Briefing'}
          </button>
        </div>
      </div>

      {error && <div className="p-3 bg-red-950 border border-red-800 text-red-300 rounded text-sm">{error}</div>}

      {data && (
        <>
          {/* Executive Top Banner Card */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-6 shadow-xl flex flex-col md:flex-row items-center justify-between gap-6">
            <div className="space-y-2">
              <div className="flex items-center gap-3">
                <span className="text-xs uppercase font-bold text-slate-400">Observed Security Risk Score:</span>
                <span className={`px-3 py-1 rounded text-xs font-extrabold uppercase border ${getRiskBadge(data.risk_level)}`}>
                  {data.risk_level} ({data.security_risk_score} / 100)
                </span>
              </div>
              <p className="text-sm text-slate-300 leading-relaxed max-w-2xl">
                The organization's security posture is currently evaluated as{' '}
                <strong className="text-cyan-400">{data.risk_level.toUpperCase()}</strong> risk over the past {timeRange}.
                There are <strong className="text-rose-400">{data.critical_incidents} critical active incidents</strong> requiring executive oversight.
              </p>
            </div>

            <div className="flex gap-4 border-l border-slate-800 pl-6 text-center">
              <div>
                <span className="text-2xl font-bold text-slate-100">{data.open_incidents}</span>
                <span className="text-xs text-slate-400 block">Open Incidents</span>
              </div>
              <div>
                <span className="text-2xl font-bold text-cyan-400">{data.mttd_minutes}m</span>
                <span className="text-xs text-slate-400 block">MTTD</span>
              </div>
              <div>
                <span className="text-2xl font-bold text-cyan-400">{data.mttr_hours}h</span>
                <span className="text-xs text-slate-400 block">MTTR</span>
              </div>
            </div>
          </div>

          {/* Business Risks & Priority Actions */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-5 shadow space-y-4">
              <h2 className="text-base font-semibold text-rose-400 border-b border-slate-800 pb-2">
                ⚠️ Key Identified Security Risks
              </h2>
              <ul className="space-y-2 text-xs">
                {data.top_risks?.map((risk, idx) => (
                  <li key={idx} className="flex items-start gap-2 bg-slate-950 p-3 rounded border border-slate-800/80">
                    <span className="text-rose-400 font-bold">•</span>
                    <span className="text-slate-200">{risk}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-lg p-5 shadow space-y-4">
              <h2 className="text-base font-semibold text-cyan-400 border-b border-slate-800 pb-2">
                ✅ Priority Executive Actions
              </h2>
              <ul className="space-y-2 text-xs">
                {data.priority_actions?.map((action, idx) => (
                  <li key={idx} className="flex items-start gap-2 bg-slate-950 p-3 rounded border border-slate-800/80">
                    <span className="text-cyan-400 font-bold">{idx + 1}.</span>
                    <span className="text-slate-200">{action}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </>
      )}

      {/* AI Executive Briefing Modal */}
      {aiBriefing && (
        <div className="fixed inset-0 bg-black/80 flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-cyan-800 rounded-lg p-6 w-full max-w-2xl space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-lg font-bold text-cyan-400">🤖 AI Executive CISO Briefing</h3>
              <button onClick={() => setAiBriefing(null)} className="text-slate-400 hover:text-slate-200">✕ Close</button>
            </div>

            <p className="text-sm text-slate-200 leading-relaxed font-sans">{aiBriefing.executive_summary}</p>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div>
                <h4 className="font-semibold text-emerald-400 mb-1">Positive Signals</h4>
                <ul className="list-disc pl-4 space-y-1 text-slate-300">
                  {aiBriefing.positive_signals?.map((sig, idx) => (
                    <li key={idx}>{sig}</li>
                  ))}
                </ul>
              </div>

              <div>
                <h4 className="font-semibold text-cyan-400 mb-1">Priority Actions</h4>
                <ol className="list-decimal pl-4 space-y-1 text-slate-300">
                  {aiBriefing.priority_actions?.map((act, idx) => (
                    <li key={idx}>{act}</li>
                  ))}
                </ol>
              </div>
            </div>

            <div className="flex justify-end pt-2 border-t border-slate-800">
              <button
                onClick={() => setAiBriefing(null)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-xs font-semibold"
              >
                Close Briefing
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
