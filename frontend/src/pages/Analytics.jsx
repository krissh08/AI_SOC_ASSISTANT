import React, { useState, useEffect } from 'react';
import { fetchAnalyticsOverview } from '../services/api';

export default function Analytics() {
  const [timeRange, setTimeRange] = useState('7d');
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    loadAnalytics();
  }, [timeRange]);

  const loadAnalytics = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchAnalyticsOverview(timeRange);
      if (res.success) {
        setData(res.data);
      } else {
        setError(res.error || 'Failed to load SOC analytics');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const getBadgeColor = (level) => {
    const l = (level || '').toLowerCase();
    if (l === 'critical') return 'bg-red-950 text-red-400 border-red-800';
    if (l === 'high') return 'bg-rose-950 text-rose-400 border-rose-800';
    if (l === 'moderate') return 'bg-amber-950 text-amber-400 border-amber-800';
    return 'bg-emerald-950 text-emerald-400 border-emerald-800';
  };

  const formatTrend = (trend) => {
    if (!trend) return '0.0%';
    const sign = trend.direction === 'up' ? '↑ ' : trend.direction === 'down' ? '↓ ' : '→ ';
    return `${sign}${trend.formatted || '0.0%'}`;
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-100 p-6 flex items-center justify-center">
        <div className="text-cyan-400 text-base font-mono animate-pulse">Loading Advanced SOC Analytics...</div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6 space-y-6">
      {/* Header & Period Controls */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-cyan-400 flex items-center gap-2">
            <span>📊 Advanced SOC Operational Analytics</span>
          </h1>
          <p className="text-sm text-slate-400">
            Real-time security posture metrics, MTTD/MTTR trends, and category distribution heatmaps.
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
        </div>
      </div>

      {error && <div className="p-3 bg-red-950 border border-red-800 text-red-300 rounded text-sm">{error}</div>}

      {data && (
        <>
          {/* Top KPI Cards Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 shadow">
              <span className="text-xs font-semibold text-slate-400 block uppercase">Total Events</span>
              <div className="flex items-baseline justify-between mt-2">
                <span className="text-2xl font-bold text-slate-100">{data.total_events}</span>
                <span className="text-xs font-mono text-cyan-400">{formatTrend(data.event_trend)}</span>
              </div>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 shadow">
              <span className="text-xs font-semibold text-slate-400 block uppercase">Rule Alerts</span>
              <div className="flex items-baseline justify-between mt-2">
                <span className="text-2xl font-bold text-amber-400">{data.total_alerts}</span>
                <span className="text-xs font-mono text-amber-400">{formatTrend(data.alert_trend)}</span>
              </div>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 shadow">
              <span className="text-xs font-semibold text-slate-400 block uppercase">Open Incidents</span>
              <div className="flex items-baseline justify-between mt-2">
                <span className="text-2xl font-bold text-purple-400">{data.open_incidents}</span>
                <span className="text-xs font-mono text-purple-400">{formatTrend(data.incident_trend)}</span>
              </div>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 shadow">
              <span className="text-xs font-semibold text-slate-400 block uppercase">ML Anomalies</span>
              <div className="flex items-baseline justify-between mt-2">
                <span className="text-2xl font-bold text-rose-400">{data.ml_anomalies}</span>
                <span className="text-xs font-mono text-slate-400">Score &gt; 0.75</span>
              </div>
            </div>
          </div>

          {/* Efficiency KPIs & Risk Score Section */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Risk Score Card */}
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-5 shadow space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                <h2 className="text-base font-semibold text-slate-200">Observed Security Risk Score</h2>
                <span className={`px-2.5 py-0.5 rounded text-xs font-bold uppercase border ${getBadgeColor(data.risk_level)}`}>
                  {data.risk_level}
                </span>
              </div>

              <div className="flex items-center justify-center py-2">
                <div className="relative w-32 h-32 rounded-full border-4 border-slate-800 flex items-center justify-center bg-slate-950">
                  <div className="text-center">
                    <span className="text-3xl font-extrabold text-cyan-400">{data.security_risk_score}</span>
                    <span className="text-xs text-slate-500 block">/ 100</span>
                  </div>
                </div>
              </div>

              <div className="space-y-2 text-xs">
                <span className="font-semibold text-slate-300 block mb-1">Top Contributing Factors</span>
                {data.risk_factors?.map((f) => (
                  <div key={f.factor} className="flex justify-between items-center bg-slate-950 p-2 rounded border border-slate-800/80">
                    <span className="text-slate-400">{f.title} ({f.count})</span>
                    <span className="font-mono text-cyan-400 font-bold">+{f.contribution} pts</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Performance Ratios & Metrics */}
            <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-lg p-5 shadow space-y-4">
              <h2 className="text-base font-semibold text-slate-200 border-b border-slate-800 pb-2">
                SOC Operational Efficiency & Performance KPIs
              </h2>

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-4 text-xs">
                <div className="bg-slate-950 p-3 rounded border border-slate-800">
                  <span className="text-slate-400 block">Mean Time to Detect (MTTD)</span>
                  <span className="text-xl font-bold text-cyan-400 mt-1 block">{data.mttd_minutes} min</span>
                </div>

                <div className="bg-slate-950 p-3 rounded border border-slate-800">
                  <span className="text-slate-400 block">Mean Time to Resolve (MTTR)</span>
                  <span className="text-xl font-bold text-cyan-400 mt-1 block">{data.mttr_hours} hrs</span>
                </div>

                <div className="bg-slate-950 p-3 rounded border border-slate-800">
                  <span className="text-slate-400 block">Alert → Incident Rate</span>
                  <span className="text-xl font-bold text-emerald-400 mt-1 block">{data.alert_to_incident_rate}%</span>
                </div>

                <div className="bg-slate-950 p-3 rounded border border-slate-800">
                  <span className="text-slate-400 block">False Positive Rate</span>
                  <span className="text-xl font-bold text-amber-400 mt-1 block">{data.false_positive_rate}%</span>
                </div>

                <div className="bg-slate-950 p-3 rounded border border-slate-800">
                  <span className="text-slate-400 block">SOAR Success Rate</span>
                  <span className="text-xl font-bold text-cyan-400 mt-1 block">{data.response_success_rate}%</span>
                </div>

                <div className="bg-slate-950 p-3 rounded border border-slate-800">
                  <span className="text-slate-400 block">Threat Intel Matches</span>
                  <span className="text-xl font-bold text-rose-400 mt-1 block">{data.threat_intel_matches}</span>
                </div>
              </div>

              {/* Event Category Heatmap Matrix */}
              <div className="pt-2">
                <h3 className="text-xs font-semibold text-slate-300 mb-2">Event Category Heatmap Matrix (Time x Category)</h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs text-slate-300">
                    <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="px-3 py-1.5">Time Slot</th>
                        <th className="px-3 py-1.5">Authentication</th>
                        <th className="px-3 py-1.5">Network</th>
                        <th className="px-3 py-1.5">File Access</th>
                        <th className="px-3 py-1.5">Process</th>
                        <th className="px-3 py-1.5">System</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60 font-mono">
                      {data.heatmap?.map((row) => (
                        <tr key={row.time_slot} className="hover:bg-slate-800/30">
                          <td className="px-3 py-1.5 font-bold text-slate-400">{row.time_slot}</td>
                          <td className="px-3 py-1.5 text-cyan-400">{row.authentication || 0}</td>
                          <td className="px-3 py-1.5 text-slate-300">{row.network || 0}</td>
                          <td className="px-3 py-1.5 text-slate-300">{row.file_access || 0}</td>
                          <td className="px-3 py-1.5 text-slate-300">{row.process || 0}</td>
                          <td className="px-3 py-1.5 text-slate-300">{row.system || 0}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>

          {/* Top Entities Rankings */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 shadow space-y-3">
              <h3 className="text-sm font-semibold text-slate-200 border-b border-slate-800 pb-2">Top Active Users</h3>
              <div className="space-y-1.5 text-xs">
                {data.top_users?.map((u) => (
                  <div key={u.username} className="flex justify-between items-center bg-slate-950 p-2 rounded">
                    <span className="text-cyan-400 font-medium">{u.username}</span>
                    <span className="font-mono text-slate-400">{u.event_count} events</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 shadow space-y-3">
              <h3 className="text-sm font-semibold text-slate-200 border-b border-slate-800 pb-2">Top Source IPs</h3>
              <div className="space-y-1.5 text-xs">
                {data.top_source_ips?.map((ip) => (
                  <div key={ip.source_ip} className="flex justify-between items-center bg-slate-950 p-2 rounded font-mono">
                    <span className="text-cyan-400">{ip.source_ip}</span>
                    <span className="text-slate-400">{ip.event_count} events</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 shadow space-y-3">
              <h3 className="text-sm font-semibold text-slate-200 border-b border-slate-800 pb-2">Top Affected Hosts</h3>
              <div className="space-y-1.5 text-xs">
                {data.top_hosts?.map((h) => (
                  <div key={h.hostname} className="flex justify-between items-center bg-slate-950 p-2 rounded">
                    <span className="text-cyan-400 font-medium">{h.hostname}</span>
                    <span className="font-mono text-slate-400">{h.event_count} events</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
