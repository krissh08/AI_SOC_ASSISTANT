import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  fetchDashboardSummary,
  fetchDashboardIncidents,
  fetchDashboardIncidentTrend,
  fetchDashboardAlerts,
  fetchDashboardEvents,
  fetchDashboardML,
  fetchDashboardThreatIntel,
  fetchDashboardResponse,
  fetchSOCHealth,
  fetchRecentIncidents,
  fetchRecentAlerts,
  fetchTopSourceIPs,
  fetchTopUsers,
  fetchTopIndicators,
  createReportSnapshot,
} from '../services/api';
import {
  LayoutDashboard,
  Activity,
  AlertTriangle,
  FolderOpen,
  BrainCircuit,
  ShieldAlert,
  Zap,
  Clock,
  RefreshCw,
  TrendingUp,
  Filter,
  CheckCircle2,
  FileSpreadsheet,
  Layers,
  User,
  Radio,
  Server,
  ArrowRight,
  Shield,
  ShieldCheck,
  Eye,
} from 'lucide-react';

export const Dashboard = () => {
  const navigate = useNavigate();

  // Filter & Time Range Controls
  const [timeRange, setTimeRange] = useState('last_24_hours');
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [autoRefreshInterval, setAutoRefreshInterval] = useState('30s'); // 30s, 60s, 5m, off

  // Dashboard Data State
  const [summary, setSummary] = useState(null);
  const [incidentTrend, setIncidentTrend] = useState(null);
  const [incidentAnalytics, setIncidentAnalytics] = useState(null);
  const [alertAnalytics, setAlertAnalytics] = useState(null);
  const [mlAnalytics, setMlAnalytics] = useState(null);
  const [threatAnalytics, setThreatAnalytics] = useState(null);
  const [responseAnalytics, setResponseAnalytics] = useState(null);
  const [socHealth, setSocHealth] = useState(null);
  const [recentIncidents, setRecentIncidents] = useState([]);
  const [recentAlerts, setRecentAlerts] = useState([]);
  const [topIPs, setTopIPs] = useState([]);
  const [topUsers, setTopUsers] = useState([]);
  const [topIndicators, setTopIndicators] = useState([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [creatingSnapshot, setCreatingSnapshot] = useState(false);
  const [snapshotMsg, setSnapshotMsg] = useState(null);

  // Master Dashboard Data Loading Function
  const loadDashboardData = useCallback(async () => {
    setLoading(true);
    setError(null);

    const queryParams = { time_range: timeRange };
    if (severityFilter) queryParams.severity = severityFilter;
    if (statusFilter) queryParams.incident_status = statusFilter;

    try {
      const [
        sumRes,
        trendRes,
        incRes,
        alertRes,
        mlRes,
        tiRes,
        respRes,
        healthRes,
        recIncRes,
        recAlertRes,
        topIPRes,
        topUserRes,
        topIndRes,
      ] = await Promise.all([
        fetchDashboardSummary(queryParams),
        fetchDashboardIncidentTrend(queryParams),
        fetchDashboardIncidents(queryParams),
        fetchDashboardAlerts(queryParams),
        fetchDashboardML(queryParams),
        fetchDashboardThreatIntel(queryParams),
        fetchDashboardResponse(queryParams),
        fetchSOCHealth(),
        fetchRecentIncidents(10),
        fetchRecentAlerts(10),
        fetchTopSourceIPs({ time_range: timeRange, limit: 5 }),
        fetchTopUsers({ time_range: timeRange, limit: 5 }),
        fetchTopIndicators({ time_range: timeRange, limit: 5 }),
      ]);

      if (sumRes.success) setSummary(sumRes.data);
      if (trendRes.success) setIncidentTrend(trendRes.data);
      if (incRes.success) setIncidentAnalytics(incRes.data);
      if (alertRes.success) setAlertAnalytics(alertRes.data);
      if (mlRes.success) setMlAnalytics(mlRes.data);
      if (tiRes.success) setThreatAnalytics(tiRes.data);
      if (respRes.success) setResponseAnalytics(respRes.data);
      if (healthRes.success) setSocHealth(healthRes.data);
      if (recIncRes.success) setRecentIncidents(recIncRes.data);
      if (recAlertRes.success) setRecentAlerts(recAlertRes.data);
      if (topIPRes.success) setTopIPs(topIPRes.data);
      if (topUserRes.success) setTopUsers(topUserRes.data);
      if (topIndRes.success) setTopIndicators(topIndRes.data);
    } catch (err) {
      setError('Failed to refresh SOC Dashboard analytics data.');
    } finally {
      setLoading(false);
    }
  }, [timeRange, severityFilter, statusFilter]);

  // Initial load and Auto-Refresh timer
  useEffect(() => {
    loadDashboardData();
  }, [loadDashboardData]);

  useEffect(() => {
    if (autoRefreshInterval === 'off') return;
    const msMap = { '30s': 30000, '60s': 60000, '5m': 300000 };
    const intervalMs = msMap[autoRefreshInterval] || 30000;

    const timer = setInterval(() => {
      loadDashboardData();
    }, intervalMs);

    return () => clearInterval(timer);
  }, [autoRefreshInterval, loadDashboardData]);

  // Create Historical Snapshot
  const handleCreateSnapshot = async () => {
    setCreatingSnapshot(true);
    setSnapshotMsg(null);
    const res = await createReportSnapshot({
      title: `SOC Snapshot — ${new Date().toLocaleString()}`,
      time_range: timeRange,
    });
    setCreatingSnapshot(false);
    if (res.success) {
      setSnapshotMsg(`Report snapshot #${res.data.id} created successfully!`);
      setTimeout(() => setSnapshotMsg(null), 4000);
    }
  };

  // Severity Badge Helper
  const severityBadge = (sev) => {
    const s = (sev || '').toLowerCase();
    if (s === 'critical') return 'bg-red-500/20 border-red-500/50 text-red-400 font-extrabold';
    if (s === 'high') return 'bg-rose-500/15 border-rose-500/40 text-rose-400 font-bold';
    if (s === 'medium') return 'bg-amber-500/15 border-amber-500/40 text-amber-400 font-bold';
    return 'bg-blue-500/15 border-blue-500/40 text-blue-400';
  };

  const healthBadge = (st) => {
    const s = (st || '').toLowerCase();
    if (s === 'healthy' || s === 'available') return 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30';
    if (s === 'degraded') return 'bg-amber-500/20 text-amber-400 border-amber-500/30';
    if (s === 'disabled') return 'bg-slate-800 text-slate-400 border-slate-700';
    return 'bg-red-500/20 text-red-400 border-red-500/30';
  };

  return (
    <div className="space-y-8 font-sans">
      {/* Top Header & Controls Bar */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-center space-x-3">
            <div className="p-3 bg-cyan-500/10 border border-cyan-500/30 rounded-xl text-cyan-400">
              <LayoutDashboard className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-wider text-slate-100">
                SOC COMMAND DASHBOARD
              </h1>
              <p className="text-xs text-slate-400">
                Real-Time Security Posture, Analytics, Trends & Component Health
              </p>
            </div>
          </div>

          {/* Action Bar Controls */}
          <div className="flex flex-wrap items-center gap-3">
            <button
              onClick={handleCreateSnapshot}
              disabled={creatingSnapshot}
              className="px-4 py-2 bg-amber-600 hover:bg-amber-500 text-white font-bold text-xs rounded-xl shadow-lg transition-colors flex items-center space-x-2 border border-amber-500/30"
            >
              <FileSpreadsheet className="w-4 h-4" />
              <span>{creatingSnapshot ? 'Saving Snapshot...' : 'Save Report Snapshot'}</span>
            </button>

            <button
              onClick={() => loadDashboardData()}
              disabled={loading}
              className="p-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded-xl transition-colors border border-slate-700"
              title="Refresh Dashboard Data"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            </button>
          </div>
        </div>

        {/* Filters and Preset Controls Row */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-800 text-xs">
          {/* Time Range Selector */}
          <div className="flex items-center space-x-2">
            <span className="text-slate-400 flex items-center space-x-1">
              <Clock className="w-3.5 h-3.5 text-cyan-400" />
              <span>Time Range:</span>
            </span>
            <div className="flex space-x-1 bg-[#0a0d14] p-1 rounded-lg border border-slate-800">
              {[
                { id: 'last_1_hour', label: '1H' },
                { id: 'last_6_hours', label: '6H' },
                { id: 'last_24_hours', label: '24H' },
                { id: 'last_7_days', label: '7D' },
                { id: 'last_30_days', label: '30D' },
              ].map((p) => (
                <button
                  key={p.id}
                  onClick={() => setTimeRange(p.id)}
                  className={`px-2.5 py-1 rounded text-[11px] transition-colors ${
                    timeRange === p.id
                      ? 'bg-cyan-500/20 text-cyan-400 font-bold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          {/* Global Severity Filter */}
          <div className="flex items-center space-x-2">
            <span className="text-slate-400 flex items-center space-x-1">
              <Filter className="w-3.5 h-3.5 text-cyan-400" />
              <span>Severity:</span>
            </span>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="bg-[#0a0d14] border border-slate-800 rounded-lg px-2.5 py-1 text-slate-200 focus:outline-none text-[11px]"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          {/* Auto Refresh Interval */}
          <div className="flex items-center space-x-2">
            <span className="text-slate-400 flex items-center space-x-1">
              <Radio className="w-3.5 h-3.5 text-emerald-400 animate-pulse" />
              <span>Auto Refresh:</span>
            </span>
            <select
              value={autoRefreshInterval}
              onChange={(e) => setAutoRefreshInterval(e.target.value)}
              className="bg-[#0a0d14] border border-slate-800 rounded-lg px-2.5 py-1 text-slate-200 focus:outline-none text-[11px]"
            >
              <option value="30s">30 Seconds</option>
              <option value="60s">1 Minute</option>
              <option value="5m">5 Minutes</option>
              <option value="off">Off</option>
            </select>
          </div>
        </div>

        {snapshotMsg && (
          <div className="p-3 bg-emerald-500/10 border border-emerald-500/30 rounded-xl text-emerald-400 text-xs">
            {snapshotMsg}
          </div>
        )}
      </div>

      {error && (
        <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400 text-xs">
          {error}
        </div>
      )}

      {/* KPI Cards Grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-4">
        {/* Total Events */}
        <div className="bg-[#121824] border border-slate-800 rounded-xl p-4 shadow-lg space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Total Events</span>
            <Activity className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-extrabold text-white">
            {summary ? summary.total_events.toLocaleString() : '...'}
          </div>
        </div>

        {/* Rule Alerts */}
        <div className="bg-[#121824] border border-slate-800 rounded-xl p-4 shadow-lg space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Rule Alerts</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-extrabold text-amber-400">
            {summary ? summary.total_alerts.toLocaleString() : '...'}
          </div>
        </div>

        {/* Total Incidents */}
        <div className="bg-[#121824] border border-slate-800 rounded-xl p-4 shadow-lg space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Incidents</span>
            <FolderOpen className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-extrabold text-white">
            {summary ? summary.total_incidents : '...'}
          </div>
        </div>

        {/* Critical Incidents */}
        <div className="bg-[#121824] border border-red-500/30 rounded-xl p-4 shadow-lg space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Critical</span>
            <ShieldAlert className="w-4 h-4 text-red-400" />
          </div>
          <div className="text-2xl font-extrabold text-red-400">
            {summary ? summary.critical_incidents : '...'}
          </div>
        </div>

        {/* ML Anomalies */}
        <div className="bg-[#121824] border border-purple-500/30 rounded-xl p-4 shadow-lg space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>ML Anomalies</span>
            <BrainCircuit className="w-4 h-4 text-purple-400" />
          </div>
          <div className="text-2xl font-extrabold text-purple-400">
            {summary ? summary.ml_anomalies : '...'}
          </div>
        </div>

        {/* Threat Matches */}
        <div className="bg-[#121824] border border-rose-500/30 rounded-xl p-4 shadow-lg space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Threat Matches</span>
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-extrabold text-rose-400">
            {summary ? summary.threat_matches : '...'}
          </div>
        </div>

        {/* SOAR Plans */}
        <div className="bg-[#121824] border border-amber-500/30 rounded-xl p-4 shadow-lg space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>SOAR Plans</span>
            <Zap className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-extrabold text-amber-400">
            {summary ? summary.response_plans : '...'}
          </div>
        </div>
      </div>

      {/* Security Performance Metrics (MTTD, MTTR, False Positive Rate) */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-bold uppercase tracking-wider text-cyan-400">Mean Time To Detect (MTTD)</span>
            <Clock className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-3xl font-extrabold text-white">
            {summary && summary.mttd_seconds !== null ? `${summary.mttd_seconds}s` : 'N/A'}
          </div>
          <p className="text-[11px] text-slate-400">Average time from earliest event to incident creation.</p>
        </div>

        <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-bold uppercase tracking-wider text-amber-400">Mean Time To Respond (MTTR)</span>
            <Zap className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-3xl font-extrabold text-amber-400">
            {summary && summary.mttr_seconds !== null ? `${summary.mttr_seconds}s` : 'N/A'}
          </div>
          <p className="text-[11px] text-slate-400">Average time from incident creation to initial SOAR plan.</p>
        </div>

        <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-2">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-bold uppercase tracking-wider text-emerald-400">False Positive Rate</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-3xl font-extrabold text-emerald-400">
            {summary ? `${summary.false_positive_rate}%` : '0.0%'}
          </div>
          <p className="text-[11px] text-slate-400">Percentage of resolved incidents flagged as false positives.</p>
        </div>
      </div>

      {/* Detection Pipeline Funnel & Severity Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Detection Pipeline Funnel */}
        <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center space-x-2">
            <Layers className="w-4 h-4 text-cyan-400" />
            <span>Detection Pipeline Funnel</span>
          </h2>
          <div className="space-y-3 pt-2 text-xs">
            <div className="flex items-center justify-between p-3 bg-slate-900/80 rounded-xl border border-slate-800">
              <span className="text-slate-300 font-bold">1. Security Events Ingested</span>
              <span className="text-cyan-400 font-extrabold text-sm">
                {summary ? summary.total_events.toLocaleString() : 0}
              </span>
            </div>
            <div className="flex justify-center text-slate-600">↓</div>
            <div className="flex items-center justify-between p-3 bg-slate-900/80 rounded-xl border border-amber-500/30">
              <span className="text-slate-300 font-bold">2. Rule Alerts Generated</span>
              <span className="text-amber-400 font-extrabold text-sm">
                {summary ? summary.total_alerts.toLocaleString() : 0}
              </span>
            </div>
            <div className="flex justify-center text-slate-600">↓</div>
            <div className="flex items-center justify-between p-3 bg-slate-900/80 rounded-xl border border-rose-500/30">
              <span className="text-slate-300 font-bold">3. Correlated Incidents</span>
              <span className="text-rose-400 font-extrabold text-sm">
                {summary ? summary.total_incidents : 0}
              </span>
            </div>
            <div className="flex justify-center text-slate-600">↓</div>
            <div className="flex items-center justify-between p-3 bg-slate-900/80 rounded-xl border border-emerald-500/30">
              <span className="text-slate-300 font-bold">4. Confirmed Active Incidents</span>
              <span className="text-emerald-400 font-extrabold text-sm">
                {summary ? summary.open_incidents : 0}
              </span>
            </div>
          </div>
        </div>

        {/* Severity Distribution */}
        <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center space-x-2">
            <TrendingUp className="w-4 h-4 text-cyan-400" />
            <span>Incident Severity Distribution</span>
          </h2>
          {incidentAnalytics ? (
            <div className="space-y-4 pt-2 text-xs">
              <div>
                <div className="flex justify-between mb-1">
                  <span className="text-red-400 font-bold">Critical</span>
                  <span className="text-slate-300 font-bold">{incidentAnalytics.by_severity.critical || 0}</span>
                </div>
                <div className="w-full bg-slate-800 h-2.5 rounded-full overflow-hidden">
                  <div
                    className="bg-red-500 h-full rounded-full transition-all duration-500"
                    style={{
                      width: `${
                        incidentAnalytics.total > 0
                          ? ((incidentAnalytics.by_severity.critical || 0) / incidentAnalytics.total) * 100
                          : 0
                      }%`,
                    }}
                  ></div>
                </div>
              </div>

              <div>
                <div className="flex justify-between mb-1">
                  <span className="text-rose-400 font-bold">High</span>
                  <span className="text-slate-300 font-bold">{incidentAnalytics.by_severity.high || 0}</span>
                </div>
                <div className="w-full bg-slate-800 h-2.5 rounded-full overflow-hidden">
                  <div
                    className="bg-rose-500 h-full rounded-full transition-all duration-500"
                    style={{
                      width: `${
                        incidentAnalytics.total > 0
                          ? ((incidentAnalytics.by_severity.high || 0) / incidentAnalytics.total) * 100
                          : 0
                      }%`,
                    }}
                  ></div>
                </div>
              </div>

              <div>
                <div className="flex justify-between mb-1">
                  <span className="text-amber-400 font-bold">Medium</span>
                  <span className="text-slate-300 font-bold">{incidentAnalytics.by_severity.medium || 0}</span>
                </div>
                <div className="w-full bg-slate-800 h-2.5 rounded-full overflow-hidden">
                  <div
                    className="bg-amber-500 h-full rounded-full transition-all duration-500"
                    style={{
                      width: `${
                        incidentAnalytics.total > 0
                          ? ((incidentAnalytics.by_severity.medium || 0) / incidentAnalytics.total) * 100
                          : 0
                      }%`,
                    }}
                  ></div>
                </div>
              </div>

              <div>
                <div className="flex justify-between mb-1">
                  <span className="text-blue-400 font-bold">Low</span>
                  <span className="text-slate-300 font-bold">{incidentAnalytics.by_severity.low || 0}</span>
                </div>
                <div className="w-full bg-slate-800 h-2.5 rounded-full overflow-hidden">
                  <div
                    className="bg-blue-500 h-full rounded-full transition-all duration-500"
                    style={{
                      width: `${
                        incidentAnalytics.total > 0
                          ? ((incidentAnalytics.by_severity.low || 0) / incidentAnalytics.total) * 100
                          : 0
                      }%`,
                    }}
                  ></div>
                </div>
              </div>
            </div>
          ) : (
            <div className="text-xs text-slate-500 py-6 text-center">Loading severity distribution...</div>
          )}
        </div>
      </div>

      {/* System Component Health Grid */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
        <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center space-x-2">
          <Server className="w-4 h-4 text-cyan-400" />
          <span>SOC Assistant Engine Component Health Status</span>
        </h2>
        {socHealth ? (
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-9 gap-3 text-xs">
            {Object.entries(socHealth).map(([comp, st]) => (
              <div key={comp} className="p-3 bg-[#0a0d14] border border-slate-800 rounded-xl space-y-1 text-center">
                <div className="text-[10px] text-slate-400 uppercase font-bold truncate">{comp.replace('_', ' ')}</div>
                <span className={`px-2 py-0.5 rounded text-[10px] uppercase border inline-block font-extrabold ${healthBadge(st)}`}>
                  {st}
                </span>
              </div>
            ))}
          </div>
        ) : (
          <div className="text-xs text-slate-500 py-4 text-center">Loading component health...</div>
        )}
      </div>

      {/* Tables Grid: Recent Incidents & Recent Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Recent Incidents Table */}
        <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center space-x-2">
              <FolderOpen className="w-4 h-4 text-cyan-400" />
              <span>Recent Security Incidents</span>
            </h2>
            <button
              onClick={() => navigate('/incidents')}
              className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center space-x-1"
            >
              <span>View All</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          </div>

          <div className="overflow-x-auto text-xs">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px]">
                  <th className="pb-2 font-bold">Case</th>
                  <th className="pb-2 font-bold">Title</th>
                  <th className="pb-2 font-bold">Severity</th>
                  <th className="pb-2 font-bold">Status</th>
                  <th className="pb-2 font-bold">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {recentIncidents.map((inc) => (
                  <tr key={inc.incident_id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-2.5 font-bold text-cyan-400">{inc.case_number}</td>
                    <td className="py-2.5 font-bold text-slate-200 max-w-[160px] truncate">{inc.title}</td>
                    <td className="py-2.5">
                      <span className={`px-2 py-0.5 rounded text-[10px] uppercase border ${severityBadge(inc.severity)}`}>
                        {inc.severity}
                      </span>
                    </td>
                    <td className="py-2.5 text-slate-300 font-bold uppercase text-[10px]">{inc.status}</td>
                    <td className="py-2.5">
                      <button
                        onClick={() => navigate(`/incidents/${inc.incident_id}`)}
                        className="px-2 py-1 bg-cyan-500/15 text-cyan-400 hover:bg-cyan-500/30 rounded transition-colors flex items-center space-x-1"
                      >
                        <Eye className="w-3 h-3" />
                        <span>Inspect</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Recent Alerts Table */}
        <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center space-x-2">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
              <span>Recent Rule Detection Alerts</span>
            </h2>
          </div>

          <div className="overflow-x-auto text-xs">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px]">
                  <th className="pb-2 font-bold">Alert ID</th>
                  <th className="pb-2 font-bold">Rule ID</th>
                  <th className="pb-2 font-bold">Severity</th>
                  <th className="pb-2 font-bold">Status</th>
                  <th className="pb-2 font-bold">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {recentAlerts.map((al) => (
                  <tr key={al.alert_id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-2.5 font-bold text-amber-400">ALT-{al.alert_id}</td>
                    <td className="py-2.5 font-bold text-slate-200">{al.rule_id}</td>
                    <td className="py-2.5">
                      <span className={`px-2 py-0.5 rounded text-[10px] uppercase border ${severityBadge(al.severity)}`}>
                        {al.severity}
                      </span>
                    </td>
                    <td className="py-2.5 text-slate-300 font-bold uppercase text-[10px]">{al.status}</td>
                    <td className="py-2.5 text-slate-400 text-[10px]">
                      {new Date(al.created_at).toLocaleTimeString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
