import React, { useState, useEffect, useCallback } from 'react';
import {
  runDetection,
  runSingleRule,
  fetchRules,
  fetchAlerts,
  fetchAlertById,
  updateAlertStatus,
  fetchAlertStatistics,
} from '../services/api';
import {
  ShieldAlert,
  Play,
  RefreshCw,
  Sliders,
  Filter,
  CheckCircle2,
  AlertOctagon,
  AlertTriangle,
  Info,
  ChevronLeft,
  ChevronRight,
  Eye,
  FileText,
} from 'lucide-react';

export const Detection = () => {
  // Detection Execution State
  const [running, setRunning] = useState(false);
  const [runResult, setRunResult] = useState(null);
  const [runError, setRunError] = useState(null);

  // Detection Rules & Statistics State
  const [rules, setRules] = useState([]);
  const [stats, setStats] = useState({
    total_alerts: 0,
    new: 0,
    acknowledged: 0,
    investigating: 0,
    resolved: 0,
    false_positive: 0,
    by_severity: { critical: 0, high: 0, medium: 0, low: 0 },
  });

  // Alerts Table State
  const [alerts, setAlerts] = useState([]);
  const [loadingAlerts, setLoadingAlerts] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(25);
  const [totalPages, setTotalPages] = useState(1);
  const [totalAlertsCount, setTotalAlertsCount] = useState(0);

  // Filters State
  const [filters, setFilters] = useState({
    severity: '',
    status: '',
    rule_id: '',
    username: '',
    source_ip: '',
  });

  // Selected Alert Detail & Rule Explanation Modal State
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [updatingStatus, setUpdatingStatus] = useState(false);

  // Load Rules & Statistics
  const loadRulesAndStats = useCallback(async () => {
    const rulesRes = await fetchRules();
    if (rulesRes.success && rulesRes.data) {
      setRules(rulesRes.data);
    }
    const statsRes = await fetchAlertStatistics();
    if (statsRes.success && statsRes.data) {
      setStats(statsRes.data);
    }
  }, []);

  // Load Paginated Alerts
  const loadAlerts = useCallback(async () => {
    setLoadingAlerts(true);
    const queryParams = { page, page_size: pageSize };
    if (filters.severity) queryParams.severity = filters.severity;
    if (filters.status) queryParams.status = filters.status;
    if (filters.rule_id) queryParams.rule_id = filters.rule_id;
    if (filters.username.trim()) queryParams.username = filters.username.trim();
    if (filters.source_ip.trim()) queryParams.source_ip = filters.source_ip.trim();

    const res = await fetchAlerts(queryParams);
    if (res.success && res.data) {
      setAlerts(res.data.items || []);
      setTotalPages(res.data.total_pages || 1);
      setTotalAlertsCount(res.data.total || 0);
    }
    setLoadingAlerts(false);
  }, [page, pageSize, filters]);

  useEffect(() => {
    loadRulesAndStats();
    loadAlerts();
  }, [loadRulesAndStats, loadAlerts]);

  // Trigger Run All Detection Rules
  const handleRunAllRules = async () => {
    setRunning(true);
    setRunError(null);
    setRunResult(null);

    const res = await runDetection(1000);
    setRunning(false);

    if (res.success && res.data) {
      setRunResult(res.data);
      loadRulesAndStats();
      setPage(1);
      loadAlerts();
    } else {
      setRunError(res.error || 'Failed to execute detection engine.');
    }
  };

  // Trigger Single Rule Execution
  const handleRunSingleRule = async (ruleId) => {
    setRunning(true);
    setRunError(null);
    setRunResult(null);

    const res = await runSingleRule(ruleId, 1000);
    setRunning(false);

    if (res.success && res.data) {
      setRunResult(res.data);
      loadRulesAndStats();
      setPage(1);
      loadAlerts();
    } else {
      setRunError(res.error || `Failed to execute rule ${ruleId}.`);
    }
  };

  // Open Alert Detail Inspector
  const handleInspectAlert = async (alertId) => {
    setLoadingDetail(true);
    const res = await fetchAlertById(alertId);
    setLoadingDetail(false);
    if (res.success && res.data) {
      setSelectedAlert(res.data);
    }
  };

  // Update Alert Status
  const handleStatusChange = async (targetStatus) => {
    if (!selectedAlert) return;
    setUpdatingStatus(true);
    const res = await updateAlertStatus(selectedAlert.id, targetStatus, `Status updated to ${targetStatus} from UI`);
    setUpdatingStatus(false);
    if (res.success && res.data) {
      setSelectedAlert((prev) => ({ ...prev, status: res.data.status }));
      loadRulesAndStats();
      loadAlerts();
    }
  };

  const handleFilterChange = (e) => {
    const { name, value } = e.target;
    setFilters((prev) => ({ ...prev, [name]: value }));
  };

  const handleApplyFilters = (e) => {
    e.preventDefault();
    setPage(1);
    loadAlerts();
  };

  const handleClearFilters = () => {
    setFilters({
      severity: '',
      status: '',
      rule_id: '',
      username: '',
      source_ip: '',
    });
    setPage(1);
  };

  // Severity Colors
  const severityBadge = (sev) => {
    const s = (sev || '').toLowerCase();
    if (s === 'critical') return 'bg-red-500/20 border-red-500/50 text-red-400 font-extrabold animate-pulse';
    if (s === 'high') return 'bg-rose-500/15 border-rose-500/40 text-rose-400 font-bold';
    if (s === 'medium') return 'bg-amber-500/15 border-amber-500/40 text-amber-400 font-bold';
    return 'bg-blue-500/15 border-blue-500/40 text-blue-400';
  };

  // Status Colors
  const statusBadge = (st) => {
    const s = (st || '').toLowerCase();
    if (s === 'new') return 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400 font-bold';
    if (s === 'acknowledged') return 'bg-purple-500/15 border-purple-500/40 text-purple-400';
    if (s === 'investigating') return 'bg-indigo-500/15 border-indigo-500/40 text-indigo-400';
    if (s === 'resolved') return 'bg-emerald-500/15 border-emerald-500/40 text-emerald-400 font-bold';
    if (s === 'false_positive') return 'bg-slate-700/40 border-slate-600 text-slate-400';
    return 'bg-slate-800 text-slate-300';
  };

  return (
    <div className="space-y-8">
      {/* Top Banner Header */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl flex items-center justify-between">
        <div>
          <div className="inline-flex items-center space-x-2 px-3 py-1 bg-amber-500/10 border border-amber-500/30 rounded-full text-amber-400 text-xs font-sans mb-2">
            <ShieldAlert className="w-3.5 h-3.5" />
            <span>MODULE 4 — DETERMINISTIC RULE-BASED THREAT DETECTION</span>
          </div>
          <h1 className="text-2xl font-bold text-white font-sans">
            Rule-Based Threat Detection & Alert Engine
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Pluggable, explainable detection rules producing security alerts with linked evidence.
          </p>
        </div>

        <div className="flex items-center space-x-3 font-sans">
          <button
            onClick={handleRunAllRules}
            disabled={running}
            className="px-5 py-2.5 bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-slate-950 font-bold text-xs rounded-lg transition-colors flex items-center space-x-2 shadow-lg glow-amber"
          >
            {running ? (
              <RefreshCw className="w-4 h-4 animate-spin text-slate-950" />
            ) : (
              <Play className="w-4 h-4 text-slate-950 fill-current" />
            )}
            <span>Run All Detection Rules</span>
          </button>
        </div>
      </div>

      {/* Detection Execution Summary Results */}
      {runResult && (
        <div className="p-4 bg-amber-500/10 border border-amber-500/30 rounded-xl font-sans text-xs text-slate-200 flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <CheckCircle2 className="w-5 h-5 text-amber-400" />
            <div>
              <span className="font-bold text-amber-400">Detection Engine Run Completed</span>
              <p className="text-[11px] text-slate-400">
                Executed {runResult.rules_executed} rules against {runResult.events_analyzed} processed events.
              </p>
            </div>
          </div>
          <div className="flex items-center space-x-4 text-slate-300 font-bold">
            <div>Alerts Created: <span className="text-amber-400">{runResult.alerts_created}</span></div>
            <div>Alerts Updated: <span className="text-cyan-400">{runResult.alerts_updated}</span></div>
          </div>
        </div>
      )}

      {runError && (
        <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-xl text-xs font-sans text-red-400">
          {runError}
        </div>
      )}

      {/* Statistics & Severity Metrics Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-4 font-sans text-xs">
        <div className="p-4 bg-[#121824] border border-slate-800 rounded-xl">
          <span className="text-slate-500 block text-[11px] uppercase">Total Alerts</span>
          <span className="text-2xl font-bold text-slate-100">{stats.total_alerts}</span>
        </div>
        <div className="p-4 bg-cyan-500/10 border border-cyan-500/30 rounded-xl">
          <span className="text-cyan-400 block text-[11px] uppercase font-bold">New</span>
          <span className="text-2xl font-bold text-cyan-400">{stats.new}</span>
        </div>
        <div className="p-4 bg-purple-500/10 border border-purple-500/30 rounded-xl">
          <span className="text-purple-400 block text-[11px] uppercase">Acknowledged</span>
          <span className="text-2xl font-bold text-purple-400">{stats.acknowledged}</span>
        </div>
        <div className="p-4 bg-indigo-500/10 border border-indigo-500/30 rounded-xl">
          <span className="text-indigo-400 block text-[11px] uppercase">Investigating</span>
          <span className="text-2xl font-bold text-indigo-400">{stats.investigating}</span>
        </div>
        <div className="p-4 bg-rose-500/10 border border-rose-500/30 rounded-xl">
          <span className="text-rose-400 block text-[11px] uppercase font-bold">High Severity</span>
          <span className="text-2xl font-bold text-rose-400">{stats.by_severity?.high || 0}</span>
        </div>
        <div className="p-4 bg-emerald-500/10 border border-emerald-500/30 rounded-xl">
          <span className="text-emerald-400 block text-[11px] uppercase">Resolved</span>
          <span className="text-2xl font-bold text-emerald-400">{stats.resolved}</span>
        </div>
      </div>

      {/* Detection Rules Registry Table */}
      <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-4">
        <h2 className="text-sm font-bold text-slate-100 uppercase tracking-wide flex items-center space-x-2 font-sans">
          <Sliders className="w-4 h-4 text-amber-400" />
          <span>Active Detection Rule Registry ({rules.length} Rules)</span>
        </h2>

        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left border-collapse font-sans text-xs">
            <thead>
              <tr className="bg-[#0a0d14] border-b border-slate-800 text-slate-400 uppercase">
                <th className="p-3">Rule ID</th>
                <th className="p-3">Rule Name</th>
                <th className="p-3">Severity</th>
                <th className="p-3">Condition & Threshold</th>
                <th className="p-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-[#121824]">
              {rules.map((r) => (
                <tr key={r.rule_id} className="hover:bg-slate-800/40 transition-colors">
                  <td className="p-3 font-bold text-amber-400">{r.rule_id}</td>
                  <td className="p-3 font-medium text-slate-200">{r.name}</td>
                  <td className="p-3">
                    <span className={`px-2 py-0.5 rounded text-[10px] uppercase border ${severityBadge(r.severity)}`}>
                      {r.severity}
                    </span>
                  </td>
                  <td className="p-3 text-slate-400">{r.threshold_summary}</td>
                  <td className="p-3 text-right">
                    <button
                      onClick={() => handleRunSingleRule(r.rule_id)}
                      disabled={running}
                      className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-amber-400 rounded text-[11px] transition-colors flex items-center space-x-1 ml-auto"
                    >
                      <Play className="w-3 h-3 fill-current" />
                      <span>Run Rule</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Filterable Security Alerts Table */}
      <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="flex items-center space-x-3">
            <Filter className="w-5 h-5 text-amber-400" />
            <div>
              <h2 className="text-lg font-bold font-mono text-slate-100 uppercase tracking-wide">
                Security Alerts Dashboard
              </h2>
              <p className="text-xs text-slate-400">Deterministic alerts generated from rules with supporting evidence</p>
            </div>
          </div>

          <button
            onClick={() => loadAlerts()}
            disabled={loadingAlerts}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-xs rounded-lg transition-colors flex items-center space-x-2"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingAlerts ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>

        {/* Filter Form */}
        <form onSubmit={handleApplyFilters} className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-5 gap-4">
          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1">Severity</label>
            <select
              name="severity"
              value={filters.severity}
              onChange={handleFilterChange}
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:border-amber-500 focus:outline-none"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1">Status</label>
            <select
              name="status"
              value={filters.status}
              onChange={handleFilterChange}
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:border-amber-500 focus:outline-none"
            >
              <option value="">All Statuses</option>
              <option value="new">New</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False Positive</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1">Rule ID</label>
            <input
              type="text"
              name="rule_id"
              value={filters.rule_id}
              onChange={handleFilterChange}
              placeholder="e.g. BRUTE_FORCE_001"
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:border-amber-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1">Username / IP</label>
            <input
              type="text"
              name="username"
              value={filters.username}
              onChange={handleFilterChange}
              placeholder="e.g. rahul or IP"
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:border-amber-500 focus:outline-none"
            />
          </div>

          <div className="flex items-end space-x-2">
            <button
              type="submit"
              className="flex-1 px-3 py-1.5 bg-amber-500 hover:bg-amber-400 text-slate-950 font-mono text-xs font-bold rounded-lg transition-colors"
            >
              Apply Filter
            </button>
            <button
              type="button"
              onClick={handleClearFilters}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-400 font-mono text-xs rounded-lg transition-colors"
            >
              Reset
            </button>
          </div>
        </form>

        {/* Security Alerts Table */}
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left border-collapse font-sans text-xs">
            <thead>
              <tr className="bg-[#0a0d14] border-b border-slate-800 text-slate-400 uppercase">
                <th className="p-3">Severity</th>
                <th className="p-3">Rule ID</th>
                <th className="p-3">Title</th>
                <th className="p-3">User</th>
                <th className="p-3">Source IP</th>
                <th className="p-3">Status</th>
                <th className="p-3">Events</th>
                <th className="p-3">Last Seen</th>
                <th className="p-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-[#121824]">
              {loadingAlerts ? (
                <tr>
                  <td colSpan="9" className="p-8 text-center text-slate-500">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-amber-400" />
                    Fetching security alerts...
                  </td>
                </tr>
              ) : alerts.length === 0 ? (
                <tr>
                  <td colSpan="9" className="p-8 text-center text-slate-500">
                    No security alerts found. Run detection rules to evaluate security events.
                  </td>
                </tr>
              ) : (
                alerts.map((alt) => (
                  <tr
                    key={alt.id}
                    onClick={() => handleInspectAlert(alt.id)}
                    className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                  >
                    <td className="p-3">
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] uppercase border ${severityBadge(alt.severity)}`}>
                        {alt.severity}
                      </span>
                    </td>
                    <td className="p-3 text-amber-400 font-bold">{alt.rule_id}</td>
                    <td className="p-3 font-medium text-slate-100">{alt.title}</td>
                    <td className="p-3 text-slate-300">{alt.username || '—'}</td>
                    <td className="p-3 text-slate-300">{alt.source_ip || '—'}</td>
                    <td className="p-3">
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] uppercase border ${statusBadge(alt.status)}`}>
                        {alt.status}
                      </span>
                    </td>
                    <td className="p-3 font-bold text-slate-200">{alt.event_count}</td>
                    <td className="p-3 text-slate-400 whitespace-nowrap">
                      {new Date(alt.last_seen).toLocaleString()}
                    </td>
                    <td className="p-3 text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleInspectAlert(alt.id);
                        }}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-amber-400 rounded text-[11px] font-mono flex items-center space-x-1 ml-auto"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        <span>Inspect Alert</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination Controls */}
        <div className="flex items-center justify-between text-xs font-sans text-slate-400 pt-2">
          <div>
            Showing Page <span className="text-slate-200 font-bold">{page}</span> of{' '}
            <span className="text-slate-200 font-bold">{totalPages}</span> ({totalAlertsCount} total alerts)
          </div>

          <div className="flex items-center space-x-2">
            <button
              onClick={() => setPage((p) => Math.max(p - 1, 1))}
              disabled={page <= 1 || loadingAlerts}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 rounded text-slate-300"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="px-2">{page} / {totalPages}</span>
            <button
              onClick={() => setPage((p) => Math.min(p + 1, totalPages))}
              disabled={page >= totalPages || loadingAlerts}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 rounded text-slate-300"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Alert Detail & Rule Explanation Modal */}
      {selectedAlert && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-5xl w-full max-h-[90vh] overflow-y-auto shadow-2xl p-6 font-sans space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div>
                <div className="flex items-center space-x-2">
                  <span className={`px-2.5 py-0.5 rounded text-xs uppercase border ${severityBadge(selectedAlert.severity)}`}>
                    {selectedAlert.severity} SEVERITY
                  </span>
                  <span className="text-xs text-amber-400 font-bold">ALERT #{selectedAlert.id} — {selectedAlert.rule_id}</span>
                </div>
                <h3 className="text-xl font-bold text-white mt-1">
                  {selectedAlert.title}
                </h3>
              </div>
              <button
                onClick={() => setSelectedAlert(null)}
                className="p-2 text-slate-400 hover:text-white rounded-lg bg-slate-800"
              >
                ✕
              </button>
            </div>

            {/* Quick Status Action Bar */}
            <div className="p-3 bg-[#0a0d14] rounded-xl border border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-center space-x-2">
                <span className="text-slate-400">Current Status:</span>
                <span className={`px-2 py-0.5 rounded text-[11px] uppercase border ${statusBadge(selectedAlert.status)}`}>
                  {selectedAlert.status}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <span className="text-slate-500 text-[11px]">Transition Status:</span>
                <button
                  onClick={() => handleStatusChange('acknowledged')}
                  disabled={updatingStatus}
                  className="px-2.5 py-1 bg-purple-500/20 hover:bg-purple-500/30 text-purple-300 border border-purple-500/40 rounded"
                >
                  Acknowledge
                </button>
                <button
                  onClick={() => handleStatusChange('investigating')}
                  disabled={updatingStatus}
                  className="px-2.5 py-1 bg-indigo-500/20 hover:bg-indigo-500/30 text-indigo-300 border border-indigo-500/40 rounded"
                >
                  Investigate
                </button>
                <button
                  onClick={() => handleStatusChange('resolved')}
                  disabled={updatingStatus}
                  className="px-2.5 py-1 bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40 rounded font-bold"
                >
                  Resolve
                </button>
                <button
                  onClick={() => handleStatusChange('false_positive')}
                  disabled={updatingStatus}
                  className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-400 border border-slate-700 rounded"
                >
                  Mark False Positive
                </button>
              </div>
            </div>

            {/* 1. What Happened? */}
            <div className="p-4 bg-slate-900/60 rounded-xl border border-slate-800 space-y-2">
              <h4 className="text-xs font-bold text-amber-400 uppercase tracking-wider flex items-center space-x-2">
                <Info className="w-4 h-4" />
                <span>1. What Happened?</span>
              </h4>
              <p className="text-xs text-slate-200 leading-relaxed">
                {selectedAlert.description}
              </p>
            </div>

            {/* 2. Why Was It Detected? */}
            <div className="p-4 bg-slate-900/60 rounded-xl border border-slate-800 space-y-2">
              <h4 className="text-xs font-bold text-amber-400 uppercase tracking-wider flex items-center space-x-2">
                <ShieldAlert className="w-4 h-4" />
                <span>2. Why Was It Detected? (Rule Explanation)</span>
              </h4>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs pt-1">
                <div className="p-2.5 bg-[#0a0d14] rounded border border-slate-800">
                  <span className="text-slate-500 block text-[11px]">Triggered Rule</span>
                  <span className="text-amber-400 font-bold">{selectedAlert.rule_id} ({selectedAlert.rule_name})</span>
                </div>
                <div className="p-2.5 bg-[#0a0d14] rounded border border-slate-800">
                  <span className="text-slate-500 block text-[11px]">Observed Events</span>
                  <span className="text-slate-200 font-bold">{selectedAlert.event_count} Security Event(s)</span>
                </div>
                <div className="p-2.5 bg-[#0a0d14] rounded border border-slate-800">
                  <span className="text-slate-500 block text-[11px]">Deterministic Confidence</span>
                  <span className="text-emerald-400 font-bold">{(selectedAlert.confidence * 100).toFixed(0)}% Rule Match</span>
                </div>
              </div>
            </div>

            {/* 3. Evidence Details */}
            <div className="p-4 bg-slate-900/60 rounded-xl border border-slate-800 space-y-2">
              <h4 className="text-xs font-bold text-amber-400 uppercase tracking-wider flex items-center space-x-2">
                <FileText className="w-4 h-4" />
                <span>3. Supporting Evidence Payload</span>
              </h4>
              <pre className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800 text-[11px] text-cyan-300 overflow-x-auto">
                {JSON.stringify(selectedAlert.evidence, null, 2)}
              </pre>
            </div>

            {/* 4. Related Processed Events Table */}
            <div>
              <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider mb-3">
                4. Related Processed Events ({selectedAlert.events?.length || 0} Linked Records)
              </h4>

              <div className="overflow-x-auto rounded-lg border border-slate-800 max-h-48 overflow-y-auto">
                <table className="w-full text-left border-collapse font-mono text-[11px]">
                  <thead>
                    <tr className="bg-[#0a0d14] border-b border-slate-800 text-slate-400 uppercase">
                      <th className="p-2">Event ID</th>
                      <th className="p-2">Timestamp</th>
                      <th className="p-2">Category</th>
                      <th className="p-2">User</th>
                      <th className="p-2">Source IP</th>
                      <th className="p-2">Action</th>
                      <th className="p-2">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 bg-[#121824]">
                    {selectedAlert.events && selectedAlert.events.length > 0 ? (
                      selectedAlert.events.map((ev) => (
                        <tr key={ev.id} className="hover:bg-slate-800/40">
                          <td className="p-2 text-cyan-400 font-bold">#{ev.id}</td>
                          <td className="p-2 text-slate-300">
                            {ev.timestamp ? new Date(ev.timestamp).toLocaleString() : 'N/A'}
                          </td>
                          <td className="p-2 text-slate-300 uppercase">{ev.event_category}</td>
                          <td className="p-2 text-slate-200">{ev.username || '—'}</td>
                          <td className="p-2 text-slate-300">{ev.source_ip || '—'}</td>
                          <td className="p-2 text-cyan-400">{ev.normalized_action || '—'}</td>
                          <td className="p-2">
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] uppercase font-bold ${
                                ev.normalized_status === 'success' ? 'text-emerald-400' : 'text-red-400'
                              }`}
                            >
                              {ev.normalized_status}
                            </span>
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan="7" className="p-4 text-center text-slate-500">
                          No linked processed event records found.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="flex justify-end pt-4 border-t border-slate-800">
              <button
                onClick={() => setSelectedAlert(null)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono rounded-lg"
              >
                Close Alert Inspector
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
