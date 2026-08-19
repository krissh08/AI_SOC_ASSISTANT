import React, { useState, useEffect, useCallback } from 'react';
import {
  runCorrelation,
  runSingleCorrelationRule,
  fetchCorrelationRules,
  fetchIncidents,
  fetchIncidentById,
  updateIncidentStatus,
  fetchIncidentStatistics,
} from '../services/api';
import {
  Network,
  Play,
  RefreshCw,
  Filter,
  AlertOctagon,
  CheckCircle2,
  Clock,
  Eye,
  Activity,
  Layers,
  ChevronLeft,
  ChevronRight,
  ShieldAlert,
  Sliders,
  FileText,
  AlertTriangle,
  BrainCircuit,
} from 'lucide-react';

export const Correlation = () => {
  // Summary Execution State
  const [correlating, setCorrelating] = useState(false);
  const [execResult, setExecResult] = useState(null);
  const [execError, setExecError] = useState(null);

  // Correlation Rules State
  const [rules, setRules] = useState([]);
  const [loadingRules, setLoadingRules] = useState(false);
  const [runningRuleId, setRunningRuleId] = useState(null);

  // Statistics State
  const [stats, setStats] = useState({
    total_incidents: 0,
    new: 0,
    acknowledged: 0,
    investigating: 0,
    contained: 0,
    resolved: 0,
    false_positive: 0,
    by_severity: { low: 0, medium: 0, high: 0, critical: 0 },
  });

  // Incidents Table State
  const [incidents, setIncidents] = useState([]);
  const [loadingIncidents, setLoadingIncidents] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(25);
  const [totalPages, setTotalPages] = useState(1);
  const [totalCount, setTotalCount] = useState(0);

  // Filters
  const [filters, setFilters] = useState({
    severity: '',
    status: '',
    incident_type: '',
    username: '',
    source_ip: '',
  });

  // Selected Incident Detail Modal State
  const [selectedIncidentDetail, setSelectedIncidentDetail] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [statusComment, setStatusComment] = useState('');
  const [updatingStatus, setUpdatingStatus] = useState(false);

  // Load Rules & Statistics
  const loadRulesAndStats = useCallback(async () => {
    setLoadingRules(true);
    const rulesRes = await fetchCorrelationRules();
    if (rulesRes.success && rulesRes.data) {
      setRules(rulesRes.data);
    }
    setLoadingRules(false);

    const statsRes = await fetchIncidentStatistics();
    if (statsRes.success && statsRes.data) {
      setStats(statsRes.data);
    }
  }, []);

  // Load Incidents Table
  const loadIncidents = useCallback(async () => {
    setLoadingIncidents(true);
    const params = { page, page_size: pageSize };
    if (filters.severity) params.severity = filters.severity;
    if (filters.status) params.status = filters.status;
    if (filters.incident_type) params.incident_type = filters.incident_type;
    if (filters.username) params.username = filters.username;
    if (filters.source_ip) params.source_ip = filters.source_ip;

    const res = await fetchIncidents(params);
    if (res.success && res.data) {
      setIncidents(res.data.items || []);
      setTotalPages(res.data.total_pages || 1);
      setTotalCount(res.data.total || 0);
    }
    setLoadingIncidents(false);
  }, [page, pageSize, filters]);

  useEffect(() => {
    loadRulesAndStats();
    loadIncidents();
  }, [loadRulesAndStats, loadIncidents]);

  // Run All Correlation Rules
  const handleRunCorrelation = async () => {
    setCorrelating(true);
    setExecError(null);
    setExecResult(null);

    const res = await runCorrelation(1000);
    setCorrelating(false);

    if (res.success && res.data) {
      setExecResult(res.data);
      loadRulesAndStats();
      setPage(1);
      loadIncidents();
    } else {
      setExecError(res.error || 'Failed to run security event correlation.');
    }
  };

  // Run Single Correlation Rule
  const handleRunSingleRule = async (ruleId) => {
    setRunningRuleId(ruleId);
    const res = await runSingleCorrelationRule(ruleId, 1000);
    setRunningRuleId(null);

    if (res.success && res.data) {
      setExecResult(res.data);
      loadRulesAndStats();
      setPage(1);
      loadIncidents();
    } else {
      setExecError(res.error || `Failed to run correlation rule ${ruleId}.`);
    }
  };

  // Open Incident Inspector Modal
  const handleInspectIncident = async (incidentId) => {
    setLoadingDetail(true);
    const res = await fetchIncidentById(incidentId);
    setLoadingDetail(false);

    if (res.success && res.data) {
      setSelectedIncidentDetail(res.data);
    }
  };

  // Update Incident Status
  const handleUpdateStatus = async (targetStatus) => {
    if (!selectedIncidentDetail) return;
    setUpdatingStatus(true);

    const res = await updateIncidentStatus(selectedIncidentDetail.id, targetStatus, statusComment);
    setUpdatingStatus(false);

    if (res.success && res.data) {
      setStatusComment('');
      // Reload detail
      handleInspectIncident(selectedIncidentDetail.id);
      loadRulesAndStats();
      loadIncidents();
    }
  };

  const handleFilterChange = (e) => {
    const { name, value } = e.target;
    setFilters((prev) => ({ ...prev, [name]: value }));
  };

  const handleApplyFilters = (e) => {
    e.preventDefault();
    setPage(1);
    loadIncidents();
  };

  const handleClearFilters = () => {
    setFilters({
      severity: '',
      status: '',
      incident_type: '',
      username: '',
      source_ip: '',
    });
    setPage(1);
  };

  // Severity Badges
  const severityBadge = (sev) => {
    const s = (sev || '').toLowerCase();
    if (s === 'critical') return 'bg-red-500/20 border-red-500/50 text-red-400 font-extrabold animate-pulse';
    if (s === 'high') return 'bg-rose-500/15 border-rose-500/40 text-rose-400 font-bold';
    if (s === 'medium') return 'bg-amber-500/15 border-amber-500/40 text-amber-400 font-bold';
    return 'bg-blue-500/15 border-blue-500/40 text-blue-400';
  };

  // Status Badges
  const statusBadge = (st) => {
    const s = (st || '').toLowerCase();
    if (s === 'new') return 'bg-purple-500/20 border-purple-500/50 text-purple-300 font-bold';
    if (s === 'acknowledged') return 'bg-cyan-500/20 border-cyan-500/50 text-cyan-400 font-bold';
    if (s === 'investigating') return 'bg-amber-500/20 border-amber-500/50 text-amber-400 font-bold';
    if (s === 'contained') return 'bg-indigo-500/20 border-indigo-500/50 text-indigo-300 font-bold';
    if (s === 'resolved') return 'bg-emerald-500/20 border-emerald-500/50 text-emerald-400 font-bold';
    return 'bg-slate-800 border-slate-700 text-slate-400';
  };

  return (
    <div className="space-y-8">
      {/* Top Banner Header */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl flex items-center justify-between">
        <div>
          <div className="inline-flex items-center space-x-2 px-3 py-1 bg-rose-500/10 border border-rose-500/30 rounded-full text-rose-400 text-xs font-sans mb-2">
            <Network className="w-3.5 h-3.5" />
            <span>MODULE 6 — SECURITY EVENT CORRELATION ENGINE</span>
          </div>
          <h1 className="text-2xl font-bold font-sans text-white">
            Security Event Correlation & Incidents
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Correlates processed events, rule alerts, and ML anomalies into high-level security incidents.
          </p>
        </div>

        <div className="flex items-center space-x-3 font-sans">
          <button
            onClick={handleRunCorrelation}
            disabled={correlating}
            className="px-5 py-2.5 bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-white font-bold text-xs rounded-lg transition-colors flex items-center space-x-2 shadow-lg glow-rose"
          >
            {correlating ? (
              <RefreshCw className="w-4 h-4 animate-spin text-white" />
            ) : (
              <Play className="w-4 h-4 text-white fill-current" />
            )}
            <span>Run Security Event Correlation</span>
          </button>
        </div>
      </div>

      {/* Execution Summary Panel */}
      {execResult && (
        <div className="p-4 bg-rose-500/10 border border-rose-500/30 rounded-xl text-xs font-sans text-rose-300 flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <CheckCircle2 className="w-5 h-5 text-rose-400 flex-shrink-0" />
            <div>
              <strong className="block text-white">Correlation Engine Execution Completed:</strong>
              <span>
                Analyzed {execResult.events_analyzed} Events, {execResult.alerts_analyzed} Alerts, {execResult.anomalies_analyzed} ML Anomalies across {execResult.rules_executed} Rules.
              </span>
            </div>
          </div>
          <div className="flex space-x-3 font-bold text-white">
            <span className="px-3 py-1 bg-rose-600/30 border border-rose-500/40 rounded">
              +{execResult.incidents_created} New Incidents
            </span>
            <span className="px-3 py-1 bg-slate-800 border border-slate-700 rounded">
              {execResult.incidents_updated} Updated
            </span>
          </div>
        </div>
      )}
      {execError && (
        <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-xl text-xs font-sans text-red-400">
          {execError}
        </div>
      )}

      {/* Incident Status Statistics Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-4 font-sans">
        <div className="p-4 bg-[#121824] border border-slate-800 rounded-xl shadow-md">
          <span className="text-slate-500 text-[11px] block uppercase">Total Incidents</span>
          <span className="text-xl font-bold text-slate-100">{stats.total_incidents}</span>
        </div>
        <div className="p-4 bg-purple-500/10 border border-purple-500/30 rounded-xl shadow-md text-purple-300">
          <span className="text-[11px] block uppercase">New / Unassigned</span>
          <span className="text-xl font-bold">{stats.new}</span>
        </div>
        <div className="p-4 bg-amber-500/10 border border-amber-500/30 rounded-xl shadow-md text-amber-400">
          <span className="text-[11px] block uppercase">Investigating</span>
          <span className="text-xl font-bold">{stats.investigating}</span>
        </div>
        <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-xl shadow-md text-red-400">
          <span className="text-[11px] block uppercase">Critical Severity</span>
          <span className="text-xl font-bold">{stats.by_severity?.critical || 0}</span>
        </div>
        <div className="p-4 bg-rose-500/10 border border-rose-500/30 rounded-xl shadow-md text-rose-400">
          <span className="text-[11px] block uppercase">High Severity</span>
          <span className="text-xl font-bold">{stats.by_severity?.high || 0}</span>
        </div>
        <div className="p-4 bg-emerald-500/10 border border-emerald-500/30 rounded-xl shadow-md text-emerald-400">
          <span className="text-[11px] block uppercase">Resolved / Closed</span>
          <span className="text-xl font-bold">{stats.resolved}</span>
        </div>
      </div>

      {/* Correlation Rule Registry Table */}
      <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-4 font-sans">
        <h2 className="text-sm font-bold text-slate-100 uppercase tracking-wide flex items-center space-x-2">
          <Sliders className="w-4 h-4 text-rose-400" />
          <span>Registered Event Correlation Rules</span>
        </h2>

        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-[#0a0d14] border-b border-slate-800 text-slate-400 uppercase">
                <th className="p-3">Rule ID</th>
                <th className="p-3">Rule Name</th>
                <th className="p-3">Trigger Sequence</th>
                <th className="p-3">Window</th>
                <th className="p-3">Severity</th>
                <th className="p-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-[#121824]">
              {loadingRules ? (
                <tr>
                  <td colSpan="6" className="p-6 text-center text-slate-500">
                    Loading correlation rules...
                  </td>
                </tr>
              ) : (
                rules.map((rule) => (
                  <tr key={rule.rule_id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="p-3 font-bold text-rose-400">{rule.rule_id}</td>
                    <td className="p-3 font-bold text-slate-200">{rule.name}</td>
                    <td className="p-3 text-slate-400 text-[11px]">{rule.trigger_sequence}</td>
                    <td className="p-3 text-cyan-400 whitespace-nowrap">{rule.window_minutes}m window</td>
                    <td className="p-3">
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] uppercase border ${severityBadge(rule.severity)}`}>
                        {rule.severity}
                      </span>
                    </td>
                    <td className="p-3 text-right">
                      <button
                        onClick={() => handleRunSingleRule(rule.rule_id)}
                        disabled={runningRuleId === rule.rule_id}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-rose-300 rounded text-[11px] font-mono flex items-center space-x-1 ml-auto"
                      >
                        {runningRuleId === rule.rule_id ? (
                          <RefreshCw className="w-3 h-3 animate-spin text-rose-400" />
                        ) : (
                          <Play className="w-3 h-3 fill-current" />
                        )}
                        <span>Run Rule</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Incident Dashboard Table with Filters */}
      <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="flex items-center space-x-3 font-mono">
            <ShieldAlert className="w-5 h-5 text-rose-400" />
            <div>
              <h2 className="text-lg font-bold text-slate-100 uppercase tracking-wide">
                Security Incident Dashboard
              </h2>
              <p className="text-xs text-slate-400">High-level correlated security signals with linked evidence</p>
            </div>
          </div>

          <button
            onClick={() => loadIncidents()}
            disabled={loadingIncidents}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-xs rounded-lg transition-colors flex items-center space-x-2"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingIncidents ? 'animate-spin' : ''}`} />
            <span>Refresh Incidents</span>
          </button>
        </div>

        {/* Filter Form */}
        <form onSubmit={handleApplyFilters} className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-5 gap-4 font-mono">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Severity</label>
            <select
              name="severity"
              value={filters.severity}
              onChange={handleFilterChange}
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-rose-500 focus:outline-none"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Status</label>
            <select
              name="status"
              value={filters.status}
              onChange={handleFilterChange}
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-rose-500 focus:outline-none"
            >
              <option value="">All Statuses</option>
              <option value="new">New</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="investigating">Investigating</option>
              <option value="contained">Contained</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False Positive</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Username</label>
            <input
              type="text"
              name="username"
              value={filters.username}
              onChange={handleFilterChange}
              placeholder="e.g. admin"
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-rose-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Source IP</label>
            <input
              type="text"
              name="source_ip"
              value={filters.source_ip}
              onChange={handleFilterChange}
              placeholder="e.g. 192.168.1.50"
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-rose-500 focus:outline-none"
            />
          </div>

          <div className="flex items-end space-x-2">
            <button
              type="submit"
              className="flex-1 px-3 py-1.5 bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold rounded-lg transition-colors"
            >
              Apply
            </button>
            <button
              type="button"
              onClick={handleClearFilters}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-400 text-xs rounded-lg transition-colors"
            >
              Reset
            </button>
          </div>
        </form>

        {/* Incidents Table */}
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left border-collapse font-mono text-xs">
            <thead>
              <tr className="bg-[#0a0d14] border-b border-slate-800 text-slate-400 uppercase">
                <th className="p-3">ID</th>
                <th className="p-3">Severity</th>
                <th className="p-3">Status</th>
                <th className="p-3">Title & Type</th>
                <th className="p-3">Confidence</th>
                <th className="p-3">Signals</th>
                <th className="p-3">Last Seen</th>
                <th className="p-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-[#121824]">
              {loadingIncidents ? (
                <tr>
                  <td colSpan="8" className="p-8 text-center text-slate-500">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-rose-400" />
                    Fetching security incidents...
                  </td>
                </tr>
              ) : incidents.length === 0 ? (
                <tr>
                  <td colSpan="8" className="p-8 text-center text-slate-500">
                    No security incidents found. Click "Run Security Event Correlation" to evaluate log events.
                  </td>
                </tr>
              ) : (
                incidents.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => handleInspectIncident(inc.id)}
                    className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                  >
                    <td className="p-3 font-bold text-rose-400">INC-{inc.id}</td>
                    <td className="p-3">
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] uppercase border ${severityBadge(inc.severity)}`}>
                        {inc.severity}
                      </span>
                    </td>
                    <td className="p-3">
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] uppercase border ${statusBadge(inc.status)}`}>
                        {inc.status}
                      </span>
                    </td>
                    <td className="p-3">
                      <div className="font-bold text-slate-100">{inc.title}</div>
                      <div className="text-[11px] text-slate-400">{inc.incident_type}</div>
                    </td>
                    <td className="p-3 font-bold text-cyan-400">
                      {Math.round(inc.confidence * 100)}%
                    </td>
                    <td className="p-3 text-slate-300">
                      <div className="flex space-x-2 text-[10px]">
                        <span className="px-1.5 py-0.5 bg-slate-800 rounded">{inc.event_count} Events</span>
                        <span className="px-1.5 py-0.5 bg-amber-500/20 text-amber-300 rounded">{inc.alert_count} Alerts</span>
                        <span className="px-1.5 py-0.5 bg-purple-500/20 text-purple-300 rounded">{inc.anomaly_count} ML</span>
                      </div>
                    </td>
                    <td className="p-3 text-slate-400 whitespace-nowrap">
                      {new Date(inc.last_seen).toLocaleString()}
                    </td>
                    <td className="p-3 text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleInspectIncident(inc.id);
                        }}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-rose-300 rounded text-[11px] font-mono flex items-center space-x-1 ml-auto"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        <span>Inspect Timeline</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination Controls */}
        <div className="flex items-center justify-between text-xs font-mono text-slate-400 pt-2">
          <div>
            Showing Page <span className="text-slate-200 font-bold">{page}</span> of{' '}
            <span className="text-slate-200 font-bold">{totalPages}</span> ({totalCount} total incidents)
          </div>

          <div className="flex items-center space-x-2">
            <button
              onClick={() => setPage((p) => Math.max(p - 1, 1))}
              disabled={page <= 1 || loadingIncidents}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 rounded text-slate-300"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="px-2">{page} / {totalPages}</span>
            <button
              onClick={() => setPage((p) => Math.min(p + 1, totalPages))}
              disabled={page >= totalPages || loadingIncidents}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 rounded text-slate-300"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Incident Detail & Evidence Timeline Inspector Modal */}
      {selectedIncidentDetail && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm font-mono">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-5xl w-full max-h-[90vh] overflow-y-auto shadow-2xl p-6 space-y-6">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div>
                <div className="flex items-center space-x-2 mb-1">
                  <span className={`px-2.5 py-0.5 rounded text-[11px] uppercase border ${severityBadge(selectedIncidentDetail.severity)}`}>
                    {selectedIncidentDetail.severity} SEVERITY
                  </span>
                  <span className={`px-2.5 py-0.5 rounded text-[11px] uppercase border ${statusBadge(selectedIncidentDetail.status)}`}>
                    STATUS: {selectedIncidentDetail.status}
                  </span>
                </div>
                <h3 className="text-xl font-bold text-white">
                  INC-{selectedIncidentDetail.id}: {selectedIncidentDetail.title}
                </h3>
              </div>
              <button
                onClick={() => setSelectedIncidentDetail(null)}
                className="p-2 text-slate-400 hover:text-white rounded-lg bg-slate-800"
              >
                ✕
              </button>
            </div>

            {/* 1. What was observed? */}
            <div className="p-4 bg-slate-900/80 rounded-xl border border-slate-800 space-y-2">
              <h4 className="text-xs font-bold text-rose-400 uppercase tracking-wider flex items-center space-x-2">
                <Activity className="w-4 h-4" />
                <span>1. What Was Observed?</span>
              </h4>
              <p className="text-xs text-slate-200 leading-relaxed">
                {selectedIncidentDetail.description}
              </p>
            </div>

            {/* 2. Why was it correlated? */}
            <div className="p-4 bg-slate-900/80 rounded-xl border border-slate-800 space-y-3">
              <h4 className="text-xs font-bold text-cyan-400 uppercase tracking-wider flex items-center space-x-2">
                <Network className="w-4 h-4" />
                <span>2. Why Was It Correlated?</span>
              </h4>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                <div className="p-2.5 bg-[#0a0d14] rounded-lg border border-slate-800">
                  <span className="text-slate-500 block text-[11px]">Correlation Rule ID</span>
                  <span className="text-rose-400 font-bold">{selectedIncidentDetail.correlation_rule_id}</span>
                </div>
                <div className="p-2.5 bg-[#0a0d14] rounded-lg border border-slate-800">
                  <span className="text-slate-500 block text-[11px]">Evidence Confidence</span>
                  <span className="text-cyan-400 font-bold">{Math.round(selectedIncidentDetail.confidence * 100)}%</span>
                </div>
                <div className="p-2.5 bg-[#0a0d14] rounded-lg border border-slate-800">
                  <span className="text-slate-500 block text-[11px]">User Identity</span>
                  <span className="text-slate-200 font-bold">{selectedIncidentDetail.username || 'N/A'}</span>
                </div>
                <div className="p-2.5 bg-[#0a0d14] rounded-lg border border-slate-800">
                  <span className="text-slate-500 block text-[11px]">Source IP Address</span>
                  <span className="text-slate-200 font-bold">{selectedIncidentDetail.source_ip || 'N/A'}</span>
                </div>
              </div>
            </div>

            {/* 3. Chronological Evidence Timeline */}
            <div className="space-y-3">
              <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center space-x-2">
                <Clock className="w-4 h-4 text-purple-400" />
                <span>3. Chronological Evidence Timeline ({selectedIncidentDetail.timeline?.length || 0} Items)</span>
              </h4>

              <div className="relative pl-6 space-y-4 border-l-2 border-slate-800 text-xs">
                {selectedIncidentDetail.timeline?.map((item, idx) => (
                  <div key={idx} className="relative group">
                    <span
                      className={`absolute -left-[31px] top-1 w-4 h-4 rounded-full border-2 bg-[#121824] ${
                        item.item_type === 'alert'
                          ? 'border-amber-400'
                          : item.item_type === 'anomaly'
                          ? 'border-purple-400'
                          : 'border-cyan-400'
                      }`}
                    ></span>

                    <div className="p-3 bg-[#0a0d14] border border-slate-800 rounded-lg space-y-1">
                      <div className="flex items-center justify-between text-[11px] text-slate-400">
                        <span className="font-bold text-slate-200">{new Date(item.timestamp).toLocaleString()}</span>
                        <span
                          className={`uppercase px-2 py-0.5 rounded text-[10px] border ${
                            item.item_type === 'alert'
                              ? 'bg-amber-500/10 border-amber-500/30 text-amber-400'
                              : item.item_type === 'anomaly'
                              ? 'bg-purple-500/10 border-purple-500/30 text-purple-400'
                              : 'bg-cyan-500/10 border-cyan-500/30 text-cyan-400'
                          }`}
                        >
                          {item.item_type}
                        </span>
                      </div>
                      <div className="font-bold text-slate-100">{item.title}</div>
                      <div className="text-slate-400">{item.summary}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Status Lifecycle Management Buttons */}
            <div className="pt-4 border-t border-slate-800 space-y-3">
              <h4 className="text-xs font-bold text-slate-300 uppercase">Update Incident Status</h4>
              <div className="flex flex-wrap gap-2">
                <button
                  onClick={() => handleUpdateStatus('acknowledged')}
                  disabled={updatingStatus}
                  className="px-3 py-1.5 bg-cyan-600/20 border border-cyan-500/40 text-cyan-300 hover:bg-cyan-600/40 rounded text-xs"
                >
                  Acknowledge
                </button>
                <button
                  onClick={() => handleUpdateStatus('investigating')}
                  disabled={updatingStatus}
                  className="px-3 py-1.5 bg-amber-600/20 border border-amber-500/40 text-amber-300 hover:bg-amber-600/40 rounded text-xs"
                >
                  Investigate
                </button>
                <button
                  onClick={() => handleUpdateStatus('contained')}
                  disabled={updatingStatus}
                  className="px-3 py-1.5 bg-indigo-600/20 border border-indigo-500/40 text-indigo-300 hover:bg-indigo-600/40 rounded text-xs"
                >
                  Contain
                </button>
                <button
                  onClick={() => handleUpdateStatus('resolved')}
                  disabled={updatingStatus}
                  className="px-3 py-1.5 bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-600/40 rounded text-xs"
                >
                  Resolve
                </button>
                <button
                  onClick={() => handleUpdateStatus('false_positive')}
                  disabled={updatingStatus}
                  className="px-3 py-1.5 bg-slate-800 border border-slate-700 text-slate-400 hover:bg-slate-700 rounded text-xs"
                >
                  Mark False Positive
                </button>
              </div>
            </div>

            <div className="flex justify-end pt-2">
              <button
                onClick={() => setSelectedIncidentDetail(null)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono rounded-lg"
              >
                Close Inspector
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
