import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { fetchIncidents, fetchIncidentStatistics } from '../services/api';
import {
  ShieldAlert,
  Filter,
  RefreshCw,
  Eye,
  UserCheck,
  Clock,
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  FolderOpen,
} from 'lucide-react';

export const IncidentManagement = () => {
  const navigate = useNavigate();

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

  // Table State
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(25);
  const [totalPages, setTotalPages] = useState(1);
  const [totalCount, setTotalCount] = useState(0);

  // Filters
  const [filters, setFilters] = useState({
    severity: '',
    priority: '',
    status: '',
    assigned_to: '',
    incident_type: '',
  });

  const loadStats = useCallback(async () => {
    const res = await fetchIncidentStatistics();
    if (res.success && res.data) {
      setStats(res.data);
    }
  }, []);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    const params = { page, page_size: pageSize };
    if (filters.severity) params.severity = filters.severity;
    if (filters.priority) params.priority = filters.priority;
    if (filters.status) params.status = filters.status;
    if (filters.assigned_to) params.assigned_to = filters.assigned_to;
    if (filters.incident_type) params.incident_type = filters.incident_type;

    const res = await fetchIncidents(params);
    if (res.success && res.data) {
      setIncidents(res.data.items || []);
      setTotalPages(res.data.total_pages || 1);
      setTotalCount(res.data.total || 0);
    }
    setLoading(false);
  }, [page, pageSize, filters]);

  useEffect(() => {
    loadStats();
    loadIncidents();
  }, [loadStats, loadIncidents]);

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
      priority: '',
      status: '',
      assigned_to: '',
      incident_type: '',
    });
    setPage(1);
  };

  const severityBadge = (sev) => {
    const s = (sev || '').toLowerCase();
    if (s === 'critical') return 'bg-red-500/20 border-red-500/50 text-red-400 font-extrabold animate-pulse';
    if (s === 'high') return 'bg-rose-500/15 border-rose-500/40 text-rose-400 font-bold';
    if (s === 'medium') return 'bg-amber-500/15 border-amber-500/40 text-amber-400 font-bold';
    return 'bg-blue-500/15 border-blue-500/40 text-blue-400';
  };

  const priorityBadge = (prio) => {
    const p = (prio || '').toLowerCase();
    if (p === 'urgent') return 'bg-red-600/30 border-red-500 text-red-300 font-black';
    if (p === 'high') return 'bg-rose-500/20 border-rose-500/40 text-rose-300 font-bold';
    if (p === 'medium') return 'bg-amber-500/20 border-amber-500/40 text-amber-300 font-bold';
    return 'bg-slate-800 border-slate-700 text-slate-400';
  };

  const statusBadge = (st) => {
    const s = (st || '').toLowerCase();
    if (s === 'new') return 'bg-purple-500/20 border-purple-500/50 text-purple-300 font-bold';
    if (s === 'open') return 'bg-blue-500/20 border-blue-500/50 text-blue-400 font-bold';
    if (s === 'acknowledged') return 'bg-cyan-500/20 border-cyan-500/50 text-cyan-400 font-bold';
    if (s === 'investigating') return 'bg-amber-500/20 border-amber-500/50 text-amber-400 font-bold';
    if (s === 'contained') return 'bg-indigo-500/20 border-indigo-500/50 text-indigo-300 font-bold';
    if (s === 'resolved') return 'bg-emerald-500/20 border-emerald-500/50 text-emerald-400 font-bold';
    return 'bg-slate-800 border-slate-700 text-slate-400';
  };

  return (
    <div className="space-y-8">
      {/* Header Banner */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl flex items-center justify-between">
        <div>
          <div className="inline-flex items-center space-x-2 px-3 py-1 bg-cyan-500/10 border border-cyan-500/30 rounded-full text-cyan-400 text-xs font-sans mb-2">
            <FolderOpen className="w-3.5 h-3.5" />
            <span>MODULE 7 — DEFENSIVE INCIDENT CASE MANAGEMENT</span>
          </div>
          <h1 className="text-2xl font-bold font-sans text-white">
            Incident Management Dashboard
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Track, assign, investigate, document notes/actions, attach evidence, and resolve security incidents.
          </p>
        </div>

        <button
          onClick={() => loadIncidents()}
          disabled={loading}
          className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 font-sans text-xs rounded-lg transition-colors flex items-center space-x-2 border border-slate-700"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh List</span>
        </button>
      </div>

      {/* Metric Cards */}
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
        <div className="p-4 bg-indigo-500/10 border border-indigo-500/30 rounded-xl shadow-md text-indigo-300">
          <span className="text-[11px] block uppercase">Contained</span>
          <span className="text-xl font-bold">{stats.contained}</span>
        </div>
        <div className="p-4 bg-emerald-500/10 border border-emerald-500/30 rounded-xl shadow-md text-emerald-400">
          <span className="text-[11px] block uppercase">Resolved</span>
          <span className="text-xl font-bold">{stats.resolved}</span>
        </div>
        <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-xl shadow-md text-red-400">
          <span className="text-[11px] block uppercase">Critical / Urgent</span>
          <span className="text-xl font-bold">{(stats.by_severity?.critical || 0)}</span>
        </div>
      </div>

      {/* Incidents Table with Filters */}
      <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="flex items-center space-x-3 font-sans">
            <Filter className="w-5 h-5 text-cyan-400" />
            <h2 className="text-lg font-bold text-slate-100 uppercase tracking-wide">
              Incident Case Register
            </h2>
          </div>
        </div>

        {/* Filters */}
        <form onSubmit={handleApplyFilters} className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-5 gap-4 font-sans">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Severity</label>
            <select
              name="severity"
              value={filters.severity}
              onChange={handleFilterChange}
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Priority</label>
            <select
              name="priority"
              value={filters.priority}
              onChange={handleFilterChange}
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">All Priorities</option>
              <option value="urgent">Urgent</option>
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
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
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
            <label className="block text-xs text-slate-400 mb-1">Assigned Analyst</label>
            <input
              type="text"
              name="assigned_to"
              value={filters.assigned_to}
              onChange={handleFilterChange}
              placeholder="e.g. analyst_001"
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="flex items-end space-x-2">
            <button
              type="submit"
              className="flex-1 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold rounded-lg transition-colors"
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

        {/* Table */}
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left border-collapse font-sans text-xs">
            <thead>
              <tr className="bg-[#0a0d14] border-b border-slate-800 text-slate-400 uppercase">
                <th className="p-3">Incident ID</th>
                <th className="p-3">Title & Type</th>
                <th className="p-3">Severity</th>
                <th className="p-3">Priority</th>
                <th className="p-3">Status</th>
                <th className="p-3">Assigned To</th>
                <th className="p-3">Confidence</th>
                <th className="p-3">Last Seen</th>
                <th className="p-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-[#121824]">
              {loading ? (
                <tr>
                  <td colSpan="9" className="p-8 text-center text-slate-500">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-cyan-400" />
                    Fetching incident cases...
                  </td>
                </tr>
              ) : incidents.length === 0 ? (
                <tr>
                  <td colSpan="9" className="p-8 text-center text-slate-500">
                    No incidents found matching your query filters.
                  </td>
                </tr>
              ) : (
                incidents.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => navigate(`/incidents/${inc.id}`)}
                    className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                  >
                    <td className="p-3 font-bold text-cyan-400">INC-{inc.id}</td>
                    <td className="p-3">
                      <div className="font-bold text-slate-100">{inc.title}</div>
                      <div className="text-[11px] text-slate-400">{inc.incident_type}</div>
                    </td>
                    <td className="p-3">
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] uppercase border ${severityBadge(inc.severity)}`}>
                        {inc.severity}
                      </span>
                    </td>
                    <td className="p-3">
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] uppercase border ${priorityBadge(inc.priority || 'medium')}`}>
                        {inc.priority || 'medium'}
                      </span>
                    </td>
                    <td className="p-3">
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] uppercase border ${statusBadge(inc.status)}`}>
                        {inc.status}
                      </span>
                    </td>
                    <td className="p-3 text-slate-300">
                      {inc.assigned_to ? (
                        <span className="flex items-center space-x-1 text-cyan-300 font-bold">
                          <UserCheck className="w-3.5 h-3.5" />
                          <span>{inc.assigned_to}</span>
                        </span>
                      ) : (
                        <span className="text-slate-500 italic">Unassigned</span>
                      )}
                    </td>
                    <td className="p-3 font-bold text-cyan-400">
                      {Math.round(inc.confidence * 100)}%
                    </td>
                    <td className="p-3 text-slate-400 whitespace-nowrap">
                      {new Date(inc.last_seen).toLocaleString()}
                    </td>
                    <td className="p-3 text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          navigate(`/incidents/${inc.id}`);
                        }}
                        className="px-2.5 py-1 bg-cyan-600/20 hover:bg-cyan-600/40 border border-cyan-500/40 text-cyan-300 rounded text-[11px] font-sans flex items-center space-x-1 ml-auto"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        <span>Open Workspace</span>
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
            <span className="text-slate-200 font-bold">{totalPages}</span> ({totalCount} total incidents)
          </div>

          <div className="flex items-center space-x-2">
            <button
              onClick={() => setPage((p) => Math.max(p - 1, 1))}
              disabled={page <= 1 || loading}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 rounded text-slate-300"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="px-2">{page} / {totalPages}</span>
            <button
              onClick={() => setPage((p) => Math.min(p + 1, totalPages))}
              disabled={page >= totalPages || loading}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 rounded text-slate-300"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
