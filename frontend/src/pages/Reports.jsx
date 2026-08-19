import React, { useState, useEffect, useCallback } from 'react';
import {
  fetchReportHistory,
  fetchReportSnapshotById,
  createReportSnapshot,
} from '../services/api';
import {
  FileSpreadsheet,
  Clock,
  RefreshCw,
  Plus,
  Eye,
  Calendar,
  User,
  Activity,
  FolderOpen,
  AlertTriangle,
  BrainCircuit,
  ShieldAlert,
  Zap,
  ShieldCheck,
  CheckCircle2,
} from 'lucide-react';

export const Reports = () => {
  const [reports, setReports] = useState([]);
  const [selectedReport, setSelectedReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [creating, setCreating] = useState(false);
  const [timeRange, setTimeRange] = useState('last_24_hours');
  const [customTitle, setCustomTitle] = useState('');

  const loadReportHistory = useCallback(async () => {
    setLoading(true);
    setError(null);
    const res = await fetchReportHistory(50);
    if (res.success && res.data) {
      setReports(res.data);
    } else {
      setError(res.error || 'Failed to load historical report snapshots.');
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    loadReportHistory();
  }, [loadReportHistory]);

  const handleCreateSnapshot = async (e) => {
    e.preventDefault();
    setCreating(true);
    setError(null);

    const payload = {
      title: customTitle.trim() || `Security Snapshot — ${timeRange.replace('_', ' ').toUpperCase()}`,
      time_range: timeRange,
    };

    const res = await createReportSnapshot(payload);
    setCreating(false);

    if (res.success && res.data) {
      setCustomTitle('');
      setSelectedReport(res.data);
      loadReportHistory();
    } else {
      setError(res.error || 'Failed to create report snapshot.');
    }
  };

  const handleViewSnapshot = async (reportId) => {
    const res = await fetchReportSnapshotById(reportId);
    if (res.success && res.data) {
      setSelectedReport(res.data);
    }
  };

  return (
    <div className="space-y-8 font-sans">
      {/* Top Header & Snapshot Generation Bar */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="flex items-center space-x-3">
            <div className="p-3 bg-amber-500/10 border border-amber-500/30 rounded-xl text-amber-400">
              <FileSpreadsheet className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-wider text-slate-100">
                SECURITY REPORTING & HISTORICAL SNAPSHOTS
              </h1>
              <p className="text-xs text-slate-400">
                Immutable Security Operations Report Repository & Analytics Archives
              </p>
            </div>
          </div>

          <button
            onClick={() => loadReportHistory()}
            disabled={loading}
            className="p-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded-xl transition-colors border border-slate-700 flex items-center space-x-2"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Refresh History</span>
          </button>
        </div>

        {/* Generate Snapshot Form */}
        <form onSubmit={handleCreateSnapshot} className="grid grid-cols-1 md:grid-cols-4 gap-4 items-end text-xs">
          <div>
            <label className="block text-slate-400 mb-1 font-bold">Report Preset Range</label>
            <select
              value={timeRange}
              onChange={(e) => setTimeRange(e.target.value)}
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none"
            >
              <option value="last_1_hour">Last 1 Hour</option>
              <option value="last_6_hours">Last 6 Hours</option>
              <option value="last_24_hours">Last 24 Hours</option>
              <option value="last_7_days">Last 7 Days</option>
              <option value="last_30_days">Last 30 Days</option>
            </select>
          </div>

          <div className="md:col-span-2">
            <label className="block text-slate-400 mb-1 font-bold">Custom Report Title (Optional)</label>
            <input
              type="text"
              value={customTitle}
              onChange={(e) => setCustomTitle(e.target.value)}
              placeholder="e.g. Executive Weekly Security Operations Report..."
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-xl px-3 py-2 text-slate-200 focus:outline-none"
            />
          </div>

          <div>
            <button
              type="submit"
              disabled={creating}
              className="w-full py-2 bg-gradient-to-r from-amber-600 to-yellow-600 hover:from-amber-500 hover:to-yellow-500 text-white font-bold rounded-xl transition-all shadow-lg flex items-center justify-center space-x-2"
            >
              <Plus className="w-4 h-4" />
              <span>{creating ? 'Freezing Snapshot...' : 'Generate New Snapshot'}</span>
            </button>
          </div>
        </form>
      </div>

      {error && (
        <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400 text-xs">
          {error}
        </div>
      )}

      {/* Historical Report Snapshots Table */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
        <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center space-x-2">
          <Clock className="w-4 h-4 text-cyan-400" />
          <span>Historical Report Snapshots Repository ({reports.length})</span>
        </h2>

        <div className="overflow-x-auto text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px]">
                <th className="pb-3 font-bold">Report ID</th>
                <th className="pb-3 font-bold">Report Title</th>
                <th className="pb-3 font-bold">Time Range Covered</th>
                <th className="pb-3 font-bold">Generated By</th>
                <th className="pb-3 font-bold">Created At</th>
                <th className="pb-3 font-bold">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {reports.map((rpt) => (
                <tr key={rpt.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3 font-bold text-amber-400">RPT-{String(rpt.id).padStart(4, '0')}</td>
                  <td className="py-3 font-bold text-slate-200">{rpt.title}</td>
                  <td className="py-3 text-slate-400 text-[11px]">
                    {new Date(rpt.start_time).toLocaleString()} → {new Date(rpt.end_time).toLocaleString()}
                  </td>
                  <td className="py-3 text-slate-300 font-bold">{rpt.generated_by}</td>
                  <td className="py-3 text-slate-400 text-[11px]">
                    {new Date(rpt.created_at).toLocaleString()}
                  </td>
                  <td className="py-3">
                    <button
                      onClick={() => handleViewSnapshot(rpt.id)}
                      className="px-3 py-1 bg-cyan-500/15 text-cyan-400 hover:bg-cyan-500/30 rounded-lg transition-colors font-bold flex items-center space-x-1"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      <span>View Snapshot</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Snapshot View Modal */}
      {selectedReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm font-sans">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-4xl w-full max-h-[90vh] overflow-y-auto p-6 space-y-6 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <span className="text-amber-400 font-bold text-xs uppercase">Frozen Historical Report Snapshot #{selectedReport.id}</span>
                <h3 className="text-xl font-bold text-white">{selectedReport.title}</h3>
              </div>
              <button onClick={() => setSelectedReport(null)} className="text-slate-400 hover:text-white font-bold">✕</button>
            </div>

            {/* Frozen Report Summary Payload */}
            {selectedReport.report_data?.summary_metrics && (
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
                <div className="p-3 bg-[#0a0d14] border border-slate-800 rounded-xl">
                  <div className="text-slate-400">Total Events</div>
                  <div className="text-xl font-extrabold text-white">{selectedReport.report_data.summary_metrics.total_events?.toLocaleString()}</div>
                </div>
                <div className="p-3 bg-[#0a0d14] border border-slate-800 rounded-xl">
                  <div className="text-slate-400">Rule Alerts</div>
                  <div className="text-xl font-extrabold text-amber-400">{selectedReport.report_data.summary_metrics.total_alerts}</div>
                </div>
                <div className="p-3 bg-[#0a0d14] border border-slate-800 rounded-xl">
                  <div className="text-slate-400">Incidents</div>
                  <div className="text-xl font-extrabold text-cyan-400">{selectedReport.report_data.summary_metrics.total_incidents}</div>
                </div>
                <div className="p-3 bg-[#0a0d14] border border-slate-800 rounded-xl">
                  <div className="text-slate-400">SOAR Response Plans</div>
                  <div className="text-xl font-extrabold text-emerald-400">{selectedReport.report_data.summary_metrics.response_plans}</div>
                </div>
              </div>
            )}

            {/* Raw JSON Data Preview */}
            <div className="space-y-2">
              <h4 className="text-xs font-bold text-slate-300 uppercase">Immutable Snapshot Data Payload</h4>
              <pre className="p-4 bg-[#0a0d14] border border-slate-800 rounded-xl text-[11px] text-cyan-300 font-mono overflow-x-auto max-h-80">
                {JSON.stringify(selectedReport.report_data, null, 2)}
              </pre>
            </div>

            <div className="flex justify-end pt-3 border-t border-slate-800 text-xs">
              <button
                onClick={() => setSelectedReport(null)}
                className="px-4 py-2 bg-slate-800 text-slate-300 hover:bg-slate-700 rounded-xl font-bold"
              >
                Close Snapshot
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
