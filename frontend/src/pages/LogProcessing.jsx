import React, { useState, useEffect, useCallback } from 'react';
import {
  processLogsBulk,
  processBatchById,
  fetchProcessedEvents,
  fetchProcessingStatistics,
  fetchIngestionBatches,
} from '../services/api';
import {
  Cpu,
  RefreshCw,
  Play,
  Layers,
  Filter,
  CheckCircle2,
  AlertTriangle,
  Copy,
  ChevronLeft,
  ChevronRight,
  Info,
  Sliders,
  Eye,
} from 'lucide-react';

export const LogProcessing = () => {
  // Processing Controls State
  const [processing, setProcessing] = useState(false);
  const [processResult, setProcessResult] = useState(null);
  const [processError, setProcessError] = useState(null);
  const [selectedBatchId, setSelectedBatchId] = useState('');
  const [batchList, setBatchList] = useState([]);

  // Processing Statistics State
  const [stats, setStats] = useState({
    total_logs: 0,
    processed_events: 0,
    failed_events: 0,
    duplicates: 0,
    categories: {
      authentication: 0,
      authorization: 0,
      network: 0,
      file_access: 0,
      process: 0,
      account_management: 0,
      system: 0,
      configuration: 0,
      unknown: 0,
    },
  });

  // Event Table State
  const [events, setEvents] = useState([]);
  const [loadingEvents, setLoadingEvents] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(25);
  const [totalPages, setTotalPages] = useState(1);
  const [totalEventsCount, setTotalEventsCount] = useState(0);

  // Filters State
  const [filters, setFilters] = useState({
    event_category: '',
    username: '',
    source_ip: '',
    processing_status: '',
  });

  // Feature Inspector Modal State
  const [selectedEvent, setSelectedEvent] = useState(null);

  // Fetch processing statistics & batch list
  const loadStatsAndBatches = useCallback(async () => {
    const statRes = await fetchProcessingStatistics();
    if (statRes.success && statRes.data) {
      setStats(statRes.data);
    }
    const batchRes = await fetchIngestionBatches(20);
    if (batchRes.success && batchRes.data) {
      setBatchList(batchRes.data);
    }
  }, []);

  // Fetch paginated processed events
  const loadEvents = useCallback(async () => {
    setLoadingEvents(true);
    const queryParams = {
      page,
      page_size: pageSize,
    };
    if (filters.event_category) queryParams.event_category = filters.event_category;
    if (filters.username.trim()) queryParams.username = filters.username.trim();
    if (filters.source_ip.trim()) queryParams.source_ip = filters.source_ip.trim();
    if (filters.processing_status) queryParams.processing_status = filters.processing_status;

    const res = await fetchProcessedEvents(queryParams);
    if (res.success && res.data) {
      setEvents(res.data.items || []);
      setTotalPages(res.data.total_pages || 1);
      setTotalEventsCount(res.data.total || 0);
    }
    setLoadingEvents(false);
  }, [page, pageSize, filters]);

  useEffect(() => {
    loadStatsAndBatches();
    loadEvents();
  }, [loadStatsAndBatches, loadEvents]);

  // Trigger Bulk Log Processing
  const handleProcessUnprocessed = async () => {
    setProcessing(true);
    setProcessError(null);
    setProcessResult(null);

    const res = await processLogsBulk(500, null, false);
    setProcessing(false);

    if (res.success && res.data) {
      setProcessResult(res.data);
      loadStatsAndBatches();
      setPage(1);
      loadEvents();
    } else {
      setProcessError(res.error || 'Failed to process security logs.');
    }
  };

  // Trigger Ingestion Batch Processing
  const handleProcessBatch = async (e) => {
    e.preventDefault();
    if (!selectedBatchId) return;

    setProcessing(true);
    setProcessError(null);
    setProcessResult(null);

    const res = await processBatchById(Number(selectedBatchId), 500, true);
    setProcessing(false);

    if (res.success && res.data) {
      setProcessResult(res.data);
      loadStatsAndBatches();
      setPage(1);
      loadEvents();
    } else {
      setProcessError(res.error || 'Failed to process batch logs.');
    }
  };

  const handleFilterChange = (e) => {
    const { name, value } = e.target;
    setFilters((prev) => ({ ...prev, [name]: value }));
  };

  const handleApplyFilters = (e) => {
    e.preventDefault();
    setPage(1);
    loadEvents();
  };

  const handleClearFilters = () => {
    setFilters({
      event_category: '',
      username: '',
      source_ip: '',
      processing_status: '',
    });
    setPage(1);
  };

  // Category Color Map
  const categoryColors = {
    authentication: 'text-cyan-400 border-cyan-500/30 bg-cyan-500/10',
    authorization: 'text-purple-400 border-purple-500/30 bg-purple-500/10',
    network: 'text-blue-400 border-blue-500/30 bg-blue-500/10',
    file_access: 'text-amber-400 border-amber-500/30 bg-amber-500/10',
    process: 'text-indigo-400 border-indigo-500/30 bg-indigo-500/10',
    account_management: 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10',
    system: 'text-slate-400 border-slate-500/30 bg-slate-500/10',
    configuration: 'text-rose-400 border-rose-500/30 bg-rose-500/10',
    unknown: 'text-slate-500 border-slate-700 bg-slate-800/40',
  };

  return (
    <div className="space-y-8">
      {/* Top Banner Header */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl flex items-center justify-between">
        <div>
          <div className="inline-flex items-center space-x-2 px-3 py-1 bg-cyan-500/10 border border-cyan-500/30 rounded-full text-cyan-400 text-xs font-sans mb-2">
            <Cpu className="w-3.5 h-3.5" />
            <span>MODULE 3 — LOG PROCESSING & FEATURE ENGINE</span>
          </div>
          <h1 className="text-2xl font-bold font-sans text-white">
            Log Processing & Security Event Preparation
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Transform stored logs into clean, categorized, feature-extracted, and deduplicated security events.
          </p>
        </div>

        <div className="flex items-center space-x-3 font-sans">
          <button
            onClick={handleProcessUnprocessed}
            disabled={processing}
            className="px-5 py-2.5 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-slate-900 font-bold text-xs rounded-lg transition-colors flex items-center space-x-2 shadow-lg glow-cyan"
          >
            {processing ? (
              <RefreshCw className="w-4 h-4 animate-spin text-slate-900" />
            ) : (
              <Play className="w-4 h-4 text-slate-900 fill-current" />
            )}
            <span>Process Unprocessed Logs</span>
          </button>
        </div>
      </div>

      {/* Processing Controls & Batch Selector Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        <div className="lg:col-span-2 bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl">
          <h2 className="text-sm font-bold font-sans text-slate-100 uppercase tracking-wide mb-4 flex items-center space-x-2">
            <Sliders className="w-4 h-4 text-cyan-400" />
            <span>Batch Processing Controls</span>
          </h2>

          <form onSubmit={handleProcessBatch} className="flex flex-col sm:flex-row items-center gap-4">
            <div className="flex-1 w-full">
              <label className="block text-xs font-sans text-slate-400 mb-1">Select Ingestion Batch</label>
              <select
                value={selectedBatchId}
                onChange={(e) => setSelectedBatchId(e.target.value)}
                className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-2 text-xs font-sans text-slate-200 focus:border-cyan-500 focus:outline-none"
              >
                <option value="">-- Choose Ingestion Batch --</option>
                {batchList.map((b) => (
                  <option key={b.id} value={b.id}>
                    Batch #{b.id} — {b.filename || 'Unnamed'} ({b.successful_records} records, {b.file_format})
                  </option>
                ))}
              </select>
            </div>

            <div className="flex items-end space-x-2 w-full sm:w-auto pt-5">
              <button
                type="submit"
                disabled={processing || !selectedBatchId}
                className="px-5 py-2 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 text-xs font-sans rounded-lg transition-colors flex items-center space-x-2"
              >
                {processing ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5 text-cyan-400" />}
                <span>Process Selected Batch</span>
              </button>
            </div>
          </form>

          {processResult && (
            <div className="mt-6 p-4 bg-cyan-500/10 border border-cyan-500/30 rounded-lg font-mono text-xs text-slate-200 space-y-2">
              <div className="flex justify-between items-center text-cyan-400 font-bold">
                <span>Processing Operation Complete</span>
                <span>Success</span>
              </div>
              <div className="grid grid-cols-4 gap-2 pt-2 text-[11px] text-slate-300">
                <div>Total Logs: <strong className="text-white">{processResult.total_records}</strong></div>
                <div>Processed: <strong className="text-emerald-400">{processResult.processed_records}</strong></div>
                <div>Duplicates: <strong className="text-amber-400">{processResult.duplicate_records}</strong></div>
                <div>Failed: <strong className="text-red-400">{processResult.failed_records}</strong></div>
              </div>
            </div>
          )}

          {processError && (
            <div className="mt-6 p-4 bg-red-500/10 border border-red-500/30 rounded-lg text-xs font-mono text-red-400">
              {processError}
            </div>
          )}
        </div>

        {/* Processing Summary Cards */}
        <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl flex flex-col justify-between">
          <h2 className="text-sm font-bold font-sans text-slate-100 uppercase tracking-wide mb-4">
            Security Event Schema Definition (10 Normalised Fields)
          </h2>

          <div className="space-y-3 font-sans text-xs">
            <div className="flex justify-between items-center p-2.5 bg-[#0a0d14] rounded-lg border border-slate-800">
              <span className="text-slate-400">Total Raw Logs</span>
              <span className="text-slate-100 font-bold">{stats.total_logs}</span>
            </div>
            <div className="flex justify-between items-center p-2.5 bg-emerald-500/10 rounded-lg border border-emerald-500/20 text-emerald-400">
              <span>Processed Events</span>
              <span className="font-bold">{stats.processed_events}</span>
            </div>
            <div className="flex justify-between items-center p-2.5 bg-amber-500/10 rounded-lg border border-amber-500/20 text-amber-400">
              <span>Duplicates Flagged</span>
              <span className="font-bold">{stats.duplicates}</span>
            </div>
            <div className="flex justify-between items-center p-2.5 bg-red-500/10 rounded-lg border border-red-500/20 text-red-400">
              <span>Failed Events</span>
              <span className="font-bold">{stats.failed_events}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Event Category Distribution Breakdown */}
      <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-4">
        <h2 className="text-sm font-bold font-sans text-slate-100 uppercase tracking-wide flex items-center space-x-2">
          <Layers className="w-4 h-4 text-cyan-400" />
          <span>Event Category Distribution Taxonomy</span>
        </h2>

        <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-3 font-sans text-xs">
          {Object.entries(stats.categories || {}).map(([catKey, count]) => {
            const style = categoryColors[catKey] || categoryColors.unknown;
            return (
              <div key={catKey} className={`p-3 rounded-lg border ${style} flex flex-col justify-between space-y-1`}>
                <span className="text-[11px] uppercase tracking-wider opacity-80">{catKey.replace(/_/g, ' ')}</span>
                <span className="text-lg font-bold">{count}</span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Filterable Processed Events Table */}
      <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="flex items-center space-x-3">
            <Filter className="w-5 h-5 text-cyan-400" />
            <div>
              <h2 className="text-lg font-bold font-sans text-slate-100 uppercase tracking-wide">
                Processed Security Events
              </h2>
              <p className="text-xs text-slate-400">Analysis-ready events with extracted features from PostgreSQL</p>
            </div>
          </div>

          <button
            onClick={() => loadEvents()}
            disabled={loadingEvents}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 font-sans text-xs rounded-lg transition-colors flex items-center space-x-2"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingEvents ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>

        {/* Filter Inputs */}
        <form onSubmit={handleApplyFilters} className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-5 gap-4">
          <div>
            <label className="block text-xs font-sans text-slate-400 mb-1">Category</label>
            <input
              type="text"
              name="event_category"
              value={filters.event_category}
              onChange={handleFilterChange}
              placeholder="e.g. authentication"
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-sans text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-sans text-slate-400 mb-1">Username</label>
            <input
              type="text"
              name="username"
              value={filters.username}
              onChange={handleFilterChange}
              placeholder="e.g. rahul, admin"
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-sans text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-sans text-slate-400 mb-1">Source IP</label>
            <input
              type="text"
              name="source_ip"
              value={filters.source_ip}
              onChange={handleFilterChange}
              placeholder="e.g. 192.168.1.100"
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-sans text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-sans text-slate-400 mb-1">Processing Status</label>
            <select
              name="processing_status"
              value={filters.processing_status}
              onChange={handleFilterChange}
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-sans text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">All Statuses</option>
              <option value="processed">Processed</option>
              <option value="failed">Failed</option>
            </select>
          </div>

          <div className="flex items-end space-x-2">
            <button
              type="submit"
              className="flex-1 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-slate-900 font-sans text-xs font-bold rounded-lg transition-colors"
            >
              Apply Filter
            </button>
            <button
              type="button"
              onClick={handleClearFilters}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-400 font-sans text-xs rounded-lg transition-colors"
            >
              Reset
            </button>
          </div>
        </form>

        {/* Processed Events Table */}
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left border-collapse font-sans text-xs">
            <thead>
              <tr className="bg-[#0a0d14] border-b border-slate-800 text-slate-400 uppercase">
                <th className="p-3">Timestamp</th>
                <th className="p-3">Category</th>
                <th className="p-3">Subcategory</th>
                <th className="p-3">User</th>
                <th className="p-3">Source IP</th>
                <th className="p-3">Action</th>
                <th className="p-3">Status</th>
                <th className="p-3">Duplicate</th>
                <th className="p-3 text-right">Features</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-[#121824]">
              {loadingEvents ? (
                <tr>
                  <td colSpan="9" className="p-8 text-center text-slate-500">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-cyan-400" />
                    Fetching processed security events...
                  </td>
                </tr>
              ) : events.length === 0 ? (
                <tr>
                  <td colSpan="9" className="p-8 text-center text-slate-500">
                    No processed security events found in database. Run log processing to generate events.
                  </td>
                </tr>
              ) : (
                events.map((ev) => {
                  const catStyle = categoryColors[ev.event_category] || categoryColors.unknown;
                  return (
                    <tr
                      key={ev.id}
                      onClick={() => setSelectedEvent(ev)}
                      className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                    >
                      <td className="p-3 text-slate-300 whitespace-nowrap">
                        {ev.timestamp ? new Date(ev.timestamp).toLocaleString() : 'N/A'}
                      </td>
                      <td className="p-3">
                        <span className={`inline-block px-2 py-0.5 rounded text-[11px] font-bold uppercase border ${catStyle}`}>
                          {ev.event_category}
                        </span>
                      </td>
                      <td className="p-3 text-slate-300">
                        {ev.event_subcategory || '—'}
                      </td>
                      <td className="p-3 text-slate-200 font-medium">
                        {ev.username || '—'}
                      </td>
                      <td className="p-3 text-slate-300">
                        {ev.source_ip || '—'}
                      </td>
                      <td className="p-3 text-cyan-400 font-semibold">
                        {ev.normalized_action || '—'}
                      </td>
                      <td className="p-3">
                        <span
                          className={`inline-block px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${
                            ev.normalized_status === 'success'
                              ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
                              : 'bg-red-500/10 text-red-400 border-red-500/20'
                          }`}
                        >
                          {ev.normalized_status || 'unknown'}
                        </span>
                      </td>
                      <td className="p-3">
                        {ev.is_duplicate ? (
                          <span className="px-2 py-0.5 bg-amber-500/10 border border-amber-500/30 text-amber-400 rounded text-[10px] font-bold">
                            Duplicate (#{ev.duplicate_of})
                          </span>
                        ) : (
                          <span className="text-slate-600">—</span>
                        )}
                      </td>
                      <td className="p-3 text-right">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedEvent(ev);
                          }}
                          className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-cyan-400 rounded text-[11px] font-sans"
                        >
                          <Eye className="w-3.5 h-3.5" />
                          <span>Features</span>
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination Controls */}
        <div className="flex items-center justify-between text-xs font-sans text-slate-400 pt-2">
          <div>
            Showing Page <span className="text-slate-200 font-bold">{page}</span> of{' '}
            <span className="text-slate-200 font-bold">{totalPages}</span> ({totalEventsCount} total events)
          </div>

          <div className="flex items-center space-x-2">
            <button
              onClick={() => setPage((p) => Math.max(p - 1, 1))}
              disabled={page <= 1 || loadingEvents}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 rounded text-slate-300"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="px-2">{page} / {totalPages}</span>
            <button
              onClick={() => setPage((p) => Math.min(p + 1, totalPages))}
              disabled={page >= totalPages || loadingEvents}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 rounded text-slate-300"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Feature Inspector Modal */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm font-sans">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-4xl w-full max-h-[90vh] overflow-y-auto shadow-2xl p-6 font-sans space-y-6">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div>
                <span className="text-xs text-cyan-400 font-bold">
                  FEATURE INSPECTOR — PROCESSED EVENT #{selectedEvent.id} (Log #{selectedEvent.security_log_id})
                </span>
                <h3 className="text-xl font-bold text-white mt-1">
                  Category: {selectedEvent.event_category} ({selectedEvent.event_subcategory || 'general'})
                </h3>
              </div>
              <button
                onClick={() => setSelectedEvent(null)}
                className="p-2 text-slate-400 hover:text-white rounded-lg bg-slate-800"
              >
                ✕
              </button>
            </div>

            {/* Normalized Identity Bar */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Normalized Action</span>
                <span className="text-cyan-400 font-bold">{selectedEvent.normalized_action || 'N/A'}</span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Normalized Status</span>
                <span className={`font-bold ${selectedEvent.normalized_status === 'success' ? 'text-emerald-400' : 'text-red-400'}`}>
                  {selectedEvent.normalized_status}
                </span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Username</span>
                <span className="text-slate-200">{selectedEvent.username || 'N/A'}</span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Source IP</span>
                <span className="text-slate-200">{selectedEvent.source_ip || 'N/A'}</span>
              </div>
            </div>

            {/* Extracted Features List Section */}
            <div>
              <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider mb-3 flex items-center space-x-2">
                <Info className="w-4 h-4 text-cyan-400" />
                <span>Extracted Security & ML Features</span>
              </h4>

              {selectedEvent.features ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
                  {Object.entries(selectedEvent.features).map(([featKey, featVal]) => (
                    <div key={featKey} className="flex justify-between items-center p-2.5 bg-[#0a0d14] rounded-lg border border-slate-800">
                      <span className="text-slate-400">{featKey}:</span>
                      <span className={`font-bold ${
                        featVal === true ? 'text-emerald-400' : featVal === false ? 'text-slate-500' : 'text-cyan-300'
                      }`}>
                        {String(featVal)}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-slate-500 text-xs">No features extracted for this event.</div>
              )}
            </div>

            {/* Duplicate Notice */}
            {selectedEvent.is_duplicate && (
              <div className="p-3 bg-amber-500/10 border border-amber-500/30 rounded-lg text-xs text-amber-400 font-mono">
                <strong>Duplicate Record Flagged:</strong> Identical fingerprint matched within 5-minute window of original Event #{selectedEvent.duplicate_of}.
              </div>
            )}

            <div className="flex justify-end pt-4 border-t border-slate-800">
              <button
                onClick={() => setSelectedEvent(null)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono rounded-lg"
              >
                Close Feature Inspector
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
