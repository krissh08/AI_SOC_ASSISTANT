import React, { useState, useEffect, useCallback } from 'react';
import {
  uploadLogFile,
  fetchLogs,
  fetchIngestionBatches,
} from '../services/api';
import {
  UploadCloud,
  FileCheck,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Filter,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  Database,
  FileText,
} from 'lucide-react';

export const LogIngestion = () => {
  // File Upload State
  const [selectedFile, setSelectedFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState(null);
  const [uploadError, setUploadError] = useState(null);

  // Log Table & Filter State
  const [logs, setLogs] = useState([]);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(25);
  const [totalPages, setTotalPages] = useState(1);
  const [totalLogsCount, setTotalLogsCount] = useState(0);

  // Filter Form State
  const [filters, setFilters] = useState({
    event_type: '',
    username: '',
    source_ip: '',
    status: '',
  });

  // Recent Batches State
  const [batches, setBatches] = useState([]);

  // Fetch logs with current filters & page
  const loadLogs = useCallback(async () => {
    setLoadingLogs(true);
    const queryParams = {
      page,
      page_size: pageSize,
    };
    if (filters.event_type.trim()) queryParams.event_type = filters.event_type.trim();
    if (filters.username.trim()) queryParams.username = filters.username.trim();
    if (filters.source_ip.trim()) queryParams.source_ip = filters.source_ip.trim();
    if (filters.status) queryParams.status = filters.status;

    const res = await fetchLogs(queryParams);
    if (res.success && res.data) {
      setLogs(res.data.items || []);
      setTotalPages(res.data.total_pages || 1);
      setTotalLogsCount(res.data.total || 0);
    }
    setLoadingLogs(false);
  }, [page, pageSize, filters]);

  // Fetch upload batch history
  const loadBatches = useCallback(async () => {
    const res = await fetchIngestionBatches(5);
    if (res.success && res.data) {
      setBatches(res.data);
    }
  }, []);

  useEffect(() => {
    loadLogs();
    loadBatches();
  }, [loadLogs, loadBatches]);

  // Handle file selection
  const handleFileChange = (e) => {
    if (e.target.files && e.target.files[0]) {
      setSelectedFile(e.target.files[0]);
      setUploadError(null);
    }
  };

  // Handle File Upload Submit
  const handleUploadSubmit = async (e) => {
    e.preventDefault();
    if (!selectedFile) {
      setUploadError('Please select a security log file to upload.');
      return;
    }

    setUploading(true);
    setUploadError(null);
    setUploadResult(null);

    const res = await uploadLogFile(selectedFile);
    setUploading(false);

    if (res.success && res.data) {
      setUploadResult(res.data);
      setSelectedFile(null);
      // Reset file input element
      const fileInput = document.getElementById('log-file-input');
      if (fileInput) fileInput.value = '';

      // Reload logs table & batch history
      setPage(1);
      loadLogs();
      loadBatches();
    } else {
      setUploadError(res.error || 'Failed to upload log file.');
    }
  };

  // Selected log for Modal Inspection
  const [selectedLog, setSelectedLog] = useState(null);

  const handleFilterChange = (e) => {
    const { name, value } = e.target;
    setFilters((prev) => ({ ...prev, [name]: value }));
  };

  const handleApplyFilters = (e) => {
    e.preventDefault();
    setPage(1);
    loadLogs();
  };

  const handleClearFilters = () => {
    setFilters({
      event_type: '',
      username: '',
      source_ip: '',
      status: '',
    });
    setPage(1);
  };

  return (
    <div className="space-y-8">
      {/* Top Banner Header */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl flex items-center justify-between">
        <div>
          <div className="inline-flex items-center space-x-2 px-3 py-1 bg-cyan-500/10 border border-cyan-500/30 rounded-full text-cyan-400 text-xs font-sans mb-2">
            <FileText className="w-3.5 h-3.5" />
            <span>MODULE 2 — LOG INGESTION ENGINE</span>
          </div>
          <h1 className="text-2xl font-bold text-white font-sans">
            Security Log Ingestion
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Upload CSV, JSON, or TXT log files, validate incoming records, and view normalized database logs.
          </p>
        </div>
        <div className="hidden sm:flex items-center space-x-4 font-sans text-xs text-slate-400">
          <div className="p-3 bg-[#0a0d14] border border-slate-800 rounded-xl">
            Total Records: <span className="text-cyan-400 font-bold">{totalLogsCount}</span>
          </div>
        </div>
      </div>

      {/* Upload Section */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        <div className="lg:col-span-2 bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl">
          <h2 className="text-lg font-bold text-slate-100 mb-2 uppercase tracking-wide flex items-center space-x-2 font-sans">
            <UploadCloud className="w-5 h-5 text-cyan-400" />
            <span>Upload Security Logs</span>
          </h2>
          <p className="text-xs text-slate-400 mb-6">
            Supported log file formats: <strong className="text-cyan-400 font-sans">CSV | JSON | TXT</strong> (Max file size: 10MB)
          </p>

          <form onSubmit={handleUploadSubmit} className="space-y-6">
            <div className="border-2 border-dashed border-slate-800 hover:border-cyan-500/50 rounded-xl p-8 text-center bg-[#0a0d14]/50 transition-all cursor-pointer">
              <input
                id="log-file-input"
                type="file"
                accept=".csv,.json,.txt,.log"
                onChange={handleFileChange}
                className="hidden"
              />
              <label htmlFor="log-file-input" className="cursor-pointer block space-y-3">
                <FileCheck className="w-10 h-10 text-cyan-400 mx-auto animate-bounce" />
                <div className="text-sm font-mono text-slate-200">
                  {selectedFile ? (
                    <span className="text-cyan-400 font-bold">{selectedFile.name}</span>
                  ) : (
                    'Click to Choose File or drag & drop here'
                  )}
                </div>
                <div className="text-xs text-slate-500 font-mono">
                  {selectedFile
                    ? `Size: ${(selectedFile.size / 1024).toFixed(1)} KB`
                    : 'Supported: CSV | JSON | TXT'}
                </div>
              </label>
            </div>

            {uploadError && (
              <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-lg text-xs font-mono text-red-400 flex items-center space-x-2">
                <XCircle className="w-4 h-4 flex-shrink-0" />
                <span>{uploadError}</span>
              </div>
            )}

            <div className="flex items-center justify-between pt-2">
              <span className="text-xs text-slate-500 font-mono">
                Automatic format normalization & IP validation active
              </span>
              <button
                type="submit"
                disabled={uploading || !selectedFile}
                className="px-6 py-2.5 bg-cyan-600 hover:bg-cyan-500 disabled:bg-slate-800 disabled:text-slate-600 text-slate-900 font-sans text-xs font-bold rounded-lg transition-colors flex items-center space-x-2 shadow-lg glow-cyan"
              >
                {uploading ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" />
                    <span>Processing Ingestion...</span>
                  </>
                ) : (
                  <>
                    <UploadCloud className="w-4 h-4" />
                    <span>Upload Logs</span>
                  </>
                )}
              </button>
            </div>
          </form>
        </div>

        {/* Ingestion Result Banner Panel */}
        <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-bold font-sans text-slate-100 uppercase tracking-wide mb-4">
              Ingestion Status Result
            </h3>

            {uploadResult ? (
              <div className="space-y-4">
                <div className="flex items-center space-x-3 p-3 bg-[#0a0d14] border border-slate-800 rounded-lg">
                  {uploadResult.status === 'completed' ? (
                    <CheckCircle2 className="w-6 h-6 text-emerald-400" />
                  ) : (
                    <AlertTriangle className="w-6 h-6 text-amber-400" />
                  )}
                  <div>
                    <div className="text-xs text-slate-400 font-mono">Batch File</div>
                    <div className="text-sm font-mono text-cyan-400 font-bold">
                      {uploadResult.filename}
                    </div>
                  </div>
                </div>

                <div className="space-y-2 text-xs font-mono">
                  <div className="flex justify-between p-2 rounded bg-[#0a0d14]/60">
                    <span className="text-slate-400">Total Records:</span>
                    <span className="text-slate-100 font-bold">{uploadResult.total_records}</span>
                  </div>
                  <div className="flex justify-between p-2 rounded bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                    <span>Successfully Imported:</span>
                    <span className="font-bold">{uploadResult.successful_records}</span>
                  </div>
                  <div className="flex justify-between p-2 rounded bg-red-500/10 border border-red-500/20 text-red-400">
                    <span>Failed:</span>
                    <span className="font-bold">{uploadResult.failed_records}</span>
                  </div>
                </div>

                <div className="p-3 bg-[#0a0d14] border border-slate-800 rounded-lg text-xs font-mono">
                  <span className="text-slate-400">Batch Status: </span>
                  <span
                    className={`font-bold uppercase ${
                      uploadResult.status === 'completed'
                        ? 'text-emerald-400'
                        : 'text-amber-400'
                    }`}
                  >
                    {uploadResult.status.replace(/_/g, ' ')}
                  </span>
                </div>
              </div>
            ) : (
              <div className="text-center py-8 text-slate-500 font-mono text-xs space-y-2">
                <Database className="w-8 h-8 mx-auto text-slate-700" />
                <p>No recent upload performed in this session.</p>
                <p className="text-slate-600">Select a log file to ingest records.</p>
              </div>
            )}
          </div>

          {/* Recent Ingestion Batches Quick History */}
          {batches.length > 0 && (
            <div className="mt-6 pt-4 border-t border-slate-800 space-y-2 font-mono text-xs">
              <div className="text-slate-400 font-bold mb-1">Recent Ingestion Batches</div>
              {batches.slice(0, 3).map((b) => (
                <div key={b.id} className="flex justify-between items-center text-slate-400 bg-[#0a0d14] p-1.5 rounded">
                  <span className="truncate max-w-[140px] text-slate-300">{b.filename || `Batch #${b.id}`}</span>
                  <span className="text-emerald-400">{b.successful_records}/{b.total_records}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Filterable Log Viewer Section */}
      <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="flex items-center space-x-3">
            <Filter className="w-5 h-5 text-cyan-400" />
            <div>
              <h2 className="text-lg font-bold text-slate-100 uppercase tracking-wide font-sans">
                Ingested Security Logs
              </h2>
              <p className="text-xs text-slate-400">Filterable list of normalized security events from PostgreSQL</p>
            </div>
          </div>

          <button
            onClick={() => loadLogs()}
            disabled={loadingLogs}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 font-sans text-xs rounded-lg transition-colors flex items-center space-x-2"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingLogs ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>

        {/* Filter Inputs */}
        <form onSubmit={handleApplyFilters} className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-5 gap-4">
          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1">Event Type</label>
            <input
              type="text"
              name="event_type"
              value={filters.event_type}
              onChange={handleFilterChange}
              placeholder="e.g. login, file_access"
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1">Username</label>
            <input
              type="text"
              name="username"
              value={filters.username}
              onChange={handleFilterChange}
              placeholder="e.g. rahul, admin"
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1">Source IP</label>
            <input
              type="text"
              name="source_ip"
              value={filters.source_ip}
              onChange={handleFilterChange}
              placeholder="e.g. 192.168.1.20"
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1">Status</label>
            <select
              name="status"
              value={filters.status}
              onChange={handleFilterChange}
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">All Statuses</option>
              <option value="success">Success</option>
              <option value="failed">Failed</option>
              <option value="pending">Pending</option>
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

        {/* Logs Table */}
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left border-collapse font-sans text-xs">
            <thead>
              <tr className="bg-[#0a0d14] border-b border-slate-800 text-slate-400 uppercase">
                <th className="p-3">Timestamp</th>
                <th className="p-3">Event Type</th>
                <th className="p-3">User</th>
                <th className="p-3">Source IP</th>
                <th className="p-3">Status</th>
                <th className="p-3">Source App</th>
                <th className="p-3 text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-[#121824]">
              {loadingLogs ? (
                <tr>
                  <td colSpan="7" className="p-8 text-center text-slate-500">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-cyan-400" />
                    Fetching security logs from database...
                  </td>
                </tr>
              ) : logs.length === 0 ? (
                <tr>
                  <td colSpan="7" className="p-8 text-center text-slate-500">
                    No matching security logs found in database.
                  </td>
                </tr>
              ) : (
                logs.map((log) => (
                  <tr
                    key={log.id}
                    onClick={() => setSelectedLog(log)}
                    className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                  >
                    <td className="p-3 text-slate-300 whitespace-nowrap">
                      {log.timestamp ? new Date(log.timestamp).toLocaleString() : 'N/A'}
                    </td>
                    <td className="p-3 font-semibold text-cyan-400 whitespace-nowrap">
                      {log.event_type || 'generic_event'}
                    </td>
                    <td className="p-3 text-slate-200 font-medium">
                      {log.username || '—'}
                    </td>
                    <td className="p-3 text-slate-300">
                      {log.source_ip || '—'}
                    </td>
                    <td className="p-3">
                      <span
                        className={`inline-block px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${
                          log.status === 'success'
                            ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
                            : log.status === 'failed'
                            ? 'bg-red-500/10 text-red-400 border-red-500/20'
                            : 'bg-slate-500/10 text-slate-400 border-slate-500/20'
                        }`}
                      >
                        {log.status || 'unknown'}
                      </span>
                    </td>
                    <td className="p-3 text-slate-400">
                      {log.source || 'system'}
                    </td>
                    <td className="p-3 text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedLog(log);
                        }}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-cyan-400 rounded text-[11px] font-mono"
                      >
                        Inspect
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
            <span className="text-slate-200 font-bold">{totalPages}</span> ({totalLogsCount} total logs)
          </div>

          <div className="flex items-center space-x-2">
            <button
              onClick={() => setPage((p) => Math.max(p - 1, 1))}
              disabled={page <= 1 || loadingLogs}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 rounded text-slate-300"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="px-2">{page} / {totalPages}</span>
            <button
              onClick={() => setPage((p) => Math.min(p + 1, totalPages))}
              disabled={page >= totalPages || loadingLogs}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 rounded text-slate-300"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Log Inspection Detail Modal */}
      {selectedLog && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm font-sans">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-3xl w-full max-h-[90vh] overflow-y-auto shadow-2xl p-6 font-sans space-y-6">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div>
                <span className="text-xs text-cyan-400 font-bold">LOG RECORD INSPECTOR #{selectedLog.id}</span>
                <h3 className="text-xl font-bold text-white mt-1">
                  {selectedLog.event_type || 'Security Event'}
                </h3>
              </div>
              <button
                onClick={() => setSelectedLog(null)}
                className="p-2 text-slate-400 hover:text-white rounded-lg bg-slate-800"
              >
                ✕
              </button>
            </div>

            <div className="grid grid-cols-2 gap-4 text-xs">
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Timestamp</span>
                <span className="text-slate-200">{new Date(selectedLog.timestamp).toLocaleString()}</span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Status</span>
                <span className={`font-bold ${selectedLog.status === 'success' ? 'text-emerald-400' : 'text-red-400'}`}>
                  {selectedLog.status}
                </span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Username</span>
                <span className="text-slate-200">{selectedLog.username || 'N/A'}</span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Source IP</span>
                <span className="text-cyan-400">{selectedLog.source_ip || 'N/A'}</span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Hostname</span>
                <span className="text-slate-200">{selectedLog.hostname || 'N/A'}</span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Source App</span>
                <span className="text-slate-200">{selectedLog.source || 'N/A'}</span>
              </div>
            </div>

            {selectedLog.message && (
              <div>
                <span className="text-xs text-slate-400 block mb-1">Log Message</span>
                <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800 text-xs text-slate-300">
                  {selectedLog.message}
                </div>
              </div>
            )}

            {selectedLog.raw_log && (
              <div>
                <span className="text-xs text-slate-400 block mb-1">Raw Log Representation</span>
                <pre className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800 text-[11px] text-cyan-300 overflow-x-auto whitespace-pre-wrap">
                  {selectedLog.raw_log}
                </pre>
              </div>
            )}

            <div className="flex justify-end">
              <button
                onClick={() => setSelectedLog(null)}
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
