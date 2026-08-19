import React, { useState, useEffect } from 'react';
import {
  executeHuntQuery,
  investigateEntity,
  getInvestigationTimeline,
  fetchSavedHunts,
  createSavedHunt,
  deleteSavedHunt,
  exportHuntResults,
  analyzeHuntWithAI,
} from '../services/api';

export default function ThreatHuntingWorkspace() {
  // Query Filters State
  const [filters, setFilters] = useState({
    username: '',
    source_ip: '',
    destination_ip: '',
    hostname: '',
    event_category: '',
    normalized_status: '',
    severity: '',
    indicator: '',
    is_failed_event: false,
    is_anomaly: false,
  });

  // Query Results & Status
  const [events, setEvents] = useState([]);
  const [totalCount, setTotalCount] = useState(0);
  const [execTimeMs, setExecTimeMs] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  // Active Entity Detail Inspector
  const [selectedEntity, setSelectedEntity] = useState(null); // { type, value }
  const [entityDetails, setEntityDetails] = useState(null);
  const [entityLoading, setEntityLoading] = useState(false);

  // Timeline State
  const [timeline, setTimeline] = useState([]);
  const [timelineLoading, setTimelineLoading] = useState(false);

  // Saved Hunts
  const [savedHunts, setSavedHunts] = useState([]);
  const [saveName, setSaveName] = useState('');
  const [showSaveModal, setShowSaveModal] = useState(false);

  // AI Hunt Analysis State
  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [aiLoading, setAiLoading] = useState(false);

  useEffect(() => {
    runHuntQuery();
    loadSavedHunts();
  }, []);

  const handleFilterChange = (e) => {
    const { name, value, type, checked } = e.target;
    setFilters((prev) => ({
      ...prev,
      [name]: type === 'checkbox' ? checked : value,
    }));
  };

  const runHuntQuery = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await executeHuntQuery(filters);
      if (res.success) {
        setEvents(res.data.events || []);
        setTotalCount(res.data.total || 0);
        setExecTimeMs(res.data.query_execution_time_ms || 0);
      } else {
        setError(res.error || 'Failed to execute threat hunt query');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const clearFilters = () => {
    setFilters({
      username: '',
      source_ip: '',
      destination_ip: '',
      hostname: '',
      event_category: '',
      normalized_status: '',
      severity: '',
      indicator: '',
      is_failed_event: false,
      is_anomaly: false,
    });
  };

  const loadSavedHunts = async () => {
    const res = await fetchSavedHunts();
    if (res.success) {
      setSavedHunts(res.data || []);
    }
  };

  const handleSaveQuery = async () => {
    if (!saveName.trim()) return;
    const res = await createSavedHunt({
      name: saveName.trim(),
      query_definition: filters,
    });
    if (res.success) {
      setShowSaveModal(false);
      setSaveName('');
      loadSavedHunts();
    }
  };

  const handleRunSavedHunt = (hunt) => {
    if (hunt.query_definition) {
      setFilters(hunt.query_definition);
      executeHuntQuery(hunt.query_definition).then((res) => {
        if (res.success) {
          setEvents(res.data.events || []);
          setTotalCount(res.data.total || 0);
          setExecTimeMs(res.data.query_execution_time_ms || 0);
        }
      });
    }
  };

  const handleDeleteSavedHunt = async (huntId) => {
    const res = await deleteSavedHunt(huntId);
    if (res.success) {
      loadSavedHunts();
    }
  };

  const inspectEntityPivot = async (type, value) => {
    if (!value) return;
    setSelectedEntity({ type, value });
    setEntityLoading(true);
    setEntityDetails(null);
    try {
      const res = await investigateEntity(type, value);
      if (res.success) {
        setEntityDetails(res.data);
      }
    } finally {
      setEntityLoading(false);
    }
  };

  const loadTimeline = async () => {
    setTimelineLoading(true);
    try {
      const entityVal = selectedEntity?.value || filters.username || filters.source_ip || '';
      const res = await getInvestigationTimeline({ entity: entityVal, limit: 100 });
      if (res.success) {
        setTimeline(res.data || []);
      }
    } finally {
      setTimelineLoading(false);
    }
  };

  const handleExport = async (format) => {
    if (!events.length) return;
    const res = await exportHuntResults(events, format);
    if (res.success) {
      const blob = new Blob([res.data], { type: format === 'json' ? 'application/json' : 'text/csv' });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `threat_hunt_export.${format}`;
      a.click();
    }
  };

  const handleAIAnalyze = async () => {
    if (!events.length) return;
    setAiLoading(true);
    try {
      const res = await analyzeHuntWithAI(events, 'Threat hunting investigation assessment.');
      if (res.success) {
        setAiAnalysis(res.data);
      }
    } finally {
      setAiLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6 space-y-6">
      {/* Header Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-cyan-400 flex items-center gap-2">
            <span>🎯 Threat Hunting & Investigation Workspace</span>
          </h1>
          <p className="text-sm text-slate-400">
            Interactive multi-entity search, forensic pivoting, investigation timeline, and AI analysis.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowSaveModal(true)}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-sm font-medium border border-slate-700 transition"
          >
            💾 Save Query
          </button>
          <button
            onClick={() => handleExport('csv')}
            disabled={!events.length}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-sm font-medium border border-slate-700 disabled:opacity-50 transition"
          >
            📥 Export CSV
          </button>
          <button
            onClick={() => handleExport('json')}
            disabled={!events.length}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-sm font-medium border border-slate-700 disabled:opacity-50 transition"
          >
            📄 Export JSON
          </button>
          <button
            onClick={handleAIAnalyze}
            disabled={!events.length || aiLoading}
            className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-sm font-semibold shadow transition flex items-center gap-1"
          >
            {aiLoading ? '🤖 Analyzing...' : '🤖 AI Hunt Analysis'}
          </button>
        </div>
      </div>

      {/* Query Builder Controls */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5 space-y-4 shadow-lg">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div>
            <label className="block text-xs font-semibold text-slate-400 mb-1">Username</label>
            <input
              type="text"
              name="username"
              value={filters.username}
              onChange={handleFilterChange}
              placeholder="e.g. admin, jsmith"
              className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-400 mb-1">Source IP</label>
            <input
              type="text"
              name="source_ip"
              value={filters.source_ip}
              onChange={handleFilterChange}
              placeholder="e.g. 192.168.1.50"
              className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-400 mb-1">Hostname</label>
            <input
              type="text"
              name="hostname"
              value={filters.hostname}
              onChange={handleFilterChange}
              placeholder="e.g. DC-01, WORKSTATION"
              className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-400 mb-1">Indicator / Search Text</label>
            <input
              type="text"
              name="indicator"
              value={filters.indicator}
              onChange={handleFilterChange}
              placeholder="Keyword or Hash..."
              className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-400 mb-1">Category</label>
            <select
              name="event_category"
              value={filters.event_category}
              onChange={handleFilterChange}
              className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">All Categories</option>
              <option value="authentication">Authentication</option>
              <option value="process_creation">Process Creation</option>
              <option value="network">Network Connection</option>
              <option value="file_system">File System</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-400 mb-1">Status</label>
            <select
              name="normalized_status"
              value={filters.normalized_status}
              onChange={handleFilterChange}
              className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">All Statuses</option>
              <option value="success">Success</option>
              <option value="failure">Failure</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-400 mb-1">Severity</label>
            <select
              name="severity"
              value={filters.severity}
              onChange={handleFilterChange}
              className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div className="flex items-center gap-4 pt-5">
            <label className="flex items-center gap-1.5 text-xs font-medium text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                name="is_failed_event"
                checked={filters.is_failed_event}
                onChange={handleFilterChange}
                className="rounded border-slate-700 bg-slate-950 text-cyan-500 focus:ring-0"
              />
              Failed Events Only
            </label>
            <label className="flex items-center gap-1.5 text-xs font-medium text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                name="is_anomaly"
                checked={filters.is_anomaly}
                onChange={handleFilterChange}
                className="rounded border-slate-700 bg-slate-950 text-cyan-500 focus:ring-0"
              />
              Anomalies Only
            </label>
          </div>
        </div>

        <div className="flex items-center justify-between pt-2 border-t border-slate-800">
          <div className="text-xs text-slate-400">
            Query returned <span className="text-cyan-400 font-bold">{totalCount}</span> events in{' '}
            <span className="text-slate-200">{execTimeMs} ms</span>.
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={clearFilters}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-sm font-medium border border-slate-700 transition"
            >
              Clear
            </button>
            <button
              onClick={runHuntQuery}
              disabled={loading}
              className="px-5 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-sm font-semibold shadow transition"
            >
              {loading ? 'Searching...' : '🔍 Run Hunt Query'}
            </button>
          </div>
        </div>
      </div>

      {/* Main Grid: Events Results + Entity Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Events Table (2 Cols) */}
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-lg p-5 shadow-lg space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-200">Security Events ({events.length})</h2>
            <button
              onClick={loadTimeline}
              className="text-xs text-cyan-400 hover:underline font-medium"
            >
              ⚡ Build Investigation Timeline
            </button>
          </div>

          {error && <div className="p-3 bg-red-950 border border-red-800 text-red-300 rounded text-sm">{error}</div>}

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-slate-950 text-slate-400 uppercase border-b border-slate-800">
                <tr>
                  <th className="px-3 py-2">Timestamp</th>
                  <th className="px-3 py-2">Category</th>
                  <th className="px-3 py-2">Action</th>
                  <th className="px-3 py-2">User</th>
                  <th className="px-3 py-2">Source IP</th>
                  <th className="px-3 py-2">Host</th>
                  <th className="px-3 py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/50">
                {events.length === 0 ? (
                  <tr>
                    <td colSpan="7" className="px-3 py-6 text-center text-slate-500">
                      No security events matched the current hunt criteria.
                    </td>
                  </tr>
                ) : (
                  events.map((e) => (
                    <tr key={e.id} className="hover:bg-slate-800/40 transition">
                      <td className="px-3 py-2 whitespace-nowrap text-slate-400">{e.timestamp?.slice(0, 19)}</td>
                      <td className="px-3 py-2 font-mono text-cyan-400">{e.event_category}</td>
                      <td className="px-3 py-2 font-semibold text-slate-200">{e.normalized_action}</td>
                      <td className="px-3 py-2">
                        {e.username ? (
                          <button
                            onClick={() => inspectEntityPivot('username', e.username)}
                            className="text-cyan-400 hover:underline font-medium"
                          >
                            {e.username}
                          </button>
                        ) : (
                          '-'
                        )}
                      </td>
                      <td className="px-3 py-2">
                        {e.source_ip ? (
                          <button
                            onClick={() => inspectEntityPivot('ip', e.source_ip)}
                            className="text-cyan-400 hover:underline font-mono"
                          >
                            {e.source_ip}
                          </button>
                        ) : (
                          '-'
                        )}
                      </td>
                      <td className="px-3 py-2">
                        {e.hostname ? (
                          <button
                            onClick={() => inspectEntityPivot('hostname', e.hostname)}
                            className="text-cyan-400 hover:underline"
                          >
                            {e.hostname}
                          </button>
                        ) : (
                          '-'
                        )}
                      </td>
                      <td className="px-3 py-2">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                            e.normalized_status === 'failure'
                              ? 'bg-red-950/80 text-red-400 border border-red-800'
                              : 'bg-emerald-950/80 text-emerald-400 border border-emerald-800'
                          }`}
                        >
                          {e.normalized_status}
                        </span>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Entity Inspector Panel (1 Col) */}
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5 shadow-lg space-y-4">
          <h2 className="text-base font-semibold text-slate-200 border-b border-slate-800 pb-2">
            Inspector: {selectedEntity ? `${selectedEntity.type.toUpperCase()}: ${selectedEntity.value}` : 'Select an Entity'}
          </h2>

          {entityLoading ? (
            <div className="text-sm text-slate-400 italic py-6 text-center">Loading entity details...</div>
          ) : entityDetails ? (
            <div className="space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-2 bg-slate-950 p-3 rounded border border-slate-800">
                <div>
                  <span className="text-slate-400 block">Total Events:</span>
                  <span className="text-lg font-bold text-cyan-400">{entityDetails.event_count}</span>
                </div>
                <div>
                  <span className="text-slate-400 block">Failures:</span>
                  <span className="text-lg font-bold text-red-400">{entityDetails.failed_events}</span>
                </div>
                <div>
                  <span className="text-slate-400 block">Alerts:</span>
                  <span className="text-sm font-semibold text-amber-400">{entityDetails.alert_count}</span>
                </div>
                <div>
                  <span className="text-slate-400 block">Incidents:</span>
                  <span className="text-sm font-semibold text-purple-400">{entityDetails.incident_count}</span>
                </div>
              </div>

              {entityDetails.related_users?.length > 0 && (
                <div>
                  <h4 className="font-semibold text-slate-300 mb-1">Related Users</h4>
                  <div className="flex flex-wrap gap-1">
                    {entityDetails.related_users.map((u) => (
                      <button
                        key={u}
                        onClick={() => inspectEntityPivot('username', u)}
                        className="px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-cyan-300 rounded border border-slate-700"
                      >
                        {u}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {entityDetails.related_ips?.length > 0 && (
                <div>
                  <h4 className="font-semibold text-slate-300 mb-1">Related IPs</h4>
                  <div className="flex flex-wrap gap-1">
                    {entityDetails.related_ips.map((ip) => (
                      <button
                        key={ip}
                        onClick={() => inspectEntityPivot('ip', ip)}
                        className="px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-cyan-300 rounded border border-slate-700 font-mono"
                      >
                        {ip}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="text-sm text-slate-500 py-6 text-center">
              Click any Username, IP, or Host in the table to inspect forensic pivot details.
            </div>
          )}
        </div>
      </div>

      {/* Investigation Timeline Visualizer */}
      {timeline.length > 0 && (
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-5 shadow-lg space-y-4">
          <h2 className="text-base font-semibold text-cyan-400">Chronological Investigation Timeline ({timeline.length})</h2>
          <div className="space-y-3 max-h-80 overflow-y-auto pr-2">
            {timeline.map((item) => (
              <div
                key={item.id}
                className="flex items-start gap-4 p-3 bg-slate-950 border border-slate-800 rounded text-xs"
              >
                <span className="text-slate-400 font-mono whitespace-nowrap">{item.timestamp?.slice(0, 19)}</span>
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                    item.item_type === 'alert'
                      ? 'bg-amber-950 text-amber-400 border border-amber-800'
                      : item.item_type === 'incident'
                      ? 'bg-purple-950 text-purple-400 border border-purple-800'
                      : 'bg-cyan-950 text-cyan-400 border border-cyan-800'
                  }`}
                >
                  {item.item_type}
                </span>
                <div className="flex-1">
                  <span className="font-bold text-slate-200 block">{item.title}</span>
                  <span className="text-slate-400">{item.description}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Saved Hunts Panel */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5 shadow-lg space-y-3">
        <h2 className="text-base font-semibold text-slate-200">Saved Threat Hunts ({savedHunts.length})</h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {savedHunts.map((h) => (
            <div key={h.id} className="bg-slate-950 border border-slate-800 p-3 rounded flex justify-between items-center text-xs">
              <div>
                <span className="font-bold text-cyan-400 block">{h.name}</span>
                <span className="text-slate-400">{h.description || 'Saved hunt query'}</span>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => handleRunSavedHunt(h)} className="px-2 py-1 bg-cyan-700 hover:bg-cyan-600 text-white rounded font-medium">
                  Run
                </button>
                <button onClick={() => handleDeleteSavedHunt(h.id)} className="px-2 py-1 bg-red-950 text-red-400 hover:bg-red-900 rounded border border-red-800">
                  Delete
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* AI Analysis Result Modal / Section */}
      {aiAnalysis && (
        <div className="bg-slate-900 border border-cyan-800 rounded-lg p-5 shadow-xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2">
            <h2 className="text-base font-bold text-cyan-400">🤖 AI Hunt Analysis Assessment</h2>
            <button onClick={() => setAiAnalysis(null)} className="text-slate-400 hover:text-slate-200">✕ Close</button>
          </div>
          <p className="text-sm text-slate-200 leading-relaxed">{aiAnalysis.summary}</p>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <h4 className="font-semibold text-slate-300 mb-1">Key Observations</h4>
              <ul className="list-disc pl-4 space-y-1 text-slate-300">
                {aiAnalysis.key_observations?.map((obs, idx) => (
                  <li key={idx}>
                    {obs.observation}{' '}
                    {obs.evidence_event_ids?.length > 0 && (
                      <span className="text-cyan-400 font-mono text-[10px]">
                        [Events: {obs.evidence_event_ids.join(', ')}]
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            </div>

            <div>
              <h4 className="font-semibold text-slate-300 mb-1">Recommended Next Steps</h4>
              <ol className="list-decimal pl-4 space-y-1 text-slate-300">
                {aiAnalysis.recommended_next_investigation_steps?.map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ol>
            </div>
          </div>
        </div>
      )}

      {/* Save Query Modal */}
      {showSaveModal && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-6 w-full max-w-md space-y-4">
            <h3 className="text-lg font-bold text-slate-100">Save Hunt Query</h3>
            <input
              type="text"
              value={saveName}
              onChange={(e) => setSaveName(e.target.value)}
              placeholder="Query Name..."
              className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
            <div className="flex justify-end gap-2">
              <button onClick={() => setShowSaveModal(false)} className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-sm font-medium">
                Cancel
              </button>
              <button onClick={handleSaveQuery} className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-sm font-semibold">
                Save
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
