import React, { useState, useEffect, useCallback } from 'react';
import {
  trainMLModel,
  runMLDetect,
  fetchMLResults,
  fetchActiveMLModel,
  fetchMLStatistics,
} from '../services/api';
import {
  BrainCircuit,
  Play,
  RefreshCw,
  Sliders,
  Filter,
  CheckCircle2,
  AlertTriangle,
  Info,
  ChevronLeft,
  ChevronRight,
  Eye,
  Activity,
  Layers,
  Sparkles,
} from 'lucide-react';

export const MLDetection = () => {
  // ML Active Model & Statistics State
  const [activeModel, setActiveModel] = useState(null);
  const [loadingActiveModel, setLoadingActiveModel] = useState(false);
  const [stats, setStats] = useState({
    active_model: null,
    total_results: 0,
    normal: 0,
    anomalous: 0,
    by_severity: { low: 0, medium: 0, high: 0, critical: 0 },
  });

  // Action State
  const [training, setTraining] = useState(false);
  const [trainResult, setTrainResult] = useState(null);
  const [trainError, setTrainError] = useState(null);

  const [detecting, setDetecting] = useState(false);
  const [detectResult, setDetectResult] = useState(null);
  const [detectError, setDetectError] = useState(null);

  // Training Parameters
  const [minSamples, setMinSamples] = useState(50);
  const [contamination, setContamination] = useState(0.05);

  // Anomaly Results Table State
  const [results, setResults] = useState([]);
  const [loadingResults, setLoadingResults] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(25);
  const [totalPages, setTotalPages] = useState(1);
  const [totalResultsCount, setTotalResultsCount] = useState(0);

  // Filters
  const [filters, setFilters] = useState({
    prediction: '',
    severity: '',
    min_score: '',
  });

  // Selected Result Detail Modal
  const [selectedResult, setSelectedResult] = useState(null);

  // Load Model Metadata & Statistics
  const loadModelAndStats = useCallback(async () => {
    setLoadingActiveModel(true);
    const modelRes = await fetchActiveMLModel();
    if (modelRes.success && modelRes.data) {
      setActiveModel(modelRes.data);
    } else {
      setActiveModel(null);
    }
    setLoadingActiveModel(false);

    const statsRes = await fetchMLStatistics();
    if (statsRes.success && statsRes.data) {
      setStats(statsRes.data);
    }
  }, []);

  // Load Anomaly Results
  const loadResults = useCallback(async () => {
    setLoadingResults(true);
    const queryParams = { page, page_size: pageSize };
    if (filters.prediction) queryParams.prediction = filters.prediction;
    if (filters.severity) queryParams.severity = filters.severity;
    if (filters.min_score !== '') queryParams.min_score = parseFloat(filters.min_score);

    const res = await fetchMLResults(queryParams);
    if (res.success && res.data) {
      setResults(res.data.items || []);
      setTotalPages(res.data.total_pages || 1);
      setTotalResultsCount(res.data.total || 0);
    }
    setLoadingResults(false);
  }, [page, pageSize, filters]);

  useEffect(() => {
    loadModelAndStats();
    loadResults();
  }, [loadModelAndStats, loadResults]);

  // Handle Model Training
  const handleTrainModel = async () => {
    setTraining(true);
    setTrainError(null);
    setTrainResult(null);

    const res = await trainMLModel({
      n_estimators: 200,
      contamination: parseFloat(contamination),
      random_state: 42,
      min_samples: parseInt(minSamples),
      force_retrain: true,
    });
    setTraining(false);

    if (res.success && res.data) {
      setTrainResult(res.data);
      loadModelAndStats();
    } else {
      setTrainError(res.error || 'Failed to train ML model.');
    }
  };

  // Handle ML Detection Inference
  const handleRunDetection = async () => {
    setDetecting(true);
    setDetectError(null);
    setDetectResult(null);

    const res = await runMLDetect(1000, true);
    setDetecting(false);

    if (res.success && res.data) {
      setDetectResult(res.data);
      loadModelAndStats();
      setPage(1);
      loadResults();
    } else {
      setDetectError(res.error || 'Failed to run ML detection inference.');
    }
  };

  const handleFilterChange = (e) => {
    const { name, value } = e.target;
    setFilters((prev) => ({ ...prev, [name]: value }));
  };

  const handleApplyFilters = (e) => {
    e.preventDefault();
    setPage(1);
    loadResults();
  };

  const handleClearFilters = () => {
    setFilters({
      prediction: '',
      severity: '',
      min_score: '',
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

  // Prediction Badges
  const predictionBadge = (pred) => {
    const p = (pred || '').toLowerCase();
    if (p === 'anomalous') return 'bg-purple-500/20 border-purple-500/50 text-purple-300 font-bold';
    return 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400';
  };

  return (
    <div className="space-y-8">
      {/* Top Banner Header */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl flex items-center justify-between">
        <div>
          <div className="inline-flex items-center space-x-2 px-3 py-1 bg-purple-500/10 border border-purple-500/30 rounded-full text-purple-400 text-xs font-sans mb-2">
            <BrainCircuit className="w-3.5 h-3.5" />
            <span>MODULE 5 — UNSUPERVISED ISOLATION FOREST ANOMALY ENGINE</span>
          </div>
          <h1 className="text-2xl font-bold text-white font-sans">
            Machine Learning Anomaly Detection
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Unsupervised behavioral outlier detection evaluating event context and time-window aggregates.
          </p>
        </div>

        <div className="flex items-center space-x-3 font-sans">
          <button
            onClick={handleRunDetection}
            disabled={detecting || !activeModel}
            className="px-5 py-2.5 bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-bold text-xs rounded-lg transition-colors flex items-center space-x-2 shadow-lg glow-purple"
          >
            {detecting ? (
              <RefreshCw className="w-4 h-4 animate-spin text-white" />
            ) : (
              <Play className="w-4 h-4 text-white fill-current" />
            )}
            <span>Run ML Detection</span>
          </button>
        </div>
      </div>

      {/* Active Model Status & Training Controls Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8 font-sans">
        {/* Active Model Overview Card */}
        <div className="lg:col-span-2 bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-4">
          <div className="flex justify-between items-center border-b border-slate-800 pb-3">
            <h2 className="text-sm font-bold text-slate-100 uppercase tracking-wide flex items-center space-x-2">
              <Sparkles className="w-4 h-4 text-purple-400" />
              <span>Active Machine Learning Model</span>
            </h2>
            {activeModel ? (
              <span className="px-2.5 py-0.5 bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 rounded text-[11px] font-bold uppercase">
                Status: Active (v{activeModel.version})
              </span>
            ) : (
              <span className="px-2.5 py-0.5 bg-red-500/10 border border-red-500/30 text-red-400 rounded text-[11px] font-bold uppercase">
                No Active Model
              </span>
            )}
          </div>

          {activeModel ? (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block text-[11px]">Algorithm</span>
                <span className="text-purple-400 font-bold">{activeModel.model_type}</span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block text-[11px]">Version</span>
                <span className="text-slate-200 font-bold">v{activeModel.version}</span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block text-[11px]">Training Samples</span>
                <span className="text-slate-200 font-bold">{activeModel.training_samples} Events</span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block text-[11px]">Feature Schema</span>
                <span className="text-cyan-400 font-bold">{activeModel.feature_schema?.length || 20} Features</span>
              </div>
            </div>
          ) : (
            <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-lg text-slate-400 text-xs">
              No active machine learning model is available in PostgreSQL database. Train a model below using stored processed events.
            </div>
          )}

          {/* Model Training Controls Form */}
          <div className="pt-3 border-t border-slate-800 space-y-3">
            <h3 className="text-xs font-bold text-slate-300 uppercase">Train New Model</h3>
            <div className="flex flex-col sm:flex-row items-center gap-4">
              <div className="w-full sm:w-1/2">
                <label className="block text-[11px] text-slate-400 mb-1">Min Training Samples</label>
                <select
                  value={minSamples}
                  onChange={(e) => setMinSamples(e.target.value)}
                  className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-purple-500 focus:outline-none"
                >
                  <option value={10}>10 Samples (Fast Test)</option>
                  <option value={50}>50 Samples (Standard Dev)</option>
                  <option value={100}>100 Samples (Production)</option>
                </select>
              </div>

              <div className="w-full sm:w-1/2">
                <label className="block text-[11px] text-slate-400 mb-1">Contamination Ratio</label>
                <select
                  value={contamination}
                  onChange={(e) => setContamination(e.target.value)}
                  className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-purple-500 focus:outline-none"
                >
                  <option value={0.01}>0.01 (1% Outliers)</option>
                  <option value={0.05}>0.05 (5% Outliers)</option>
                  <option value={0.10}>0.10 (10% Outliers)</option>
                </select>
              </div>

              <div className="pt-4 w-full sm:w-auto">
                <button
                  onClick={handleTrainModel}
                  disabled={training}
                  className="w-full sm:w-auto px-4 py-2 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-purple-400 border border-purple-500/30 text-xs font-bold rounded-lg transition-colors flex items-center justify-center space-x-2"
                >
                  {training ? <RefreshCw className="w-3.5 h-3.5 animate-spin text-purple-400" /> : <BrainCircuit className="w-3.5 h-3.5" />}
                  <span>Train Model</span>
                </button>
              </div>
            </div>

            {trainResult && (
              <div className="p-3 bg-purple-500/10 border border-purple-500/30 rounded-lg text-xs text-purple-300">
                <strong>Training Completed:</strong> {trainResult.message}
              </div>
            )}
            {trainError && (
              <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-400">
                {trainError}
              </div>
            )}
          </div>
        </div>

        {/* ML Results Summary Panel */}
        <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl flex flex-col justify-between">
          <h2 className="text-sm font-bold text-slate-100 uppercase tracking-wide mb-4">
            ML Prediction Summary
          </h2>

          <div className="space-y-3 text-xs">
            <div className="flex justify-between items-center p-2.5 bg-[#0a0d14] rounded-lg border border-slate-800">
              <span className="text-slate-400">Total Events Evaluated</span>
              <span className="text-slate-100 font-bold">{stats.total_results}</span>
            </div>
            <div className="flex justify-between items-center p-2.5 bg-emerald-500/10 rounded-lg border border-emerald-500/20 text-emerald-400">
              <span>Normal Behavior</span>
              <span className="font-bold">{stats.normal}</span>
            </div>
            <div className="flex justify-between items-center p-2.5 bg-purple-500/10 rounded-lg border border-purple-500/20 text-purple-300">
              <span>Anomalous Outliers</span>
              <span className="font-bold">{stats.anomalous}</span>
            </div>
            <div className="flex justify-between items-center p-2.5 bg-rose-500/10 rounded-lg border border-rose-500/20 text-rose-400">
              <span>High / Critical Anomalies</span>
              <span className="font-bold">{(stats.by_severity?.high || 0) + (stats.by_severity?.critical || 0)}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Filterable Anomaly Results Table */}
      <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="flex items-center space-x-3 font-sans">
            <Filter className="w-5 h-5 text-purple-400" />
            <div>
              <h2 className="text-lg font-bold text-slate-100 uppercase tracking-wide">
                ML Anomaly Detection Results
              </h2>
              <p className="text-xs text-slate-400">Isolation Forest normalized anomaly scores (0.0=normal, 1.0=outlier)</p>
            </div>
          </div>

          <button
            onClick={() => loadResults()}
            disabled={loadingResults}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 font-sans text-xs rounded-lg transition-colors flex items-center space-x-2"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingResults ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>

        {/* Filter Form */}
        <form onSubmit={handleApplyFilters} className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-4 font-sans">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Prediction</label>
            <select
              name="prediction"
              value={filters.prediction}
              onChange={handleFilterChange}
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-purple-500 focus:outline-none"
            >
              <option value="">All Predictions</option>
              <option value="anomalous">Anomalous</option>
              <option value="normal">Normal</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Severity</label>
            <select
              name="severity"
              value={filters.severity}
              onChange={handleFilterChange}
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-purple-500 focus:outline-none"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Min Score</label>
            <select
              name="min_score"
              value={filters.min_score}
              onChange={handleFilterChange}
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:border-purple-500 focus:outline-none"
            >
              <option value="">Min Score: Any</option>
              <option value="0.50">Score &gt;= 0.50 (Medium+)</option>
              <option value="0.70">Score &gt;= 0.70 (High+)</option>
              <option value="0.90">Score &gt;= 0.90 (Critical)</option>
            </select>
          </div>

          <div className="flex items-end space-x-2">
            <button
              type="submit"
              className="flex-1 px-3 py-1.5 bg-purple-600 hover:bg-purple-500 text-white text-xs font-bold rounded-lg transition-colors"
            >
              Apply Filter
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

        {/* Anomaly Results Table */}
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left border-collapse font-sans text-xs">
            <thead>
              <tr className="bg-[#0a0d14] border-b border-slate-800 text-slate-400 uppercase">
                <th className="p-3">Event ID</th>
                <th className="p-3">Prediction</th>
                <th className="p-3">Anomaly Score</th>
                <th className="p-3">Severity</th>
                <th className="p-3">Created At</th>
                <th className="p-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-[#121824]">
              {loadingResults ? (
                <tr>
                  <td colSpan="6" className="p-8 text-center text-slate-500">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-purple-400" />
                    Fetching ML anomaly detection results...
                  </td>
                </tr>
              ) : results.length === 0 ? (
                <tr>
                  <td colSpan="6" className="p-8 text-center text-slate-500">
                    No ML anomaly results found. Train a model and run ML detection inference to evaluate events.
                  </td>
                </tr>
              ) : (
                results.map((res) => (
                  <tr
                    key={res.id}
                    onClick={() => setSelectedResult(res)}
                    className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                  >
                    <td className="p-3 text-cyan-400 font-bold">Event #{res.processed_event_id}</td>
                    <td className="p-3">
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] uppercase border ${predictionBadge(res.prediction)}`}>
                        {res.prediction}
                      </span>
                    </td>
                    <td className="p-3">
                      <div className="flex items-center space-x-3 w-44">
                        <span className="font-bold text-slate-200 w-10 text-right">{res.anomaly_score.toFixed(3)}</span>
                        <div className="flex-1 bg-slate-800 h-2 rounded-full overflow-hidden">
                          <div
                            className={`h-full rounded-full transition-all ${
                              res.anomaly_score >= 0.70
                                ? 'bg-purple-500'
                                : res.anomaly_score >= 0.50
                                ? 'bg-amber-400'
                                : 'bg-emerald-400'
                            }`}
                            style={{ width: `${Math.min(res.anomaly_score * 100, 100)}%` }}
                          ></div>
                        </div>
                      </div>
                    </td>
                    <td className="p-3">
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] uppercase border ${severityBadge(res.severity)}`}>
                        {res.severity}
                      </span>
                    </td>
                    <td className="p-3 text-slate-400 whitespace-nowrap">
                      {new Date(res.created_at).toLocaleString()}
                    </td>
                    <td className="p-3 text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedResult(res);
                        }}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-purple-300 rounded text-[11px] font-sans flex items-center space-x-1 ml-auto"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        <span>Inspect Score</span>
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
            <span className="text-slate-200 font-bold">{totalPages}</span> ({totalResultsCount} total results)
          </div>

          <div className="flex items-center space-x-2">
            <button
              onClick={() => setPage((p) => Math.max(p - 1, 1))}
              disabled={page <= 1 || loadingResults}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 rounded text-slate-300"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="px-2">{page} / {totalPages}</span>
            <button
              onClick={() => setPage((p) => Math.min(p + 1, totalPages))}
              disabled={page >= totalPages || loadingResults}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 rounded text-slate-300"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Anomaly Result Detail & Explanation Inspector Modal */}
      {selectedResult && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm font-sans">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-4xl w-full max-h-[90vh] overflow-y-auto shadow-2xl p-6 space-y-6">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div>
                <div className="flex items-center space-x-2">
                  <span className={`px-2 py-0.5 rounded text-[11px] uppercase border ${predictionBadge(selectedResult.prediction)}`}>
                    {selectedResult.prediction}
                  </span>
                  <span className={`px-2 py-0.5 rounded text-[11px] uppercase border ${severityBadge(selectedResult.severity)}`}>
                    {selectedResult.severity} SEVERITY
                  </span>
                </div>
                <h3 className="text-xl font-bold text-white mt-1">
                  ML Anomaly Inspector — Event #{selectedResult.processed_event_id}
                </h3>
              </div>
              <button
                onClick={() => setSelectedResult(null)}
                className="p-2 text-slate-400 hover:text-white rounded-lg bg-slate-800"
              >
                ✕
              </button>
            </div>

            {/* Score & Model Details */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Normalized Anomaly Score</span>
                <span className="text-purple-400 font-bold text-lg">{selectedResult.anomaly_score.toFixed(4)}</span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Prediction Outcome</span>
                <span className={`font-bold text-sm uppercase ${selectedResult.prediction === 'anomalous' ? 'text-purple-400' : 'text-emerald-400'}`}>
                  {selectedResult.prediction}
                </span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Severity Level</span>
                <span className="text-slate-200 font-bold text-sm uppercase">{selectedResult.severity}</span>
              </div>
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800">
                <span className="text-slate-500 block">Model ID</span>
                <span className="text-cyan-400 font-bold">Model #{selectedResult.model_id}</span>
              </div>
            </div>

            {/* Observed Characteristics / Explanation List */}
            <div className="p-4 bg-slate-900/60 rounded-xl border border-slate-800 space-y-3">
              <h4 className="text-xs font-bold text-purple-400 uppercase tracking-wider flex items-center space-x-2">
                <Info className="w-4 h-4" />
                <span>Observed Feature Characteristics</span>
              </h4>

              {selectedResult.explanation?.observed_characteristics ? (
                <ul className="space-y-1.5 text-xs text-slate-200 list-disc list-inside">
                  {selectedResult.explanation.observed_characteristics.map((charText, idx) => (
                    <li key={idx} className="leading-relaxed">{charText}</li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-slate-400">No observed characteristics available.</p>
              )}
            </div>

            {/* Feature Matrix Vector JSON */}
            <div>
              <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider mb-2">
                Extracted Feature Matrix Vector ({Object.keys(selectedResult.features_used || {}).length} Features)
              </h4>
              <pre className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800 text-[11px] text-cyan-300 overflow-x-auto max-h-48 overflow-y-auto">
                {JSON.stringify(selectedResult.features_used, null, 2)}
              </pre>
            </div>

            <div className="flex justify-end pt-4 border-t border-slate-800">
              <button
                onClick={() => setSelectedResult(null)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono rounded-lg"
              >
                Close Anomaly Inspector
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
