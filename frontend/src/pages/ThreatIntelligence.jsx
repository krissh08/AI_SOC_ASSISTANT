import React, { useState, useEffect, useCallback } from 'react';
import {
  fetchThreatIndicators,
  fetchThreatIntelStatistics,
  lookupThreatIndicator,
} from '../services/api';
import {
  ShieldAlert,
  Search,
  RefreshCw,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  ExternalLink,
  Layers,
  Database,
  Eye,
  Lock,
  Globe,
  Hash,
  Terminal,
} from 'lucide-react';

export const ThreatIntelligence = () => {
  // Indicators State
  const [indicators, setIndicators] = useState([]);
  const [loading, setLoading] = useState(false);
  const [stats, setStats] = useState({
    total_indicators: 0,
    active_indicators: 0,
    malicious: 0,
    suspicious: 0,
    unknown: 0,
    benign: 0,
    enriched_incidents: 0,
  });

  // Filters
  const [typeFilter, setTypeFilter] = useState('');
  const [repFilter, setRepFilter] = useState('');

  // Single Lookup Form Modal
  const [showLookupModal, setShowLookupModal] = useState(false);
  const [lookupType, setLookupType] = useState('ipv4');
  const [lookupValue, setLookupValue] = useState('');
  const [forceRefresh, setForceRefresh] = useState(false);
  const [lookingUp, setLookingUp] = useState(false);
  const [lookupResult, setLookupResult] = useState(null);
  const [lookupError, setLookupError] = useState(null);

  // Detail Drawer / Modal
  const [selectedIndicator, setSelectedIndicator] = useState(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    const params = {};
    if (typeFilter) params.indicator_type = typeFilter;
    if (repFilter) params.reputation = repFilter;

    const [indRes, statsRes] = await Promise.all([
      fetchThreatIndicators(params),
      fetchThreatIntelStatistics(),
    ]);

    if (indRes.success && indRes.data) {
      setIndicators(indRes.data);
    }
    if (statsRes.success && statsRes.data) {
      setStats(statsRes.data);
    }

    setLoading(false);
  }, [typeFilter, repFilter]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  // Lookup Submit
  const handleLookupSubmit = async (e) => {
    e.preventDefault();
    if (!lookupValue.trim()) return;

    setLookingUp(true);
    setLookupError(null);
    setLookupResult(null);

    const res = await lookupThreatIndicator(lookupType, lookupValue.trim(), forceRefresh);
    setLookingUp(false);

    if (res.success && res.data) {
      setLookupResult(res.data);
      loadData();
    } else {
      setLookupError(res.error || 'Threat intelligence lookup failed.');
    }
  };

  // Badges
  const reputationBadge = (rep) => {
    const r = (rep || '').toLowerCase();
    if (r === 'malicious') return 'bg-red-500/20 border-red-500/50 text-red-400 font-extrabold animate-pulse';
    if (r === 'suspicious') return 'bg-amber-500/20 border-amber-500/50 text-amber-400 font-bold';
    if (r === 'benign') return 'bg-emerald-500/20 border-emerald-500/50 text-emerald-400 font-bold';
    return 'bg-slate-800 border-slate-700 text-slate-400';
  };

  return (
    <div className="space-y-8 font-sans">
      {/* Header Banner */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl flex items-center justify-between">
        <div>
          <div className="inline-flex items-center space-x-2 px-3 py-1 bg-red-500/10 border border-red-500/30 rounded-full text-red-400 text-xs mb-2">
            <ShieldAlert className="w-3.5 h-3.5" />
            <span>MODULE 10 — THREAT INTELLIGENCE & IOC ENRICHMENT</span>
          </div>
          <h1 className="text-2xl font-bold text-white">
            Threat Intelligence Indicator Repository
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Enriches security events with external threat intelligence (IPs, Domains, URLs, Hashes) using privacy-preserving lookups.
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={() => setShowLookupModal(true)}
            className="px-4 py-2 bg-rose-600 hover:bg-rose-500 text-white font-bold text-xs rounded-xl shadow-lg transition-colors flex items-center space-x-2"
          >
            <Search className="w-4 h-4" />
            <span>Lookup Single IOC</span>
          </button>
        </div>
      </div>

      {/* Metrics Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 text-xs">
        <div className="p-4 bg-[#121824] border border-slate-800 rounded-xl shadow-md">
          <span className="text-slate-500 text-[11px] block uppercase">Total Indicators</span>
          <span className="text-xl font-bold text-slate-100">{stats.total_indicators}</span>
        </div>
        <div className="p-4 bg-[#121824] border border-red-500/30 rounded-xl shadow-md">
          <span className="text-slate-500 text-[11px] block uppercase">Malicious</span>
          <span className="text-xl font-bold text-red-400">{stats.malicious}</span>
        </div>
        <div className="p-4 bg-[#121824] border border-amber-500/30 rounded-xl shadow-md">
          <span className="text-slate-500 text-[11px] block uppercase">Suspicious</span>
          <span className="text-xl font-bold text-amber-400">{stats.suspicious}</span>
        </div>
        <div className="p-4 bg-[#121824] border border-emerald-500/30 rounded-xl shadow-md">
          <span className="text-slate-500 text-[11px] block uppercase">Benign</span>
          <span className="text-xl font-bold text-emerald-400">{stats.benign}</span>
        </div>
        <div className="p-4 bg-[#121824] border border-slate-800 rounded-xl shadow-md">
          <span className="text-slate-500 text-[11px] block uppercase">Unknown</span>
          <span className="text-xl font-bold text-slate-400">{stats.unknown}</span>
        </div>
        <div className="p-4 bg-[#121824] border border-cyan-500/30 rounded-xl shadow-md">
          <span className="text-slate-500 text-[11px] block uppercase">Enriched Incidents</span>
          <span className="text-xl font-bold text-cyan-400">{stats.enriched_incidents}</span>
        </div>
      </div>

      {/* Indicator Table & Filters */}
      <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-3">
          <div className="flex items-center space-x-2">
            <Database className="w-5 h-5 text-rose-400" />
            <h2 className="text-base font-bold text-white uppercase tracking-wide">
              Indicator Register
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs">
            <div>
              <select
                value={typeFilter}
                onChange={(e) => setTypeFilter(e.target.value)}
                className="bg-[#0a0d14] border border-slate-800 rounded px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none"
              >
                <option value="">All IOC Types</option>
                <option value="ipv4">IPv4</option>
                <option value="ipv6">IPv6</option>
                <option value="domain">Domain</option>
                <option value="url">URL</option>
                <option value="sha256">SHA256</option>
                <option value="sha1">SHA1</option>
                <option value="md5">MD5</option>
              </select>
            </div>

            <div>
              <select
                value={repFilter}
                onChange={(e) => setRepFilter(e.target.value)}
                className="bg-[#0a0d14] border border-slate-800 rounded px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none"
              >
                <option value="">All Reputations</option>
                <option value="malicious">Malicious</option>
                <option value="suspicious">Suspicious</option>
                <option value="benign">Benign</option>
                <option value="unknown">Unknown</option>
              </select>
            </div>

            <button
              onClick={() => loadData()}
              disabled={loading}
              className="p-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs flex items-center space-x-1"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>

        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-[#0a0d14] border-b border-slate-800 text-slate-400 uppercase">
                <th className="p-3">Indicator Value</th>
                <th className="p-3">Type</th>
                <th className="p-3">Reputation</th>
                <th className="p-3">Confidence</th>
                <th className="p-3">Sources</th>
                <th className="p-3">First Seen</th>
                <th className="p-3">Last Seen</th>
                <th className="p-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 bg-[#121824]">
              {loading ? (
                <tr>
                  <td colSpan="8" className="p-8 text-center text-slate-500">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-rose-400" />
                    Fetching threat intelligence indicators...
                  </td>
                </tr>
              ) : indicators.length === 0 ? (
                <tr>
                  <td colSpan="8" className="p-8 text-center text-slate-500">
                    No threat indicators registered yet. Click 'Lookup Single IOC' or enrich an incident to extract IOCs.
                  </td>
                </tr>
              ) : (
                indicators.map((ind) => (
                  <tr key={ind.id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="p-3 font-bold text-slate-100 max-w-xs truncate">
                      {ind.normalized_value}
                    </td>
                    <td className="p-3">
                      <span className="px-2 py-0.5 bg-slate-800 text-slate-300 rounded font-bold uppercase text-[10px]">
                        {ind.indicator_type}
                      </span>
                    </td>
                    <td className="p-3">
                      <span className={`px-2.5 py-0.5 rounded text-[10px] uppercase border ${reputationBadge(ind.reputation)}`}>
                        {ind.reputation}
                      </span>
                    </td>
                    <td className="p-3 text-cyan-400 font-bold">
                      {Math.round((ind.confidence || 0) * 100)}%
                    </td>
                    <td className="p-3 text-slate-300 font-bold">{ind.source_count}</td>
                    <td className="p-3 text-slate-400 whitespace-nowrap">
                      {new Date(ind.first_seen).toLocaleString()}
                    </td>
                    <td className="p-3 text-slate-400 whitespace-nowrap">
                      {new Date(ind.last_seen).toLocaleString()}
                    </td>
                    <td className="p-3 text-right">
                      <button
                        onClick={() => setSelectedIndicator(ind)}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-cyan-300 text-[11px] rounded transition-colors inline-flex items-center space-x-1"
                      >
                        <Eye className="w-3 h-3" />
                        <span>Inspect</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Quick Indicator Lookup Tester Modal */}
      {showLookupModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-lg w-full p-6 space-y-6 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-base font-bold text-white uppercase">Single Indicator Lookup</h3>
              <button onClick={() => setShowLookupModal(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            <form onSubmit={handleLookupSubmit} className="space-y-4 text-xs">
              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">IOC Type</label>
                  <select
                    value={lookupType}
                    onChange={(e) => setLookupType(e.target.value)}
                    className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-2.5 py-2 text-slate-200 focus:outline-none"
                  >
                    <option value="ipv4">IPv4</option>
                    <option value="ipv6">IPv6</option>
                    <option value="domain">Domain</option>
                    <option value="url">URL</option>
                    <option value="sha256">SHA256</option>
                    <option value="sha1">SHA1</option>
                    <option value="md5">MD5</option>
                  </select>
                </div>

                <div className="col-span-2">
                  <label className="block text-slate-400 mb-1">Indicator Value</label>
                  <input
                    type="text"
                    value={lookupValue}
                    onChange={(e) => setLookupValue(e.target.value)}
                    placeholder="e.g. 198.51.100.77 or bad-domain.com"
                    className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none"
                  />
                </div>
              </div>

              <div className="flex items-center space-x-2">
                <input
                  type="checkbox"
                  id="force_refresh"
                  checked={forceRefresh}
                  onChange={(e) => setForceRefresh(e.target.checked)}
                  className="rounded bg-[#0a0d14] border-slate-800"
                />
                <label htmlFor="force_refresh" className="text-slate-400">Force refresh (bypass database cache)</label>
              </div>

              {lookupError && <div className="text-red-400 p-2.5 bg-red-500/10 rounded">{lookupError}</div>}

              {lookupResult && (
                <div className="p-3 bg-[#0a0d14] border border-slate-800 rounded-lg space-y-2 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-200">{lookupResult.indicator.normalized_value}</span>
                    <span className={`px-2 py-0.5 rounded text-[10px] uppercase border ${reputationBadge(lookupResult.indicator.reputation)}`}>
                      {lookupResult.indicator.reputation}
                    </span>
                  </div>
                  <p className="text-slate-400 text-[11px]">{lookupResult.message}</p>
                </div>
              )}

              <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowLookupModal(false)}
                  className="px-4 py-2 bg-slate-800 text-slate-300 rounded"
                >
                  Close
                </button>
                <button
                  type="submit"
                  disabled={lookingUp || !lookupValue.trim()}
                  className="px-4 py-2 bg-rose-600 hover:bg-rose-500 text-white font-bold rounded"
                >
                  {lookingUp ? 'Querying...' : 'Perform Lookup'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Indicator Detail Modal */}
      {selectedIndicator && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-xl w-full p-6 space-y-6 shadow-2xl font-sans">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-base font-bold text-white uppercase">Indicator Detail Inspection</h3>
              <button onClick={() => setSelectedIndicator(null)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            <div className="space-y-4 text-xs">
              <div className="p-3 bg-[#0a0d14] rounded-lg border border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-bold text-sm text-cyan-400">{selectedIndicator.normalized_value}</span>
                  <span className={`px-2.5 py-0.5 rounded text-[10px] uppercase border ${reputationBadge(selectedIndicator.reputation)}`}>
                    {selectedIndicator.reputation}
                  </span>
                </div>
                <div className="grid grid-cols-2 gap-2 text-[11px] text-slate-400">
                  <div>Type: <strong className="text-slate-200 uppercase">{selectedIndicator.indicator_type}</strong></div>
                  <div>Confidence: <strong className="text-cyan-400">{Math.round((selectedIndicator.confidence || 0) * 100)}%</strong></div>
                  <div>First Seen: <span className="text-slate-300">{new Date(selectedIndicator.first_seen).toLocaleString()}</span></div>
                  <div>Last Seen: <span className="text-slate-300">{new Date(selectedIndicator.last_seen).toLocaleString()}</span></div>
                </div>
              </div>

              <div>
                <h4 className="font-bold text-slate-300 uppercase mb-2">Provider Observations ({selectedIndicator.observations?.length || 0})</h4>
                <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                  {(selectedIndicator.observations || []).map((o, idx) => (
                    <div key={idx} className="p-2.5 bg-[#0a0d14] border border-slate-800 rounded text-[11px] space-y-1">
                      <div className="flex items-center justify-between font-bold">
                        <span className="text-slate-200">{o.source_name}</span>
                        <span className={`px-2 py-0.5 rounded text-[10px] uppercase border ${reputationBadge(o.source_reputation)}`}>
                          {o.source_reputation}
                        </span>
                      </div>
                      {o.external_reference && (
                        <a href={o.external_reference} target="_blank" rel="noopener noreferrer" className="text-cyan-400 hover:underline flex items-center space-x-1">
                          <span>External Report</span>
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="flex justify-end pt-3 border-t border-slate-800">
              <button onClick={() => setSelectedIndicator(null)} className="px-4 py-2 bg-slate-800 text-slate-300 rounded text-xs">
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
