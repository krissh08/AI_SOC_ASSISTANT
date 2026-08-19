import React, { useState, useEffect, useCallback } from 'react';
import {
  runSecurityTestSuite,
  fetchSecurityTestRuns,
  fetchSecurityFindings,
} from '../services/api';
import {
  ShieldCheck,
  AlertTriangle,
  Play,
  RefreshCw,
  CheckCircle2,
  XCircle,
  FileCode,
  Eye,
  Activity,
  Layers,
  Server,
  Lock,
} from 'lucide-react';

export const SecurityTestingDashboard = () => {
  const [runs, setRuns] = useState([]);
  const [latestRun, setLatestRun] = useState(null);
  const [findings, setFindings] = useState([]);
  const [selectedFinding, setSelectedFinding] = useState(null);

  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState(null);
  const [scanMsg, setScanMsg] = useState(null);

  const loadSecurityData = useCallback(async () => {
    setLoading(true);
    setError(null);
    const [runsRes, findingsRes] = await Promise.all([
      fetchSecurityTestRuns(20),
      fetchSecurityFindings({ limit: 100 }),
    ]);

    if (runsRes.success && runsRes.data) {
      setRuns(runsRes.data);
      if (runsRes.data.length > 0) {
        setLatestRun(runsRes.data[0]);
      }
    }
    if (findingsRes.success && findingsRes.data) {
      setFindings(findingsRes.data);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    loadSecurityData();
  }, [loadSecurityData]);

  const handleRunScan = async () => {
    setScanning(true);
    setError(null);
    setScanMsg(null);

    const res = await runSecurityTestSuite('test');
    setScanning(false);

    if (res.success && res.data) {
      setScanMsg(`Security scan completed! Score: ${res.data.score}% (${res.data.passed_tests}/${res.data.total_tests} passed).`);
      loadSecurityData();
      setTimeout(() => setScanMsg(null), 5000);
    } else {
      setError(res.error || 'Failed to execute automated security test suite.');
    }
  };

  const severityBadge = (sev) => {
    const s = (sev || '').toLowerCase();
    if (s === 'critical') return 'bg-red-500/20 border-red-500/50 text-red-400 font-extrabold';
    if (s === 'high') return 'bg-rose-500/15 border-rose-500/40 text-rose-400 font-bold';
    if (s === 'medium') return 'bg-amber-500/15 border-amber-500/40 text-amber-400 font-bold';
    if (s === 'low') return 'bg-blue-500/15 border-blue-500/40 text-blue-400';
    return 'bg-slate-800 border-slate-700 text-slate-300';
  };

  return (
    <div className="space-y-8 font-sans">
      {/* Top Header */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-center space-x-3">
            <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400">
              <ShieldCheck className="w-6 h-6 animate-pulse" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-wider text-slate-100">
                AUTOMATED SECURITY TESTING & ADVERSARIAL VALIDATION
              </h1>
              <p className="text-xs text-slate-400">
                Defensive Automated Vulnerability Scanner & Application Integrity Suite
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-3">
            <button
              onClick={handleRunScan}
              disabled={scanning}
              className="px-4 py-2 bg-gradient-to-r from-red-600 to-rose-600 hover:from-red-500 hover:to-rose-500 text-white font-bold text-xs rounded-xl shadow-lg transition-all flex items-center space-x-2 border border-red-500/30"
            >
              <Play className={`w-4 h-4 ${scanning ? 'animate-spin' : ''}`} />
              <span>{scanning ? 'Running Security Scan...' : 'Run Security Scan'}</span>
            </button>

            <button
              onClick={() => loadSecurityData()}
              disabled={loading}
              className="p-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded-xl transition-colors border border-slate-700"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            </button>
          </div>
        </div>

        {scanMsg && (
          <div className="p-3 bg-emerald-500/10 border border-emerald-500/30 rounded-xl text-emerald-400 text-xs">
            {scanMsg}
          </div>
        )}

        {error && (
          <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400 text-xs flex items-center space-x-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Security Score & Metrics Row */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
        {/* Score */}
        <div className="bg-[#121824] border border-cyan-500/30 rounded-2xl p-6 shadow-xl space-y-1">
          <div className="text-xs text-slate-400 font-bold uppercase tracking-wider">Security Score</div>
          <div className="text-3xl font-extrabold text-cyan-400">
            {latestRun ? `${latestRun.score}%` : '100.0%'}
          </div>
          <div className="text-[10px] text-slate-500">Automated Security Test Score</div>
        </div>

        {/* Total Tests */}
        <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-1">
          <div className="text-xs text-slate-400 font-bold uppercase">Total Tests</div>
          <div className="text-3xl font-extrabold text-white">
            {latestRun ? latestRun.total_tests : 0}
          </div>
          <div className="text-[10px] text-slate-500">Checks Executed</div>
        </div>

        {/* Passed Tests */}
        <div className="bg-[#121824] border border-emerald-500/30 rounded-2xl p-6 shadow-xl space-y-1">
          <div className="text-xs text-slate-400 font-bold uppercase">Passed</div>
          <div className="text-3xl font-extrabold text-emerald-400">
            {latestRun ? latestRun.passed_tests : 0}
          </div>
          <div className="text-[10px] text-slate-500">Passed Checks</div>
        </div>

        {/* Failed Tests */}
        <div className="bg-[#121824] border border-rose-500/30 rounded-2xl p-6 shadow-xl space-y-1">
          <div className="text-xs text-slate-400 font-bold uppercase">Failed</div>
          <div className="text-3xl font-extrabold text-rose-400">
            {latestRun ? latestRun.failed_tests : 0}
          </div>
          <div className="text-[10px] text-slate-500">Failed Checks</div>
        </div>

        {/* Critical Failures */}
        <div className="bg-[#121824] border border-red-500/30 rounded-2xl p-6 shadow-xl space-y-1">
          <div className="text-xs text-slate-400 font-bold uppercase">Critical Findings</div>
          <div className="text-3xl font-extrabold text-red-400">
            {latestRun ? latestRun.critical_failures : 0}
          </div>
          <div className="text-[10px] text-slate-500">Critical Vulnerabilities</div>
        </div>
      </div>

      {/* Discovered Security Findings Table */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
        <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center space-x-2">
          <AlertTriangle className="w-4 h-4 text-amber-400" />
          <span>Security Vulnerability Findings Repository ({findings.length})</span>
        </h2>

        <div className="overflow-x-auto text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px]">
                <th className="pb-3 font-bold">ID</th>
                <th className="pb-3 font-bold">Title</th>
                <th className="pb-3 font-bold">Severity</th>
                <th className="pb-3 font-bold">Category</th>
                <th className="pb-3 font-bold">Status</th>
                <th className="pb-3 font-bold">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {findings.map((fd) => (
                <tr key={fd.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3 font-bold text-rose-400">SEC-{String(fd.id).padStart(4, '0')}</td>
                  <td className="py-3 font-bold text-slate-200">{fd.title}</td>
                  <td className="py-3">
                    <span className={`px-2 py-0.5 rounded text-[10px] uppercase border ${severityBadge(fd.severity)}`}>
                      {fd.severity}
                    </span>
                  </td>
                  <td className="py-3 text-cyan-400 uppercase font-bold text-[10px]">{fd.category}</td>
                  <td className="py-3 text-slate-300 font-bold uppercase text-[10px]">{fd.status}</td>
                  <td className="py-3">
                    <button
                      onClick={() => setSelectedFinding(fd)}
                      className="px-2.5 py-1 bg-cyan-500/15 text-cyan-400 hover:bg-cyan-500/30 rounded-lg transition-colors font-bold flex items-center space-x-1"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      <span>Inspect Evidence</span>
                    </button>
                  </td>
                </tr>
              ))}
              {findings.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    No open security vulnerabilities discovered. Run a scan to evaluate platform security.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Finding Detail Modal */}
      {selectedFinding && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm font-sans">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-3xl w-full max-h-[90vh] overflow-y-auto p-6 space-y-6 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <span className={`px-2 py-0.5 rounded text-[10px] uppercase border ${severityBadge(selectedFinding.severity)}`}>
                  {selectedFinding.severity}
                </span>
                <h3 className="text-xl font-bold text-white mt-1">{selectedFinding.title}</h3>
              </div>
              <button onClick={() => setSelectedFinding(null)} className="text-slate-400 hover:text-white font-bold">✕</button>
            </div>

            <div className="space-y-4 text-xs">
              <div>
                <h4 className="text-slate-400 font-bold mb-1">Description</h4>
                <p className="p-3 bg-[#0a0d14] border border-slate-800 rounded-xl text-slate-200">{selectedFinding.description}</p>
              </div>

              <div>
                <h4 className="text-slate-400 font-bold mb-1">Evidence & Payload Detail</h4>
                <pre className="p-4 bg-[#0a0d14] border border-slate-800 rounded-xl text-[11px] text-cyan-300 font-mono overflow-x-auto max-h-80">
                  {JSON.stringify(selectedFinding.evidence, null, 2)}
                </pre>
              </div>
            </div>

            <div className="flex justify-end pt-3 border-t border-slate-800 text-xs">
              <button
                onClick={() => setSelectedFinding(null)}
                className="px-4 py-2 bg-slate-800 text-slate-300 hover:bg-slate-700 rounded-xl font-bold"
              >
                Close Evidence Detail
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
