import React, { useState, useEffect, useCallback } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import {
  fetchIncidentById,
  createIncidentCase,
  updateIncidentAssignment,
  updateIncidentPriority,
  updateIncidentStatus,
  addIncidentNote,
  recordInvestigationAction,
  addIncidentEvidence,
  fetchUnifiedTimeline,
  resolveIncident,
  generateAIAnalysis,
  fetchIncidentAIAnalyses,
  generateRAGAnalysis,
  fetchIncidentRAGAnalyses,
  enrichIncidentThreatIntel,
  fetchIncidentThreatIntel,
  generateResponseRecommendation,
  createResponsePlan,
  fetchIncidentResponsePlans,
  approveResponsePlan,
  rejectResponsePlan,
  executeResponsePlan,
  fetchResponseAuditLogs,
} from '../services/api';
import {
  FolderOpen,
  UserCheck,
  Clock,
  Activity,
  FileText,
  AlertTriangle,
  BrainCircuit,
  CheckCircle2,
  Send,
  ArrowLeft,
  RefreshCw,
  Tag,
  Layers,
  Sparkles,
  ShieldCheck,
  HelpCircle,
  ListChecks,
  Bot,
  History,
  BookOpen,
  ExternalLink,
  Target,
  Bookmark,
  ShieldAlert,
  Search,
  Zap,
  Play,
  XCircle,
  Check,
  Shield,
} from 'lucide-react';

export const InvestigationWorkspace = () => {
  const { incidentId } = useParams();
  const navigate = useNavigate();

  // Investigation Workspace State
  const [detail, setDetail] = useState(null);
  const [timeline, setTimeline] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Active Workspace Tab
  const [activeTab, setActiveTab] = useState('soar_response'); // soar_response, threat_intel, rag_analysis, ai_analysis, timeline, notes, actions, technical

  // Module 11 SOAR Response State
  const [responsePlans, setResponsePlans] = useState([]);
  const [currentPlan, setCurrentPlan] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [generatingPlan, setGeneratingPlan] = useState(false);
  const [executingPlan, setExecutingPlan] = useState(false);
  const [soarError, setSoarError] = useState(null);

  // Rejection Modal
  const [showRejectModal, setShowRejectModal] = useState(false);
  const [rejectReason, setRejectReason] = useState('');
  const [rejecting, setRejecting] = useState(false);

  // Confirm Execution Modal
  const [showConfirmExecute, setShowConfirmExecute] = useState(false);

  // Module 10 Threat Intel State
  const [threatEnrichments, setThreatEnrichments] = useState([]);

  // Module 9 RAG Analysis State
  const [currentRAG, setCurrentRAG] = useState(null);

  // Module 8 AI Analysis State
  const [currentAnalysis, setCurrentAnalysis] = useState(null);

  // Form Inputs
  const [assignedToInput, setAssignedToInput] = useState('');
  const [priorityInput, setPriorityInput] = useState('medium');

  // Note Form
  const [noteContent, setNoteContent] = useState('');
  const [noteType, setNoteType] = useState('analysis');
  const [addingNote, setAddingNote] = useState(false);

  // Resolution Modal
  const [showResolutionModal, setShowResolutionModal] = useState(false);
  const [resType, setResType] = useState('confirmed_incident');
  const [resSummary, setResSummary] = useState('');
  const [resolving, setResolving] = useState(false);

  // Load Incident Workspace Payload
  const loadWorkspace = useCallback(async () => {
    setLoading(true);
    setError(null);

    const incRes = await fetchIncidentById(incidentId);
    if (incRes.success && incRes.data) {
      setDetail(incRes.data);
      setAssignedToInput(incRes.data.assigned_to || '');
      setPriorityInput(incRes.data.priority || 'medium');
    } else {
      setError(incRes.error || 'Failed to load incident detail.');
      setLoading(false);
      return;
    }

    const timelineRes = await fetchUnifiedTimeline(incidentId);
    if (timelineRes.success && timelineRes.data) {
      setTimeline(timelineRes.data);
    }

    // Load SOAR Response Plans (Module 11)
    const plansRes = await fetchIncidentResponsePlans(incidentId);
    if (plansRes.success && plansRes.data) {
      setResponsePlans(plansRes.data);
      if (plansRes.data.length > 0) {
        const topPlan = plansRes.data[0];
        setCurrentPlan(topPlan);
        const auditRes = await fetchResponseAuditLogs(topPlan.id);
        if (auditRes.success && auditRes.data) setAuditLogs(auditRes.data);
      }
    }

    // Load Threat Intel Enrichments (Module 10)
    const tiRes = await fetchIncidentThreatIntel(incidentId);
    if (tiRes.success && tiRes.data) {
      setThreatEnrichments(tiRes.data);
    }

    // Load RAG Analyses (Module 9)
    const ragRes = await fetchIncidentRAGAnalyses(incidentId);
    if (ragRes.success && ragRes.data) {
      if (ragRes.data.length > 0) setCurrentRAG(ragRes.data[0]);
    }

    // Load AI Analyses (Module 8)
    const aiRes = await fetchIncidentAIAnalyses(incidentId);
    if (aiRes.success && aiRes.data) {
      if (aiRes.data.length > 0) setCurrentAnalysis(aiRes.data[0]);
    }

    setLoading(false);
  }, [incidentId]);

  useEffect(() => {
    loadWorkspace();
  }, [loadWorkspace]);

  // Generate AI Response Plan Recommendation (Module 11)
  const handleRecommendPlan = async () => {
    setGeneratingPlan(true);
    setSoarError(null);
    const res = await generateResponseRecommendation(incidentId);
    setGeneratingPlan(false);

    if (res.success && res.data) {
      setCurrentPlan(res.data);
      const plansRes = await fetchIncidentResponsePlans(incidentId);
      if (plansRes.success && plansRes.data) setResponsePlans(plansRes.data);
      const auditRes = await fetchResponseAuditLogs(res.data.id);
      if (auditRes.success && auditRes.data) setAuditLogs(auditRes.data);
    } else {
      setSoarError(res.error || 'Failed to generate AI response recommendation.');
    }
  };

  // Approve Response Plan
  const handleApprovePlan = async (planId) => {
    setSoarError(null);
    const res = await approveResponsePlan(planId, 'Approved by analyst');
    if (res.success && res.data) {
      setCurrentPlan(res.data);
      const plansRes = await fetchIncidentResponsePlans(incidentId);
      if (plansRes.success && plansRes.data) setResponsePlans(plansRes.data);
      const auditRes = await fetchResponseAuditLogs(planId);
      if (auditRes.success && auditRes.data) setAuditLogs(auditRes.data);
    } else {
      setSoarError(res.error || 'Failed to approve plan.');
    }
  };

  // Reject Response Plan
  const handleRejectPlanSubmit = async (e) => {
    e.preventDefault();
    if (!rejectReason.trim() || !currentPlan) return;

    setRejecting(true);
    setSoarError(null);
    const res = await rejectResponsePlan(currentPlan.id, rejectReason.trim());
    setRejecting(false);

    if (res.success && res.data) {
      setShowRejectModal(false);
      setRejectReason('');
      setCurrentPlan(res.data);
      const plansRes = await fetchIncidentResponsePlans(incidentId);
      if (plansRes.success && plansRes.data) setResponsePlans(plansRes.data);
      const auditRes = await fetchResponseAuditLogs(currentPlan.id);
      if (auditRes.success && auditRes.data) setAuditLogs(auditRes.data);
    } else {
      setSoarError(res.error || 'Failed to reject plan.');
    }
  };

  // Execute Approved Response Plan
  const handleExecutePlan = async () => {
    if (!currentPlan) return;
    setShowConfirmExecute(false);
    setExecutingPlan(true);
    setSoarError(null);

    const res = await executeResponsePlan(currentPlan.id);
    setExecutingPlan(false);

    if (res.success && res.data) {
      setCurrentPlan(res.data);
      loadWorkspace();
    } else {
      setSoarError(res.error || 'Execution failed.');
    }
  };

  // Badges
  const severityBadge = (sev) => {
    const s = (sev || '').toLowerCase();
    if (s === 'critical') return 'bg-red-500/20 border-red-500/50 text-red-400 font-extrabold animate-pulse';
    if (s === 'high') return 'bg-rose-500/15 border-rose-500/40 text-rose-400 font-bold';
    if (s === 'medium') return 'bg-amber-500/15 border-amber-500/40 text-amber-400 font-bold';
    return 'bg-blue-500/15 border-blue-500/40 text-blue-400';
  };

  const planStatusBadge = (st) => {
    const s = (st || '').toLowerCase();
    if (s === 'pending_approval') return 'bg-amber-500/20 border-amber-500/50 text-amber-400 font-bold';
    if (s === 'approved') return 'bg-cyan-500/20 border-cyan-500/50 text-cyan-400 font-bold';
    if (s === 'completed') return 'bg-emerald-500/20 border-emerald-500/50 text-emerald-400 font-bold';
    if (s === 'rejected') return 'bg-red-500/20 border-red-500/50 text-red-400 font-bold';
    if (s === 'failed') return 'bg-rose-600/30 border-rose-500 text-rose-300 font-black';
    return 'bg-slate-800 border-slate-700 text-slate-400';
  };

  const riskBadge = (rk) => {
    const r = (rk || '').toLowerCase();
    if (r === 'critical') return 'bg-red-500/20 border-red-500/40 text-red-400 font-bold';
    if (r === 'high') return 'bg-rose-500/20 border-rose-500/40 text-rose-400 font-bold';
    if (r === 'medium') return 'bg-amber-500/20 border-amber-500/40 text-amber-400 font-bold';
    return 'bg-emerald-500/15 border-emerald-500/30 text-emerald-400';
  };

  if (loading) {
    return (
      <div className="p-12 text-center text-slate-400 font-sans">
        <RefreshCw className="w-6 h-6 animate-spin mx-auto mb-3 text-cyan-400" />
        Loading Analyst Investigation Workspace...
      </div>
    );
  }

  if (error || !detail) {
    return (
      <div className="p-8 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400 font-sans space-y-4">
        <div>{error || 'Incident not found.'}</div>
        <button onClick={() => navigate('/incidents')} className="px-3 py-1.5 bg-slate-800 text-xs rounded text-slate-200">
          Back to Incidents
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-8 font-sans">
      {/* Top Navigation Back Bar */}
      <div className="flex items-center justify-between">
        <button
          onClick={() => navigate('/incidents')}
          className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded-lg transition-colors flex items-center space-x-2 border border-slate-700"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Incidents List</span>
        </button>

        <div className="flex items-center space-x-3">
          <button
            onClick={() => setShowResolutionModal(true)}
            className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs rounded-lg transition-colors flex items-center space-x-2"
          >
            <CheckCircle2 className="w-4 h-4" />
            <span>Resolve / Close Incident</span>
          </button>
        </div>
      </div>

      {/* Incident Header Action Bar */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <div className="flex items-center space-x-2 mb-2">
              <span className={`px-2.5 py-0.5 rounded text-[11px] uppercase border ${severityBadge(detail.severity)}`}>
                {detail.severity} SEVERITY
              </span>
              <span className="px-2.5 py-0.5 rounded text-[11px] uppercase border bg-slate-800 border-slate-700 text-slate-300 font-bold">
                {detail.priority} PRIORITY
              </span>
              <span className="px-2.5 py-0.5 rounded text-[11px] uppercase border bg-cyan-500/10 border-cyan-500/30 text-cyan-400 font-bold">
                {detail.status} STATUS
              </span>
            </div>
            <h1 className="text-2xl font-bold text-white">
              INC-{detail.id}: {detail.title}
            </h1>
          </div>
        </div>

        <div className="p-4 bg-slate-900/60 rounded-xl border border-slate-800 text-xs text-slate-300">
          <strong className="text-cyan-400 block mb-1">Incident Summary Description:</strong>
          {detail.description}
        </div>
      </div>

      {/* Workspace Navigation Tabs */}
      <div className="flex border-b border-slate-800 text-xs overflow-x-auto">
        <button
          onClick={() => setActiveTab('soar_response')}
          className={`px-4 py-2.5 font-bold border-b-2 transition-colors flex items-center space-x-2 ${
            activeTab === 'soar_response' ? 'border-amber-400 text-amber-400 bg-amber-500/10' : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Zap className="w-4 h-4 text-amber-400" />
          <span>Response & SOAR (Module 11)</span>
        </button>

        <button
          onClick={() => setActiveTab('threat_intel')}
          className={`px-4 py-2.5 font-bold border-b-2 transition-colors flex items-center space-x-2 ${
            activeTab === 'threat_intel' ? 'border-rose-400 text-rose-400 bg-rose-500/10' : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <ShieldAlert className="w-4 h-4 text-rose-400" />
          <span>Threat Intel ({threatEnrichments.length})</span>
        </button>

        <button
          onClick={() => setActiveTab('rag_analysis')}
          className={`px-4 py-2.5 font-bold border-b-2 transition-colors flex items-center space-x-2 ${
            activeTab === 'rag_analysis' ? 'border-cyan-400 text-cyan-400 bg-cyan-500/10' : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <BookOpen className="w-4 h-4 text-cyan-400" />
          <span>AI + Knowledge RAG</span>
        </button>

        <button
          onClick={() => setActiveTab('timeline')}
          className={`px-4 py-2.5 font-bold border-b-2 transition-colors flex items-center space-x-2 ${
            activeTab === 'timeline' ? 'border-slate-400 text-slate-200 bg-slate-800/40' : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Clock className="w-4 h-4" />
          <span>Unified Timeline ({timeline.length})</span>
        </button>
      </div>

      {/* Tab 1: Module 11 Response & SOAR */}
      {activeTab === 'soar_response' && (
        <div className="space-y-6">
          {/* SOAR Action Banner */}
          <div className="bg-[#121824] border border-amber-500/30 rounded-xl p-6 shadow-xl flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div>
              <div className="inline-flex items-center space-x-2 px-3 py-1 bg-amber-500/10 border border-amber-500/30 rounded-full text-amber-400 text-xs mb-2">
                <Zap className="w-3.5 h-3.5" />
                <span>HUMAN-IN-THE-LOOP SOAR LAYER</span>
              </div>
              <h2 className="text-lg font-bold text-white">Controlled Incident Response & SOAR Plan</h2>
              <p className="text-xs text-slate-400 mt-1">
                Generates allowlisted response actions requiring explicit analyst approval prior to execution.
              </p>
            </div>

            <div className="flex items-center space-x-3">
              <button
                onClick={handleRecommendPlan}
                disabled={generatingPlan}
                className="px-5 py-2.5 bg-gradient-to-r from-amber-600 to-yellow-600 hover:from-amber-500 hover:to-yellow-500 disabled:opacity-50 text-white font-bold text-xs rounded-xl shadow-lg transition-all flex items-center space-x-2"
              >
                <Sparkles className={`w-4 h-4 ${generatingPlan ? 'animate-spin' : ''}`} />
                <span>{generatingPlan ? 'Generating Plan...' : 'Recommend AI Response Plan'}</span>
              </button>
            </div>
          </div>

          {soarError && (
            <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400 text-xs">
              {soarError}
            </div>
          )}

          {currentPlan ? (
            <div className="space-y-6">
              {/* Plan Header Card */}
              <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
                  <div className="flex items-center space-x-3">
                    <span className="font-bold text-white text-sm">Response Plan #{currentPlan.id}</span>
                    <span className={`px-2.5 py-0.5 rounded text-[11px] uppercase border ${planStatusBadge(currentPlan.status)}`}>
                      {currentPlan.status}
                    </span>
                    <span className="text-xs text-slate-400 uppercase bg-slate-800 px-2 py-0.5 rounded">
                      Source: {currentPlan.source}
                    </span>
                  </div>

                  {/* Plan Action Workflow Buttons */}
                  <div className="flex items-center space-x-2 text-xs">
                    {currentPlan.status === 'pending_approval' && (
                      <>
                        <button
                          onClick={() => handleApprovePlan(currentPlan.id)}
                          className="px-3.5 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white font-bold rounded-lg transition-colors flex items-center space-x-1.5"
                        >
                          <Check className="w-3.5 h-3.5" />
                          <span>Approve Plan</span>
                        </button>
                        <button
                          onClick={() => setShowRejectModal(true)}
                          className="px-3.5 py-1.5 bg-red-500/20 hover:bg-red-500/40 text-red-300 font-bold rounded-lg border border-red-500/30 transition-colors flex items-center space-x-1.5"
                        >
                          <XCircle className="w-3.5 h-3.5" />
                          <span>Reject Plan</span>
                        </button>
                      </>
                    )}

                    {currentPlan.status === 'approved' && (
                      <button
                        onClick={() => setShowConfirmExecute(true)}
                        disabled={executingPlan}
                        className="px-4 py-2 bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white font-bold rounded-lg transition-colors flex items-center space-x-2"
                      >
                        <Play className={`w-4 h-4 ${executingPlan ? 'animate-spin' : ''}`} />
                        <span>Execute Approved Plan</span>
                      </button>
                    )}
                  </div>
                </div>

                <div className="text-xs text-slate-300 leading-relaxed bg-[#0a0d14] p-3 rounded-lg border border-slate-800">
                  <strong className="text-amber-400 block mb-1">Plan Recommendation Justification:</strong>
                  {currentPlan.reason}
                </div>

                {/* Items List */}
                <div className="space-y-3 pt-2">
                  <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wide">
                    Plan Action Items ({currentPlan.items?.length || 0})
                  </h3>
                  {(currentPlan.items || []).map((item) => (
                    <div key={item.id} className="p-4 bg-[#0a0d14] border border-slate-800 rounded-lg space-y-2 text-xs">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center space-x-2 font-bold text-slate-100">
                          <span className="w-5 h-5 bg-slate-800 text-amber-400 rounded-full flex items-center justify-center text-[10px]">
                            {item.sequence}
                          </span>
                          <span className="uppercase text-cyan-300">{item.action_type || item.action_name}</span>
                          <span className={`px-2 py-0.5 rounded text-[10px] uppercase border ${riskBadge(item.risk_level)}`}>
                            {item.risk_level} Risk
                          </span>
                        </div>
                        <span className="text-[11px] text-slate-400 font-bold uppercase">{item.status}</span>
                      </div>

                      <p className="text-slate-400 text-[11px]">{item.reason}</p>

                      <div className="p-2 bg-slate-900/80 rounded border border-slate-800/80 text-[11px] text-slate-300 font-mono">
                        <strong>Parameters:</strong> {JSON.stringify(item.parameters)}
                      </div>

                      {item.result && (
                        <div className="p-2 bg-emerald-500/10 border border-emerald-500/30 rounded text-[11px] text-emerald-300">
                          <strong>Execution Result:</strong> {JSON.stringify(item.result)}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Append-Only Audit Trail */}
              {auditLogs.length > 0 && (
                <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl space-y-3">
                  <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wide flex items-center space-x-2">
                    <Shield className="w-4 h-4 text-cyan-400" />
                    <span>Immutable Response Audit Log Trail ({auditLogs.length})</span>
                  </h3>
                  <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                    {auditLogs.map((log) => (
                      <div key={log.id} className="p-2.5 bg-[#0a0d14] border border-slate-800 rounded text-[11px] flex items-center justify-between">
                        <div>
                          <span className="text-slate-400 font-bold mr-2">[{new Date(log.created_at).toLocaleTimeString()}]</span>
                          <span className="text-cyan-400 font-bold uppercase mr-2">{log.action}</span>
                          <span className="text-slate-200">{log.description}</span>
                        </div>
                        <span className="text-[10px] text-slate-500 font-bold">Actor: {log.actor}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="p-12 bg-[#121824] border border-slate-800 rounded-xl text-center text-slate-500 font-sans space-y-3">
              <Zap className="w-8 h-8 text-amber-400/50 mx-auto" />
              <div>No response plans generated for this incident yet.</div>
              <button
                onClick={handleRecommendPlan}
                disabled={generatingPlan}
                className="px-4 py-2 bg-amber-600 hover:bg-amber-500 text-white font-bold text-xs rounded-lg transition-colors inline-flex items-center space-x-2"
              >
                <Sparkles className="w-3.5 h-3.5" />
                <span>Recommend First AI Response Plan</span>
              </button>
            </div>
          )}
        </div>
      )}

      {/* Reject Modal */}
      {showRejectModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm font-sans">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-md w-full p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-base font-bold text-white uppercase">Reject Response Plan</h3>
              <button onClick={() => setShowRejectModal(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            <form onSubmit={handleRejectPlanSubmit} className="space-y-4 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Rejection Reason</label>
                <textarea
                  rows="3"
                  value={rejectReason}
                  onChange={(e) => setRejectReason(e.target.value)}
                  placeholder="Explain why this response plan is rejected..."
                  className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none"
                ></textarea>
              </div>

              <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800">
                <button type="button" onClick={() => setShowRejectModal(false)} className="px-3 py-1.5 bg-slate-800 text-slate-300 rounded">
                  Cancel
                </button>
                <button type="submit" disabled={rejecting || !rejectReason.trim()} className="px-4 py-1.5 bg-red-600 hover:bg-red-500 text-white font-bold rounded">
                  Confirm Rejection
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Confirm Execution Modal */}
      {showConfirmExecute && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm font-sans">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-md w-full p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-base font-bold text-white uppercase">Confirm Execution</h3>
              <button onClick={() => setShowConfirmExecute(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            <p className="text-xs text-slate-300">
              You are about to execute <strong>{currentPlan?.items?.length || 0} approved action items</strong> for Plan #{currentPlan?.id}. Continue?
            </p>

            <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800 text-xs">
              <button type="button" onClick={() => setShowConfirmExecute(false)} className="px-3 py-1.5 bg-slate-800 text-slate-300 rounded">
                Cancel
              </button>
              <button type="button" onClick={handleExecutePlan} className="px-4 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white font-bold rounded">
                Execute Plan Now
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Resolution Modal */}
      {showResolutionModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm font-sans">
          <div className="bg-[#121824] border border-slate-800 rounded-2xl max-w-lg w-full p-6 space-y-6 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-lg font-bold text-white">Resolve Security Incident INC-{detail.id}</h3>
              <button onClick={() => setShowResolutionModal(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            <form onSubmit={async (e) => {
              e.preventDefault();
              if (!resSummary.trim()) return;
              setResolving(true);
              const res = await resolveIncident(incidentId, resType, resSummary);
              setResolving(false);
              if (res.success) {
                setShowResolutionModal(false);
                setResSummary('');
                loadWorkspace();
              }
            }} className="space-y-4 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Resolution Outcome</label>
                <select
                  value={resType}
                  onChange={(e) => setResType(e.target.value)}
                  className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none"
                >
                  <option value="confirmed_incident">Confirmed Security Incident</option>
                  <option value="false_positive">False Positive</option>
                  <option value="benign_activity">Benign Activity</option>
                  <option value="duplicate">Duplicate Incident</option>
                  <option value="insufficient_evidence">Insufficient Evidence</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Resolution Summary Explanation</label>
                <textarea
                  rows="4"
                  value={resSummary}
                  onChange={(e) => setResSummary(e.target.value)}
                  placeholder="Detail analyst conclusions and resolution justification..."
                  className="w-full bg-[#0a0d14] border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none"
                ></textarea>
              </div>

              <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800">
                <button type="button" onClick={() => setShowResolutionModal(false)} className="px-4 py-2 bg-slate-800 text-slate-300 rounded">
                  Cancel
                </button>
                <button type="submit" disabled={resolving || !resSummary.trim()} className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white font-bold rounded">
                  Submit Resolution
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
