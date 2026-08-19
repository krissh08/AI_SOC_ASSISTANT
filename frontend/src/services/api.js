import axios from 'axios';

// Obtain API Base URL from Vite environment configuration
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';

const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 15000,
});

// Request Interceptor: Attach JWT Bearer Token if present in localStorage
api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response Interceptor: Handle 401 Unauthorized redirect to /login
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response && error.response.status === 401) {
      if (!window.location.pathname.startsWith('/login')) {
        localStorage.removeItem('token');
        localStorage.removeItem('user');
        window.location.href = '/login';
      }
    }
    return Promise.reject(error);
  }
);

/**
 * Fetch service health status from backend GET /health
 */
export const checkHealth = async () => {
  try {
    const response = await api.get('/health');
    return {
      connected: true,
      data: response.data,
      error: null,
    };
  } catch (err) {
    return {
      connected: false,
      data: null,
      error: err.message || 'Unable to connect to backend service',
    };
  }
};

/**
 * Fetch root welcome payload from GET /
 */
export const fetchRoot = async () => {
  try {
    const response = await api.get('/');
    return {
      success: true,
      data: response.data,
    };
  } catch (err) {
    return {
      success: false,
      error: err.message,
    };
  }
};

// ==================== MODULE 2 INGESTION API METHODS ====================

export const ingestLog = async (logData) => {
  try {
    const response = await api.post('/api/logs', logData);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const ingestBulkLogs = async (logsArray) => {
  try {
    const response = await api.post('/api/logs/bulk', { logs: logsArray });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const uploadLogFile = async (file) => {
  try {
    const formData = new FormData();
    formData.append('file', file);

    const response = await api.post('/api/logs/upload', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    });

    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchLogs = async (params = {}) => {
  try {
    const response = await api.get('/api/logs', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchLogById = async (logId) => {
  try {
    const response = await api.get(`/api/logs/${logId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchIngestionBatches = async (limit = 20) => {
  try {
    const response = await api.get('/api/ingestion/batches', { params: { limit } });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 3 PROCESSING API METHODS ====================

export const processLogById = async (logId, forceReprocess = false) => {
  try {
    const response = await api.post(`/api/processing/logs/${logId}`, null, {
      params: { force_reprocess: forceReprocess },
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const processLogsBulk = async (limit = 100, batchId = null, forceReprocess = false) => {
  try {
    const response = await api.post('/api/processing/logs/bulk', {
      limit,
      batch_id: batchId,
      force_reprocess: forceReprocess,
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const processBatchById = async (batchId, limit = 500, forceReprocess = false) => {
  try {
    const response = await api.post(`/api/processing/batches/${batchId}`, null, {
      params: { limit, force_reprocess: forceReprocess },
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchProcessedEvents = async (params = {}) => {
  try {
    const response = await api.get('/api/processing/events', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchProcessedEventById = async (eventId) => {
  try {
    const response = await api.get(`/api/processing/events/${eventId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchProcessingStatistics = async () => {
  try {
    const response = await api.get('/api/processing/statistics');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 4 THREAT DETECTION API METHODS ====================

export const runDetection = async (limit = 1000) => {
  try {
    const response = await api.post('/api/detection/run', { limit });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const runSingleRule = async (ruleId, limit = 1000) => {
  try {
    const response = await api.post(`/api/detection/rules/${ruleId}/run`, { limit });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchRules = async () => {
  try {
    const response = await api.get('/api/detection/rules');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchAlerts = async (params = {}) => {
  try {
    const response = await api.get('/api/alerts', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchAlertById = async (alertId) => {
  try {
    const response = await api.get(`/api/alerts/${alertId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const updateAlertStatus = async (alertId, newStatus, comment = null) => {
  try {
    const response = await api.patch(`/api/alerts/${alertId}/status`, {
      status: newStatus,
      comment,
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchAlertStatistics = async () => {
  try {
    const response = await api.get('/api/alerts/statistics');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 5 ML API METHODS ====================

export const trainMLModel = async (params = {}) => {
  try {
    const response = await api.post('/api/ml/train', params);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const runMLDetect = async (limit = 1000, reanalyze = false) => {
  try {
    const response = await api.post('/api/ml/detect', { limit, reanalyze });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const runSingleMLDetect = async (eventId) => {
  try {
    const response = await api.post(`/api/ml/detect/${eventId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchMLResults = async (params = {}) => {
  try {
    const response = await api.get('/api/ml/results', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchMLResultById = async (resultId) => {
  try {
    const response = await api.get(`/api/ml/results/${resultId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchMLModels = async () => {
  try {
    const response = await api.get('/api/ml/models');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchActiveMLModel = async () => {
  try {
    const response = await api.get('/api/ml/models/active');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchMLStatistics = async () => {
  try {
    const response = await api.get('/api/ml/statistics');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 6 CORRELATION API METHODS ====================

export const runCorrelation = async (limit = 1000) => {
  try {
    const response = await api.post('/api/correlation/run', { limit });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const runSingleCorrelationRule = async (ruleId, limit = 1000) => {
  try {
    const response = await api.post(`/api/correlation/rules/${ruleId}/run`, { limit });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchCorrelationRules = async () => {
  try {
    const response = await api.get('/api/correlation/rules');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchIncidents = async (params = {}) => {
  try {
    const response = await api.get('/api/incidents', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchIncidentById = async (incidentId) => {
  try {
    const response = await api.get(`/api/incidents/${incidentId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const updateIncidentStatus = async (incidentId, newStatus, comment = null) => {
  try {
    const response = await api.patch(`/api/incidents/${incidentId}/status`, {
      status: newStatus,
      comment,
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchIncidentStatistics = async () => {
  try {
    const response = await api.get('/api/incidents/statistics');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 7 INVESTIGATION WORKFLOW API METHODS ====================

export const createIncidentCase = async (incidentId, payload = {}) => {
  try {
    const response = await api.post(`/api/incidents/${incidentId}/case`, payload);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchCaseByNumber = async (caseNumber) => {
  try {
    const response = await api.get(`/api/cases/${caseNumber}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const updateIncidentAssignment = async (incidentId, assignedTo) => {
  try {
    const response = await api.patch(`/api/incidents/${incidentId}/assignment`, {
      assigned_to: assignedTo,
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const updateIncidentPriority = async (incidentId, priority) => {
  try {
    const response = await api.patch(`/api/incidents/${incidentId}/priority`, { priority });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const addIncidentNote = async (incidentId, content, noteType = 'analysis', author = 'analyst_001') => {
  try {
    const response = await api.post(`/api/incidents/${incidentId}/notes`, {
      content,
      note_type: noteType,
      author,
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchIncidentNotes = async (incidentId) => {
  try {
    const response = await api.get(`/api/incidents/${incidentId}/notes`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const recordInvestigationAction = async (incidentId, actionType, description, result = null, performedBy = 'analyst_001') => {
  try {
    const response = await api.post(`/api/incidents/${incidentId}/actions`, {
      action_type: actionType,
      description,
      result,
      performed_by: performedBy,
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchInvestigationActions = async (incidentId) => {
  try {
    const response = await api.get(`/api/incidents/${incidentId}/actions`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const addIncidentEvidence = async (incidentId, evidenceType, description, referenceId = null, importance = 'supporting', addedBy = 'analyst_001') => {
  try {
    const response = await api.post(`/api/incidents/${incidentId}/evidence`, {
      evidence_type: evidenceType,
      description,
      reference_id: referenceId,
      importance,
      added_by: addedBy,
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchIncidentEvidence = async (incidentId) => {
  try {
    const response = await api.get(`/api/incidents/${incidentId}/evidence`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchUnifiedTimeline = async (incidentId) => {
  try {
    const response = await api.get(`/api/incidents/${incidentId}/timeline`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const resolveIncident = async (incidentId, resolutionType, resolutionSummary) => {
  try {
    const response = await api.patch(`/api/incidents/${incidentId}/resolution`, {
      resolution_type: resolutionType,
      resolution_summary: resolutionSummary,
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchIncidentSummary = async (incidentId) => {
  try {
    const response = await api.get(`/api/incidents/${incidentId}/summary`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 8 LLM SECURITY ANALYSIS API METHODS ====================

export const generateAIAnalysis = async (incidentId, analysisType = 'security_analysis') => {
  try {
    const response = await api.post(`/api/llm/incidents/${incidentId}/analyze`, {
      analysis_type: analysisType,
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchAIAnalysisById = async (analysisId) => {
  try {
    const response = await api.get(`/api/llm/analyses/${analysisId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchIncidentAIAnalyses = async (incidentId) => {
  try {
    const response = await api.get(`/api/incidents/${incidentId}/analyses`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 9 KNOWLEDGE BASE & RAG API METHODS ====================

export const uploadKnowledgeDocument = async (formData) => {
  try {
    const response = await api.post('/api/knowledge/documents', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchKnowledgeDocuments = async (params = {}) => {
  try {
    const response = await api.get('/api/knowledge/documents', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchKnowledgeDocumentById = async (documentId) => {
  try {
    const response = await api.get(`/api/knowledge/documents/${documentId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const deleteKnowledgeDocument = async (documentId) => {
  try {
    await api.delete(`/api/knowledge/documents/${documentId}`);
    return { success: true };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const searchKnowledgeBase = async (params = {}) => {
  try {
    const response = await api.get('/api/knowledge/search', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const retrieveIncidentKnowledge = async (incidentId, topK = 5) => {
  try {
    const response = await api.post(`/api/rag/incidents/${incidentId}/retrieve`, null, {
      params: { top_k: topK },
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const generateRAGAnalysis = async (incidentId, query = null, topK = 5) => {
  try {
    const response = await api.post(`/api/rag/incidents/${incidentId}/analyze`, {
      query,
      top_k: topK,
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchRAGAnalysisById = async (analysisId) => {
  try {
    const response = await api.get(`/api/rag/analyses/${analysisId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchIncidentRAGAnalyses = async (incidentId) => {
  try {
    const response = await api.get(`/api/incidents/${incidentId}/rag-analyses`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 10 THREAT INTELLIGENCE API METHODS ====================

export const lookupThreatIndicator = async (indicatorType, indicatorValue, forceRefresh = false) => {
  try {
    const response = await api.post(
      '/api/threat-intel/lookup',
      {
        indicator_type: indicatorType,
        indicator_value: indicatorValue,
      },
      {
        params: { force_refresh: forceRefresh },
      }
    );
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const enrichIncidentThreatIntel = async (incidentId, forceRefresh = false) => {
  try {
    const response = await api.post(`/api/threat-intel/incidents/${incidentId}/enrich`, {
      force_refresh: forceRefresh,
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchIncidentThreatIntel = async (incidentId) => {
  try {
    const response = await api.get(`/api/threat-intel/incidents/${incidentId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchThreatIndicators = async (params = {}) => {
  try {
    const response = await api.get('/api/threat-intel/indicators', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchThreatIndicatorById = async (indicatorId) => {
  try {
    const response = await api.get(`/api/threat-intel/indicators/${indicatorId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchThreatIntelStatistics = async () => {
  try {
    const response = await api.get('/api/threat-intel/statistics');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 11 RESPONSE & SOAR API METHODS ====================

export const generateResponseRecommendation = async (incidentId) => {
  try {
    const response = await api.post(`/api/response/incidents/${incidentId}/recommend`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const createResponsePlan = async (payload) => {
  try {
    const response = await api.post('/api/response/plans', payload);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchResponsePlanById = async (planId) => {
  try {
    const response = await api.get(`/api/response/plans/${planId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchIncidentResponsePlans = async (incidentId) => {
  try {
    const response = await api.get(`/api/incidents/${incidentId}/response-plans`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const approveResponsePlan = async (planId, comment = null) => {
  try {
    const response = await api.post(`/api/response/plans/${planId}/approve`, { comment });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const rejectResponsePlan = async (planId, reason) => {
  try {
    const response = await api.post(`/api/response/plans/${planId}/reject`, { reason });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const executeResponsePlan = async (planId) => {
  try {
    const response = await api.post(`/api/response/plans/${planId}/execute`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchResponseAuditLogs = async (planId) => {
  try {
    const response = await api.get(`/api/response/plans/${planId}/audit`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 12 DASHBOARD & ANALYTICS API METHODS ====================

export const fetchDashboardSummary = async (params = {}) => {
  try {
    const response = await api.get('/api/dashboard/summary', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchDashboardIncidents = async (params = {}) => {
  try {
    const response = await api.get('/api/dashboard/incidents', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchDashboardIncidentTrend = async (params = {}) => {
  try {
    const response = await api.get('/api/dashboard/incidents/trend', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchDashboardAlerts = async (params = {}) => {
  try {
    const response = await api.get('/api/dashboard/alerts', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchDashboardEvents = async (params = {}) => {
  try {
    const response = await api.get('/api/dashboard/events', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchDashboardML = async (params = {}) => {
  try {
    const response = await api.get('/api/dashboard/ml', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchDashboardThreatIntel = async (params = {}) => {
  try {
    const response = await api.get('/api/dashboard/threat-intelligence', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchDashboardResponse = async (params = {}) => {
  try {
    const response = await api.get('/api/dashboard/response', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchSOCHealth = async () => {
  try {
    const response = await api.get('/api/dashboard/health');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchRecentIncidents = async (limit = 10) => {
  try {
    const response = await api.get('/api/dashboard/recent-incidents', { params: { limit } });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchRecentAlerts = async (limit = 10) => {
  try {
    const response = await api.get('/api/dashboard/recent-alerts', { params: { limit } });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchTopSourceIPs = async (params = {}) => {
  try {
    const response = await api.get('/api/dashboard/top-source-ips', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchTopUsers = async (params = {}) => {
  try {
    const response = await api.get('/api/dashboard/top-users', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchTopIndicators = async (params = {}) => {
  try {
    const response = await api.get('/api/dashboard/top-indicators', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const generateSecurityReport = async (params = {}) => {
  try {
    const response = await api.get('/api/dashboard/report', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const createReportSnapshot = async (payload = {}) => {
  try {
    const response = await api.post('/api/dashboard/report/snapshot', payload);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchReportHistory = async (limit = 50) => {
  try {
    const response = await api.get('/api/dashboard/reports', { params: { limit } });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchReportSnapshotById = async (reportId) => {
  try {
    const response = await api.get(`/api/dashboard/reports/${reportId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 13 AUTHENTICATION & USER MANAGEMENT API METHODS ====================

export const loginUser = async (credentials) => {
  try {
    const response = await api.post('/api/auth/login', credentials);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const registerUser = async (payload) => {
  try {
    const response = await api.post('/api/auth/register', payload);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchCurrentUserProfile = async () => {
  try {
    const response = await api.get('/api/auth/me');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const logoutUser = async () => {
  try {
    const response = await api.post('/api/auth/logout');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchAllUsers = async (limit = 50) => {
  try {
    const response = await api.get('/api/users', { params: { limit } });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchUserById = async (userId) => {
  try {
    const response = await api.get(`/api/users/${userId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const updateUserRole = async (userId, roleName) => {
  try {
    const response = await api.patch(`/api/users/${userId}/role`, { role_name: roleName });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const updateUserStatus = async (userId, isActive) => {
  try {
    const response = await api.patch(`/api/users/${userId}/status`, { is_active: isActive });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchAllRoles = async () => {
  try {
    const response = await api.get('/api/roles');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 14 AUTOMATED SECURITY TESTING API METHODS ====================

export const runSecurityTestSuite = async (environment = 'test') => {
  try {
    const response = await api.post('/api/security-tests/run', { environment });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchSecurityTestRuns = async (limit = 50) => {
  try {
    const response = await api.get('/api/security-tests/runs', { params: { limit } });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchSecurityTestRunById = async (runId) => {
  try {
    const response = await api.get(`/api/security-tests/runs/${runId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchSecurityFindings = async (params = {}) => {
  try {
    const response = await api.get('/api/security-tests/findings', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 17 THREAT HUNTING API METHODS ====================

export const executeHuntQuery = async (payload = {}) => {
  try {
    const response = await api.post('/api/threat-hunting/query', payload);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const investigateEntity = async (type, value) => {
  try {
    const response = await api.get('/api/threat-hunting/entities', { params: { type, value } });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const getInvestigationTimeline = async (params = {}) => {
  try {
    const response = await api.get('/api/threat-hunting/timeline', { params });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchSavedHunts = async () => {
  try {
    const response = await api.get('/api/threat-hunting/saved');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const createSavedHunt = async (payload) => {
  try {
    const response = await api.post('/api/threat-hunting/saved', payload);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const deleteSavedHunt = async (huntId) => {
  try {
    await api.delete(`/api/threat-hunting/saved/${huntId}`);
    return { success: true };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchInvestigations = async () => {
  try {
    const response = await api.get('/api/threat-hunting/investigations');
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchInvestigationById = async (sessionId) => {
  try {
    const response = await api.get(`/api/threat-hunting/investigations/${sessionId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const createInvestigation = async (payload) => {
  try {
    const response = await api.post('/api/threat-hunting/investigations', payload);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const addInvestigationNote = async (sessionId, text) => {
  try {
    const response = await api.post(`/api/threat-hunting/investigations/${sessionId}/notes`, { text });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const addInvestigationEvidence = async (sessionId, payload) => {
  try {
    const response = await api.post(`/api/threat-hunting/investigations/${sessionId}/evidence`, payload);
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const exportHuntResults = async (events, format = 'csv') => {
  try {
    const response = await api.post('/api/threat-hunting/export', { events, format }, { responseType: 'blob' });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const analyzeHuntWithAI = async (events, notes = '') => {
  try {
    const response = await api.post('/api/threat-hunting/ai-analyze', { events, notes });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 18 ADVANCED SOC ANALYTICS & EXECUTIVE INTELLIGENCE ====================

export const fetchAnalyticsOverview = async (timeRange = '7d') => {
  try {
    const response = await api.get('/api/analytics/overview', { params: { time_range: timeRange } });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchRiskScore = async (timeRange = '7d') => {
  try {
    const response = await api.get('/api/analytics/risk-score', { params: { time_range: timeRange } });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const fetchExecutiveOverview = async (timeRange = '7d') => {
  try {
    const response = await api.get('/api/analytics/executive', { params: { time_range: timeRange } });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const generateExecutiveAISummary = async (timeRange = '7d') => {
  try {
    const response = await api.post('/api/analytics/executive/summary', { time_range: timeRange });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

export const exportExecutiveReport = async (timeRange = '7d', format = 'json') => {
  try {
    const response = await api.get('/api/analytics/executive/export', {
      params: { time_range: timeRange, format },
      responseType: 'blob',
    });
    return { success: true, data: response.data };
  } catch (err) {
    return {
      success: false,
      error: err.response?.data?.detail || err.message,
    };
  }
};

// ==================== MODULE 19 ADVANCED AI SECURITY INTELLIGENCE ====================

export const triageAlertWithAI = async (alertId) => {
  try {
    const response = await api.post(`/api/ai/triage/alert/${alertId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return { success: false, error: err.response?.data?.detail || err.message };
  }
};

export const fetchIncidentAIIntelligence = async (incidentId) => {
  try {
    const response = await api.post(`/api/ai/intelligence/incident/${incidentId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return { success: false, error: err.response?.data?.detail || err.message };
  }
};

export const fetchAttackNarrative = async (incidentId) => {
  try {
    const response = await api.post(`/api/ai/narrative/incident/${incidentId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return { success: false, error: err.response?.data?.detail || err.message };
  }
};

export const fetchRiskExplanation = async (incidentId) => {
  try {
    const response = await api.get(`/api/ai/risk/explanation/${incidentId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return { success: false, error: err.response?.data?.detail || err.message };
  }
};

export const fetchIncidentRecommendations = async (incidentId) => {
  try {
    const response = await api.post(`/api/ai/recommendations/incident/${incidentId}`);
    return { success: true, data: response.data };
  } catch (err) {
    return { success: false, error: err.response?.data?.detail || err.message };
  }
};

export const submitAIFeedback = async (analysisId, rating, comment = '') => {
  try {
    const response = await api.post('/api/ai/feedback', { analysis_id: analysisId, rating, comment });
    return { success: true, data: response.data };
  } catch (err) {
    return { success: false, error: err.response?.data?.detail || err.message };
  }
};

export const fetchAIHistory = async (limit = 50) => {
  try {
    const response = await api.get('/api/ai/history', { params: { limit } });
    return { success: true, data: response.data };
  } catch (err) {
    return { success: false, error: err.response?.data?.detail || err.message };
  }
};

export default api;
