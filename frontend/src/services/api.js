import axios from 'axios';

const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:5003';
const RAG_BASE_URL = import.meta.env.VITE_RAG_URL || 'http://localhost:5002';

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 6000,
  headers: {
    'Content-Type': 'application/json',
  },
});

const ragApi = axios.create({
  baseURL: RAG_BASE_URL,
  timeout: 60000,
  headers: {
    'Content-Type': 'application/json',
  },
});

export const getStatus = async () => {
  const response = await api.get('/api/v1/status');
  return response.data;
};

export const getSystemHealth = async () => {
  const response = await api.get('/api/v1/system/health');
  return response.data;
};

export const getAgents = async () => {
  const response = await api.get('/api/v1/agents');
  return response.data;
};

export const getSubagentHistory = async (subagentId) => {
  const response = await api.get(`/api/v1/subagents/${encodeURIComponent(subagentId)}/history`);
  return response.data;
};

export const quarantineAgent = async (agentId) => {
  const response = await api.post(`/api/v1/agents/${agentId}/quarantine`);
  return response.data;
};

export const getAlerts = async (status = '') => {
  const params = status ? { status } : {};
  const response = await api.get('/api/v1/alerts', { params });
  return response.data;
};

export const acknowledgeAlert = async (id, user = 'Analyst') => {
  const response = await api.post(`/api/v1/alerts/${id}/acknowledge`, { user });
  return response.data;
};

export const resolveAlert = async (id, user = 'Analyst', notes = '') => {
  const response = await api.post(`/api/v1/alerts/${id}/resolve`, { user, notes });
  return response.data;
};

export const markFalsePositive = async (id, user = 'Analyst', notes = '') => {
  const response = await api.post(`/api/v1/alerts/${id}/false-positive`, { user, notes });
  return response.data;
};

export const triggerThreatSync = async () => {
  const response = await ragApi.post('/api/v1/rag/sync');
  return response.data;
};

export const getSyncStatus = async () => {
  try {
    const response = await ragApi.get('/api/v1/rag/sync/status', { timeout: 3000 });
    return response.data;
  } catch (err) {
    const fallback = await api.get('/api/v1/rag/sync/status');
    return fallback.data;
  }
};

export const getRagStats = async () => {
  const response = await ragApi.get('/api/v1/rag/stats');
  return response.data;
};

export const queryRag = async (event, top_k = 5) => {
  const response = await ragApi.post('/api/v1/rag/query', { event, top_k });
  return response.data;
};

export const generateComplianceReport = async (payload = {}) => {
  const response = await api.post('/api/v1/reports/compliance', payload);
  return response.data;
};

export const getReportsList = async () => {
  const response = await api.get('/api/v1/reports/list');
  return response.data;
};

export const getOutputGuardEvents = async (verdict = '', site = '') => {
  const params = {};
  if (verdict && verdict !== 'ALL') params.verdict = verdict;
  if (site && site !== 'ALL') params.site = site;
  const response = await api.get('/api/v1/output-guard/events', { params });
  return response.data;
};

export const getHonestyTimeline = async (origin = '', sessionId = '') => {
  const params = {};
  if (origin && origin !== 'ALL') params.origin = origin;
  if (sessionId) params.session_id = sessionId;
  const response = await api.get('/api/v1/honesty/timeline', { params });
  return response.data;
};

export const explainHonestyClaim = async (claimId) => {
  const response = await api.get(`/api/v1/honesty/claims/${claimId}/explain`);
  return response.data;
};

export default api;
