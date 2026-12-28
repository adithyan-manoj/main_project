const API_BASE = import.meta.env.VITE_SERVER_API_URL || '';

async function req(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${res.statusText}`);
  }
  return res.json();
}

export const fetchOverview = () => req('/api/server/overview');
export const fetchClients = () => req('/api/server/clients');
export const fetchLatestSelection = () => req('/api/server/selection/latest');
export const fetchSelectionHistory = (roundNum = null) =>
  req(roundNum ? `/api/server/selection/history?round_num=${roundNum}` : '/api/server/selection/history');
export const fetchClassDistribution = () => req('/api/server/class_distribution');
export const fetchRounds = () => req('/api/server/rounds');
export const fetchBenchmark = (runId = null) =>
  req(runId ? `/api/server/benchmark?run_id=${encodeURIComponent(runId)}` : '/api/server/benchmark');
export const fetchBenchmarks = () => req('/api/server/benchmarks');
export const fetchBenchmarkById = (runId) =>
  req(`/api/server/benchmarks/${encodeURIComponent(runId)}`);
export const fetchBenchmarkCompare = (runIds = []) =>
  req(
    runIds.length
      ? `/api/server/benchmarks/compare?run_ids=${encodeURIComponent(runIds.join(','))}`
      : '/api/server/benchmarks/compare'
  );
export const fetchLogs = (eventType = 'ALL') =>
  req(`/api/server/logs?limit=120&event_type=${encodeURIComponent(eventType)}`);
export const fetchConfig = () => req('/api/server/config');
export const saveConfig = (payload) =>
  req('/api/server/config', { method: 'POST', body: JSON.stringify(payload) });
export const fetchPrivacySample = () => req('/api/server/privacy_sample');
export const fetchModelsSummary = () => req('/api/server/models/summary');
export const fetchTrainingSummary = () => req('/api/server/training/summary');
export const fetchThreatModels = () => req('/api/server/threat_models');
export const fetchSystemHealth = () => req('/api/server/system/health');
