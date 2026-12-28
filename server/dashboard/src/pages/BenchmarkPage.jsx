import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  GitCompare,
  Loader2,
  RefreshCw,
  Trophy,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { fetchBenchmarkById, fetchBenchmarkCompare, fetchBenchmarks } from '../api';

const MODE_META = {
  random: { name: 'Random', color: '#64748b' },
  csfedavg: { name: 'CSFedAvg', color: '#d97706' },
  threat_only: { name: 'Threat-Only', color: '#e11d48' },
  ta_csfedavg_pp: { name: 'TA-CSFedAvg++', color: '#059669' },
};

const ALL_MODES = Object.keys(MODE_META);

const LIGHT_TOOLTIP = {
  backgroundColor: '#ffffff',
  borderColor: '#e2e8f0',
  color: '#0f172a',
  borderRadius: '12px',
  boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)',
  fontSize: '12px',
};

const BEST_METRIC_LABELS = [
  { key: 'final_accuracy', label: 'Best Accuracy', fmt: (v) => `${(v * 100).toFixed(1)}%` },
  { key: 'final_macro_f1', label: 'Best Macro-F1', fmt: (v) => `${(v * 100).toFixed(1)}%` },
  { key: 'final_rare_recall', label: 'Best Rare Recall', fmt: (v) => `${(v * 100).toFixed(1)}%` },
  { key: 'final_benign_recall', label: 'Best Benign Recall', fmt: (v) => `${(v * 100).toFixed(1)}%` },
  { key: 'noisy_selected_rate', label: 'Lowest Noisy Pick', fmt: (v) => `${(v * 100).toFixed(1)}%` },
  { key: 'gini_coefficient', label: 'Best Fairness (Gini)', fmt: (v) => v.toFixed(3) },
  { key: 'max_consecutive_streak', label: 'Lowest Max Streak', fmt: (v) => `${Math.round(v)}` },
  { key: 'avg_agg_ms', label: 'Fastest Agg Time', fmt: (v) => `${v.toFixed(1)} ms` },
];

const COMPARE_METRICS = [
  { key: 'acc', label: 'Accuracy (%)' },
  { key: 'f1', label: 'Macro-F1 (%)' },
  { key: 'rare', label: 'Rare Recall (%)' },
  { key: 'benign', label: 'Benign Recall (%)' },
  { key: 'noisy', label: 'Noisy Pick (%)' },
  { key: 'gini', label: 'Fairness Gini' },
  { key: 'agg_ms', label: 'Avg Agg Time (ms)' },
];

function StatusBadge({ status }) {
  const s = String(status || 'unavailable').toLowerCase();
  if (s === 'completed') {
    return (
      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
        <CheckCircle2 className="w-3 h-3" /> Completed
      </span>
    );
  }
  if (s === 'running') {
    return (
      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-indigo-50 text-indigo-700 border border-indigo-200">
        <Loader2 className="w-3 h-3 animate-spin" /> Running
      </span>
    );
  }
  if (s === 'partial') {
    return (
      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-amber-50 text-amber-700 border border-amber-200">
        <AlertTriangle className="w-3 h-3" /> Partial
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-slate-100 text-slate-600 border border-slate-200">
      Unavailable
    </span>
  );
}

function buildSeries(rows, metric, activeStrategies) {
  const byRound = {};
  (rows || []).forEach((r) => {
    if (!activeStrategies.includes(r.mode)) return;
    const rn = r.round_num;
    if (!byRound[rn]) byRound[rn] = { round: `R${rn}`, rn };
    byRound[rn][r.mode] = Number((Number(r[metric] || 0) * 100).toFixed(2));
  });
  return Object.values(byRound).sort((a, b) => a.rn - b.rn);
}

function fmtPct(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return 'N/A';
  return `${(Number(val) * 100).toFixed(1)}%`;
}

function fmtNum(val, digits = 3) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return 'N/A';
  return Number(val).toFixed(digits);
}

export default function BenchmarkPage({ benchmark }) {
  const [runs, setRuns] = useState([]);
  const [runsLoaded, setRunsLoaded] = useState(false);
  const [selectedRunId, setSelectedRunId] = useState('');
  const [activeBundle, setActiveBundle] = useState(benchmark || null);
  const [loadingRun, setLoadingRun] = useState(false);
  const [apiError, setApiError] = useState('');

  // Working filter controls (kept in local state so 3s parent polling never resets them)
  const [popFilter, setPopFilter] = useState('ALL');
  const [pctFilter, setPctFilter] = useState('ALL');
  const [activeStrategies, setActiveStrategies] = useState(ALL_MODES);

  // Multi-run comparison controls
  const [compareIds, setCompareIds] = useState([]);
  const [compareData, setCompareData] = useState(null);
  const [compareMetric, setCompareMetric] = useState('rare');

  const refreshRuns = useCallback(async () => {
    try {
      const data = await fetchBenchmarks();
      const list = data?.runs || [];
      setRuns(list);
      setRunsLoaded(true);
      setApiError('');

      setSelectedRunId((prev) => {
        if (prev && list.some((r) => r.run_id === prev)) return prev;
        const preferred = list.find((r) => r.completion_status === 'completed') || list[0];
        return preferred ? preferred.run_id : '';
      });

      setCompareIds((prev) => {
        const valid = prev.filter((id) => list.some((r) => r.run_id === id));
        if (valid.length >= 1) return valid;
        return list.map((r) => r.run_id);
      });
    } catch (err) {
      setApiError(`Failed to load benchmark index: ${err.message}`);
      setRunsLoaded(true);
    }
  }, []);

  useEffect(() => {
    refreshRuns();
  }, [refreshRuns]);

  // Keep filtered runs synchronized with real backend metadata
  const populationOptions = useMemo(() => {
    const set = new Set(runs.map((r) => Number(r.num_clients)).filter((n) => n > 0));
    return Array.from(set).sort((a, b) => a - b);
  }, [runs]);

  const pctOptions = useMemo(() => {
    const set = new Set(runs.map((r) => Math.round(Number(r.participation_pct || 0))).filter((n) => n > 0));
    return Array.from(set).sort((a, b) => a - b);
  }, [runs]);

  const filteredRuns = useMemo(() => {
    return runs.filter((r) => {
      if (popFilter !== 'ALL' && Number(r.num_clients) !== Number(popFilter)) return false;
      if (pctFilter !== 'ALL' && Math.round(Number(r.participation_pct || 0)) !== Number(pctFilter)) return false;
      return true;
    });
  }, [runs, popFilter, pctFilter]);

  useEffect(() => {
    if (!filteredRuns.length) return;
    if (!filteredRuns.some((r) => r.run_id === selectedRunId)) {
      setSelectedRunId(filteredRuns[0].run_id);
    }
  }, [filteredRuns, selectedRunId]);

  const loadSelectedRun = useCallback(async (rid) => {
    if (!rid) {
      setActiveBundle(null);
      return;
    }
    setLoadingRun(true);
    try {
      const bundle = await fetchBenchmarkById(rid);
      setActiveBundle(bundle);
      setApiError('');
    } catch (err) {
      setApiError(`Failed to load run '${rid}': ${err.message}`);
    } finally {
      setLoadingRun(false);
    }
  }, []);

  useEffect(() => {
    if (selectedRunId) {
      loadSelectedRun(selectedRunId);
    }
  }, [selectedRunId, loadSelectedRun]);

  useEffect(() => {
    if (!runsLoaded || runs.length === 0) {
      setCompareData(null);
      return;
    }
    const targetIds = compareIds.length > 0 ? compareIds : runs.map((r) => r.run_id);
    let cancelled = false;
    fetchBenchmarkCompare(targetIds)
      .then((res) => {
        if (!cancelled) setCompareData(res);
      })
      .catch(() => {
        if (!cancelled) setCompareData(null);
      });
    return () => {
      cancelled = true;
    };
  }, [compareIds, runs, runsLoaded]);

  const toggleStrategy = (mode) => {
    setActiveStrategies((prev) => {
      if (prev.includes(mode)) {
        return prev.length > 1 ? prev.filter((m) => m !== mode) : prev;
      }
      return [...prev, mode];
    });
  };

  const toggleCompareRun = (runId) => {
    setCompareIds((prev) =>
      prev.includes(runId) ? prev.filter((id) => id !== runId) : [...prev, runId]
    );
  };

  const bundle = activeBundle || benchmark;
  const hasData = Boolean(bundle?.has_data);
  const meta = bundle?.metadata || null;
  const rows = bundle?.rows || [];
  const summary = useMemo(
    () => (bundle?.summary || []).filter((s) => activeStrategies.includes(s.mode)),
    [bundle, activeStrategies]
  );
  const bestByMetric = bundle?.best_by_metric || {};

  const accSeries = useMemo(() => buildSeries(rows, 'overall_accuracy', activeStrategies), [rows, activeStrategies]);
  const f1Series = useMemo(() => buildSeries(rows, 'macro_f1', activeStrategies), [rows, activeStrategies]);
  const rareSeries = useMemo(() => buildSeries(rows, 'rare_class_recall', activeStrategies), [rows, activeStrategies]);
  const benignSeries = useMemo(() => buildSeries(rows, 'benign_recall', activeStrategies), [rows, activeStrategies]);

  const barData = useMemo(
    () =>
      summary.map((s) => ({
        mode: s.mode,
        name: MODE_META[s.mode]?.name || s.mode,
        noisy_pct: Number((Number(s.noisy_selected_rate || 0) * 100).toFixed(1)),
        gini: s.gini_coefficient !== null && s.gini_coefficient !== undefined ? Number(s.gini_coefficient) : null,
        max_streak:
          s.max_consecutive_streak !== null && s.max_consecutive_streak !== undefined
            ? Number(s.max_consecutive_streak)
            : null,
        agg_ms: s.avg_agg_ms !== null && s.avg_agg_ms !== undefined ? Number(s.avg_agg_ms) : null,
      })),
    [summary]
  );

  const hasAggTiming = barData.some((d) => d.agg_ms !== null);
  const hasFairness = barData.some((d) => d.gini !== null);

  // Build Dynamic Population Scaling series (prefer ~20% runs or distinct N values)
  const scalingSeries = useMemo(() => {
    const allPoints = compareData?.scaling_series || [];
    const p20 = allPoints.filter((p) => Math.abs(Number(p.participation_pct) - 20) <= 5.0 || allPoints.length <= 3);
    const chosen = p20.length >= 2 ? p20 : allPoints;
    return chosen.map((p) => ({
      ...p,
      axisLabel: `N=${p.num_clients} (K=${p.k_per_round})`,
    }));
  }, [compareData]);

  // Build Participation-Rate Comparison series (distinct participation percentages on same population or across selected runs)
  const participationSeries = useMemo(() => {
    const allPoints = compareData?.scaling_series || [];
    const byPct = {};
    allPoints.forEach((p) => {
      const pctKey = Math.round(Number(p.participation_pct || 0));
      if (!byPct[pctKey] || p.num_clients > byPct[pctKey].num_clients) {
        byPct[pctKey] = p;
      }
    });
    return Object.keys(byPct)
      .map(Number)
      .sort((a, b) => a - b)
      .map((pct) => ({
        ...byPct[pct],
        axisLabel: `${pct}% (N=${byPct[pct].num_clients}, K=${byPct[pct].k_per_round})`,
      }));
  }, [compareData]);

  if (!runsLoaded && !hasData) {
    return (
      <div className="bg-white border border-slate-200/80 rounded-2xl p-10 text-center text-sm text-slate-500">
        Loading real benchmark runs from server API...
      </div>
    );
  }

  if (runsLoaded && runs.length === 0 && !hasData) {
    return (
      <div className="bg-white border border-dashed border-slate-300 rounded-2xl p-10 text-center space-y-3 shadow-xs">
        <h2 className="text-lg font-bold text-slate-900">No 4-Way Benchmark Data Found Yet</h2>
        <p className="text-sm text-slate-500 max-w-xl mx-auto">
          Run the benchmark script on your RTX 3050 to generate real dynamic-participation results.
          No placeholder or illustrative numbers are shown.
        </p>
        <div className="inline-block text-left bg-slate-50 border border-slate-200 rounded-xl px-4 py-3 font-mono text-xs text-emerald-700">
          .\venv\Scripts\python.exe scripts\benchmark_selection.py --clients 10 --fraction 0.20 --rounds 5 --amp --offline
        </div>
      </div>
    );
  }

  const charts = [
    ['Overall Test Accuracy (%)', accSeries],
    ['Macro F1-Score (%)', f1Series],
    ['Rare-Class Recall: T1190 & T1098 (%)', rareSeries],
    ['Benign Class Recall — No Forgetting (%)', benignSeries],
  ];

  const selectedCompareMetricLabel =
    COMPARE_METRICS.find((m) => m.key === compareMetric)?.label || compareMetric;

  return (
    <div className="space-y-6">
      {apiError && (
        <div className="px-4 py-3 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-700">
          {apiError}
        </div>
      )}

      {/* Controls Bar */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-4 shadow-xs space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="flex flex-wrap items-end gap-3">
            <div>
              <label className="block text-[10px] font-semibold uppercase tracking-wide text-slate-500 mb-1">
                Client Population (N)
              </label>
              <select
                value={popFilter}
                onChange={(e) => setPopFilter(e.target.value)}
                className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 bg-slate-50 text-slate-800 font-medium focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              >
                <option value="ALL">All Populations</option>
                {populationOptions.map((n) => (
                  <option key={n} value={String(n)}>
                    {n} Clients
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-[10px] font-semibold uppercase tracking-wide text-slate-500 mb-1">
                Participation Rate (%)
              </label>
              <select
                value={pctFilter}
                onChange={(e) => setPctFilter(e.target.value)}
                className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 bg-slate-50 text-slate-800 font-medium focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              >
                <option value="ALL">All Rates</option>
                {pctOptions.map((p) => (
                  <option key={p} value={String(p)}>
                    {p}%
                  </option>
                ))}
              </select>
            </div>

            <div className="min-w-[260px]">
              <label className="block text-[10px] font-semibold uppercase tracking-wide text-slate-500 mb-1">
                Active Benchmark Run ({filteredRuns.length} found)
              </label>
              <select
                value={selectedRunId}
                onChange={(e) => setSelectedRunId(e.target.value)}
                disabled={filteredRuns.length === 0}
                className="w-full px-3 py-1.5 text-xs rounded-lg border border-slate-200 bg-white text-slate-900 font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              >
                {filteredRuns.length === 0 ? (
                  <option value="">No matching runs</option>
                ) : (
                  filteredRuns.map((r) => (
                    <option key={r.run_id} value={r.run_id}>
                      {r.run_id} — N={r.num_clients}, {Math.round(r.participation_pct || 0)}%, K={r.k_per_round} [{r.completion_status}]
                    </option>
                  ))
                )}
              </select>
            </div>
          </div>

          <button
            onClick={() => {
              refreshRuns();
              if (selectedRunId) loadSelectedRun(selectedRunId);
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-50 border border-slate-200 hover:bg-slate-100 text-xs font-medium text-slate-700 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingRun ? 'animate-spin' : ''}`} />
            Reload Runs
          </button>
        </div>

        {/* Strategy Filter Pills */}
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-100">
          <span className="text-[11px] font-semibold text-slate-500 mr-1">Strategies:</span>
          {ALL_MODES.map((mode) => {
            const active = activeStrategies.includes(mode);
            const metaInfo = MODE_META[mode];
            return (
              <button
                key={mode}
                onClick={() => toggleStrategy(mode)}
                className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold border transition-colors cursor-pointer ${
                  active
                    ? 'bg-slate-900 text-white border-slate-900'
                    : 'bg-white text-slate-500 border-slate-200 hover:bg-slate-50'
                }`}
              >
                <span className="w-2 h-2 rounded-full" style={{ backgroundColor: metaInfo.color }} />
                {metaInfo.name}
              </button>
            );
          })}
        </div>
      </div>

      {/* Metadata Banner */}
      {meta && (
        <div className="bg-white border border-slate-200/80 rounded-2xl p-4 shadow-xs flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5 text-xs text-slate-700">
            <StatusBadge status={meta.completion_status} />
            <span className="font-mono font-bold text-slate-900">{meta.run_id}</span>
            {meta.is_legacy && (
              <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px] font-semibold">
                Legacy Fixed-K Run
              </span>
            )}
            <span className="text-slate-300">|</span>
            <span>N = <strong>{meta.num_clients}</strong></span>
            <span>Rate = <strong>{Number(meta.participation_pct || 0).toFixed(1)}%</strong></span>
            <span>K/round = <strong>{meta.k_per_round}</strong></span>
            <span>
              Rounds: <strong>{meta.total_rounds_completed ?? 0}/{meta.total_rounds_expected ?? '?'}</strong>
            </span>
            <span>Seed = <strong>{meta.seed ?? 'N/A'}</strong></span>
            {meta.device && <span>Device = <strong>{meta.device}{meta.amp ? ' (AMP)' : ''}</strong></span>}
          </div>
          <div className="inline-flex items-center gap-1.5 text-[11px] text-slate-500 font-mono">
            <Clock className="w-3.5 h-3.5" />
            Last run: {meta.timestamp || 'N/A'}
            {meta.total_runtime_seconds ? ` (${meta.total_runtime_seconds}s)` : ''}
          </div>
        </div>
      )}

      {filteredRuns.length === 0 ? (
        <div className="bg-white border border-dashed border-slate-300 rounded-2xl p-8 text-center text-sm text-slate-500">
          No recorded benchmark runs match the selected Population / Participation filters. Clear a filter above to view available runs.
        </div>
      ) : (
        <>
          {/* Best-Performing Strategy Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            {BEST_METRIC_LABELS.map(({ key, label, fmt }) => {
              const win = bestByMetric[key];
              const mMeta = win ? MODE_META[win.mode] : null;
              return (
                <div
                  key={key}
                  className="bg-white border border-slate-200/80 rounded-2xl p-3.5 shadow-xs flex flex-col justify-between"
                >
                  <div className="flex items-center justify-between text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                    <span>{label}</span>
                    <Trophy className="w-3.5 h-3.5 text-amber-500" />
                  </div>
                  <div className="mt-2">
                    {win ? (
                      <>
                        <div className="text-lg font-black text-slate-900 font-mono">{fmt(win.value)}</div>
                        <div className="text-[11px] font-semibold flex items-center gap-1.5 mt-0.5">
                          <span className="w-2 h-2 rounded-full" style={{ backgroundColor: mMeta?.color || '#475569' }} />
                          <span className="text-slate-600">{mMeta?.name || win.mode}</span>
                        </div>
                      </>
                    ) : (
                      <div className="text-sm font-mono text-slate-400">Unavailable</div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          {/* 4-Strategy Round-by-Round Curves */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            {charts.map(([title, data]) => (
              <div key={title} className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs">
                <h3 className="text-sm font-bold text-slate-900 mb-3">{title}</h3>
                <div className="h-60">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={data}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                      <XAxis dataKey="round" stroke="#64748b" fontSize={12} />
                      <YAxis domain={[0, 100]} stroke="#64748b" fontSize={12} />
                      <Tooltip contentStyle={LIGHT_TOOLTIP} />
                      <Legend wrapperStyle={{ fontSize: '11px' }} />
                      {activeStrategies.map((mode) => (
                        <Line
                          key={mode}
                          type="monotone"
                          dataKey={mode}
                          name={MODE_META[mode].name}
                          stroke={MODE_META[mode].color}
                          strokeWidth={mode === 'ta_csfedavg_pp' ? 2.8 : 1.8}
                          dot={{ r: mode === 'ta_csfedavg_pp' ? 3.5 : 2 }}
                        />
                      ))}
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>
            ))}
          </div>

          {/* Fairness, Noisy Selection & Aggregation Time */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs">
              <h3 className="text-sm font-bold text-slate-900 mb-1">Noisy-Client Selection Rate (%)</h3>
              <p className="text-xs text-slate-500 mb-3">Lower is better — proves Q_k filtering works.</p>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={barData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={12} />
                    <Tooltip contentStyle={LIGHT_TOOLTIP} />
                    <Bar dataKey="noisy_pct" fill="#e11d48" radius={[6, 6, 0, 0]} name="Noisy Pick %" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs">
              <h3 className="text-sm font-bold text-slate-900 mb-1">Client Participation Fairness (Gini)</h3>
              <p className="text-xs text-slate-500 mb-3">0.00 = equal participation across clients (lower is fairer).</p>
              {hasFairness ? (
                <div className="h-52">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={barData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                      <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                      <YAxis domain={[0, 1]} stroke="#64748b" fontSize={12} />
                      <Tooltip contentStyle={LIGHT_TOOLTIP} />
                      <Bar dataKey="gini" fill="#4f46e5" radius={[6, 6, 0, 0]} name="Gini Coeff" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="h-52 flex items-center justify-center text-xs text-slate-400">
                  Fairness data unavailable for this run.
                </div>
              )}
            </div>

            <div className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs">
              <h3 className="text-sm font-bold text-slate-900 mb-1">Avg Aggregation Time (ms)</h3>
              <p className="text-xs text-slate-500 mb-3">Measured server-side weighted LoRA aggregation time.</p>
              {hasAggTiming ? (
                <div className="h-52">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={barData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                      <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                      <YAxis stroke="#64748b" fontSize={12} />
                      <Tooltip contentStyle={LIGHT_TOOLTIP} />
                      <Bar dataKey="agg_ms" fill="#059669" radius={[6, 6, 0, 0]} name="Avg Agg (ms)" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="h-52 flex items-center justify-center text-center text-xs text-slate-400 px-4">
                  Aggregation timing was not recorded in this legacy run. Select a dynamic run to view measured ms values.
                </div>
              )}
            </div>
          </div>

          {/* Final Summary Table */}
          <div className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs overflow-x-auto">
            <h3 className="text-sm font-bold text-slate-900 mb-3">
              Strategy Summary Table — {meta?.run_id}
            </h3>
            <table className="w-full text-xs font-mono text-slate-700">
              <thead className="text-slate-500 bg-slate-50 text-[10px] uppercase border-y border-slate-200">
                <tr>
                  <th className="py-2 pl-2 pr-2 text-left">Strategy</th>
                  <th className="py-2 px-2 text-center">Rounds</th>
                  <th className="py-2 px-2 text-right">Acc</th>
                  <th className="py-2 px-2 text-right">Macro-F1</th>
                  <th className="py-2 px-2 text-right">Rare Rec</th>
                  <th className="py-2 px-2 text-right">Common</th>
                  <th className="py-2 px-2 text-right">Benign</th>
                  <th className="py-2 px-2 text-right">Noisy %</th>
                  <th className="py-2 px-2 text-right">Gini</th>
                  <th className="py-2 px-2 text-right">Max Streak</th>
                  <th className="py-2 px-2 text-right">Agg (ms)</th>
                  <th className="py-2 pl-2 pr-2 text-right">Runtime</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {summary.map((s) => (
                  <tr
                    key={s.mode}
                    className={
                      s.mode === 'ta_csfedavg_pp' ? 'bg-emerald-50 font-bold text-emerald-900' : ''
                    }
                  >
                    <td className="py-2.5 pl-2 pr-2 whitespace-nowrap">
                      {MODE_META[s.mode]?.name || s.mode}
                    </td>
                    <td className="py-2.5 px-2 text-center whitespace-nowrap">
                      {s.rounds_completed ?? '?'}/{s.target_rounds ?? '?'}
                    </td>
                    <td className="py-2.5 px-2 text-right">{fmtPct(s.final_accuracy)}</td>
                    <td className="py-2.5 px-2 text-right">{fmtPct(s.final_macro_f1)}</td>
                    <td className="py-2.5 px-2 text-right">{fmtPct(s.final_rare_recall)}</td>
                    <td className="py-2.5 px-2 text-right">{fmtPct(s.final_common_recall)}</td>
                    <td className="py-2.5 px-2 text-right">{fmtPct(s.final_benign_recall)}</td>
                    <td className="py-2.5 px-2 text-right">{fmtPct(s.noisy_selected_rate)}</td>
                    <td className="py-2.5 px-2 text-right">{fmtNum(s.gini_coefficient, 3)}</td>
                    <td className="py-2.5 px-2 text-right">
                      {s.max_consecutive_streak ?? 'N/A'}
                    </td>
                    <td className="py-2.5 px-2 text-right">
                      {s.avg_agg_ms !== null && s.avg_agg_ms !== undefined
                        ? Number(s.avg_agg_ms).toFixed(1)
                        : 'N/A'}
                    </td>
                    <td className="py-2.5 pl-2 pr-2 text-right">
                      {s.total_seconds !== undefined ? `${Number(s.total_seconds).toFixed(1)}s` : 'N/A'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {/* Multi-Run Comparison Section (Dynamic Population Scaling + Participation Rate Sweep) */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <GitCompare className="w-4 h-4 text-indigo-600" />
              Multi-Run Comparison: Dynamic Population &amp; Participation Rates
            </h3>
            <p className="text-xs text-slate-500">
              Select 2 or more completed/partial runs to compare real measured results across population sizes and participation rates.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <label className="text-[11px] font-semibold text-slate-500">Metric:</label>
            <select
              value={compareMetric}
              onChange={(e) => setCompareMetric(e.target.value)}
              className="px-3 py-1.5 text-xs rounded-lg border border-slate-200 bg-slate-50 text-slate-800 font-medium"
            >
              {COMPARE_METRICS.map((m) => (
                <option key={m.key} value={m.key}>
                  {m.label}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Real Run Checkboxes */}
        <div className="flex flex-wrap gap-2">
          {runs.map((r) => {
            const checked = compareIds.includes(r.run_id);
            return (
              <label
                key={r.run_id}
                className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-xl text-xs border cursor-pointer transition-colors ${
                  checked
                    ? 'bg-indigo-50 border-indigo-300 text-indigo-900 font-semibold'
                    : 'bg-white border-slate-200 text-slate-600 hover:bg-slate-50'
                }`}
              >
                <input
                  type="checkbox"
                  checked={checked}
                  onChange={() => toggleCompareRun(r.run_id)}
                  className="accent-indigo-600"
                />
                <span className="font-mono">{r.run_id}</span>
                <span className="text-[10px] text-slate-500">
                  (N={r.num_clients}, {Math.round(r.participation_pct || 0)}%, K={r.k_per_round})
                </span>
                <StatusBadge status={r.completion_status} />
              </label>
            );
          })}
        </div>

        {compareIds.length < 2 ? (
          <div className="p-6 text-center text-xs text-slate-500 bg-slate-50 rounded-xl border border-dashed border-slate-200">
            Select at least 2 benchmark runs above to render multi-run comparisons.
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="border border-slate-200/70 rounded-xl p-4">
              <h4 className="text-xs font-bold text-slate-900 mb-2">
                Dynamic Population Scaling — {selectedCompareMetricLabel}
              </h4>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={scalingSeries}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="axisLabel" stroke="#64748b" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip contentStyle={LIGHT_TOOLTIP} />
                    <Legend wrapperStyle={{ fontSize: '10px' }} />
                    {activeStrategies.map((mode) => (
                      <Bar
                        key={mode}
                        dataKey={`${mode}_${compareMetric}`}
                        name={MODE_META[mode].name}
                        fill={MODE_META[mode].color}
                        radius={[4, 4, 0, 0]}
                      />
                    ))}
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="border border-slate-200/70 rounded-xl p-4">
              <h4 className="text-xs font-bold text-slate-900 mb-2">
                Participation-Rate Comparison — {selectedCompareMetricLabel}
              </h4>
              {participationSeries.length >= 2 ? (
                <div className="h-56">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={participationSeries}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                      <XAxis dataKey="axisLabel" stroke="#64748b" fontSize={11} />
                      <YAxis stroke="#64748b" fontSize={11} />
                      <Tooltip contentStyle={LIGHT_TOOLTIP} />
                      <Legend wrapperStyle={{ fontSize: '10px' }} />
                      {activeStrategies.map((mode) => (
                        <Bar
                          key={mode}
                          dataKey={`${mode}_${compareMetric}`}
                          name={MODE_META[mode].name}
                          fill={MODE_META[mode].color}
                          radius={[4, 4, 0, 0]}
                        />
                      ))}
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="h-56 flex items-center justify-center text-center text-xs text-slate-400 px-4">
                  Need runs with at least 2 distinct participation percentages (e.g. 10%, 20%, 30%) selected to compare participation rates.
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
