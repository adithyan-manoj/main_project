import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  Cpu,
  Crosshair,
  Grid3x3,
  Layers,
  Pause,
  Play,
  RefreshCw,
  ScrollText,
  Server,
  Shield,
  Users,
} from 'lucide-react';
import {
  fetchBenchmark,
  fetchClassDistribution,
  fetchClients,
  fetchConfig,
  fetchLatestSelection,
  fetchLogs,
  fetchModelsSummary,
  fetchOverview,
  fetchPrivacySample,
  fetchRounds,
  fetchSelectionHistory,
  fetchSystemHealth,
  fetchThreatModels,
  fetchTrainingSummary,
} from './api';
import OverviewPage from './pages/OverviewPage';
import ClientsPage from './pages/ClientsPage';
import TrainingPage from './pages/TrainingPage';
import ModelsPage from './pages/ModelsPage';
import SelectionPage from './pages/SelectionPage';
import RarityPage from './pages/RarityPage';
import ThreatModelsPage from './pages/ThreatModelsPage';
import BenchmarkPage from './pages/BenchmarkPage';
import LogsPage from './pages/LogsPage';

const TABS = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'clients', label: 'Clients', icon: Users },
  { id: 'training', label: 'Training', icon: Cpu },
  { id: 'models', label: 'Global Models', icon: Layers },
  { id: 'selection', label: 'Client Selection', icon: Crosshair },
  { id: 'rarity', label: 'Rarity & Fairness', icon: Grid3x3 },
  { id: 'threat_models', label: 'CTI & Models', icon: Shield },
  { id: 'benchmark', label: 'Benchmark', icon: BarChart3 },
  { id: 'logs', label: 'Health & Logs', icon: ScrollText },
];

export default function App() {
  const [tab, setTab] = useState('overview');
  const [paused, setPaused] = useState(false);
  const [eventFilter, setEventFilter] = useState('ALL');
  const [error, setError] = useState('');
  const [lastSync, setLastSync] = useState('');
  const [loading, setLoading] = useState(true);

  const [overview, setOverview] = useState(null);
  const [clientsData, setClientsData] = useState(null);
  const [latestSelection, setLatestSelection] = useState(null);
  const [history, setHistory] = useState(null);
  const [classDist, setClassDist] = useState(null);
  const [rounds, setRounds] = useState([]);
  const [benchmark, setBenchmark] = useState(null);
  const [logsData, setLogsData] = useState(null);
  const [config, setConfig] = useState(null);
  const [privacySample, setPrivacySample] = useState(null);
  const [modelsSummary, setModelsSummary] = useState(null);
  const [trainingSummary, setTrainingSummary] = useState(null);
  const [threatModels, setThreatModels] = useState(null);
  const [systemHealth, setSystemHealth] = useState(null);

  const loadAll = useCallback(async () => {
    try {
      const [ov, cl, ls, hi, cd, rd, bm, lg, cfg, ps, ms, ts, tm, sh] = await Promise.all([
        fetchOverview(),
        fetchClients(),
        fetchLatestSelection(),
        fetchSelectionHistory(),
        fetchClassDistribution(),
        fetchRounds(),
        fetchBenchmark(),
        fetchLogs(eventFilter),
        fetchConfig(),
        fetchPrivacySample(),
        fetchModelsSummary(),
        fetchTrainingSummary(),
        fetchThreatModels(),
        fetchSystemHealth(),
      ]);
      setOverview(ov);
      setClientsData(cl);
      setLatestSelection(ls);
      setHistory(hi);
      setClassDist(cd);
      setRounds(rd.rounds || []);
      setBenchmark(bm);
      setLogsData(lg);
      setConfig(cfg);
      setPrivacySample(ps);
      setModelsSummary(ms);
      setTrainingSummary(ts);
      setThreatModels(tm);
      setSystemHealth(sh);
      setError('');
      setLastSync(new Date().toLocaleTimeString());
    } catch (err) {
      setError(`Server API (:8090) unreachable — ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [eventFilter]);

  useEffect(() => {
    loadAll();
    if (paused) return undefined;
    // 5-second refresh avoids excessive polling while keeping state current
    const id = setInterval(loadAll, 5000);
    return () => clearInterval(id);
  }, [loadAll, paused]);

  return (
    <div className="min-h-screen bg-server-grid text-slate-900">
      <header className="sticky top-0 z-30 bg-white/95 backdrop-blur border-b border-slate-200 shadow-xs">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-indigo-600 to-emerald-500 flex items-center justify-center shadow-sm">
              <Server className="w-5 h-5 text-white" />
            </div>
            <div>
              <h1 className="text-sm sm:text-base font-black tracking-tight text-slate-900">
                FedThreat Central Server Coordinator
              </h1>
              <p className="text-[11px] text-slate-500">
                Federated Monitoring &amp; TA-CSFedAvg++ • Port 5174 (API :8090) • Separate from Client UI (:5173)
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 text-xs">
            {lastSync && <span className="text-slate-400 font-mono hidden sm:inline">Synced {lastSync}</span>}
            <button
              onClick={() => setPaused((p) => !p)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-50 border border-slate-200 hover:bg-slate-100 text-slate-700 font-medium cursor-pointer"
            >
              {paused ? <Play className="w-3.5 h-3.5 text-emerald-600" /> : <Pause className="w-3.5 h-3.5 text-amber-600" />}
              {paused ? 'Resume' : 'Live'}
            </button>
            <button
              onClick={loadAll}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-50 border border-slate-200 hover:bg-slate-100 text-slate-700 font-medium cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Refresh
            </button>
          </div>
        </div>

        <nav className="max-w-7xl mx-auto px-4 sm:px-6 flex gap-1.5 overflow-x-auto pb-2.5">
          {TABS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-semibold whitespace-nowrap transition-colors cursor-pointer ${
                tab === id
                  ? 'bg-indigo-600 text-white shadow-sm'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {label}
            </button>
          ))}
        </nav>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-6">
        {error && (
          <div className="mb-4 px-4 py-3 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-700">
            {error} — Start it with <code className="font-mono font-bold text-rose-900">scripts\start_server_dashboard.ps1</code>.
          </div>
        )}

        {loading && !overview && !error ? (
          <div className="bg-white border border-slate-200/80 rounded-2xl p-10 text-center text-sm text-slate-500">
            Loading central server telemetry…
          </div>
        ) : (
          <>
            {tab === 'overview' && (
              <OverviewPage overview={overview} rounds={rounds} latestSelection={latestSelection} />
            )}
            {tab === 'clients' && (
              <ClientsPage clientsData={clientsData} />
            )}
            {tab === 'training' && (
              <TrainingPage training={trainingSummary} />
            )}
            {tab === 'models' && (
              <ModelsPage models={modelsSummary} />
            )}
            {tab === 'selection' && (
              <SelectionPage latestSelection={latestSelection} config={config} onConfigSaved={loadAll} />
            )}
            {tab === 'rarity' && (
              <RarityPage classDist={classDist} history={history} clients={clientsData?.clients || []} />
            )}
            {tab === 'threat_models' && (
              <ThreatModelsPage threatModels={threatModels} />
            )}
            {tab === 'benchmark' && (
              <BenchmarkPage benchmark={benchmark} />
            )}
            {tab === 'logs' && (
              <LogsPage
                logsData={logsData}
                eventFilter={eventFilter}
                onFilterChange={setEventFilter}
                privacySample={privacySample}
                systemHealth={systemHealth}
              />
            )}
          </>
        )}
      </main>
    </div>
  );
}
