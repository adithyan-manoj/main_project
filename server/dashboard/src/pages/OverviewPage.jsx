import React from 'react';
import {
  Activity,
  Anchor,
  Clock,
  Crosshair,
  HardDrive,
  Layers,
  Lock,
  Server,
  ShieldCheck,
  Users,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import RoleBadge from '../components/RoleBadge';
import StatusPill from '../components/StatusPill';
import { EmptyState, SectionCard } from '../components/SectionCard';

const LIGHT_TOOLTIP = {
  backgroundColor: '#ffffff',
  borderColor: '#e2e8f0',
  color: '#0f172a',
  borderRadius: '12px',
  boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)',
};

function fmtTime(ts) {
  if (!ts) return null;
  return String(ts).replace('T', ' ').slice(0, 19);
}

export default function OverviewPage({ overview, rounds, latestSelection }) {
  const hunters = overview?.selected_hunters || [];
  const anchors = overview?.selected_anchors || [];
  const coldStart = overview?.selected_cold_start || [];
  const latestRows = latestSelection?.rows || [];
  const recentActivity = overview?.recent_activity || [];
  const hasGlobalModel = overview?.latest_global_version != null;

  const roundChart = (rounds || []).map((r) => ({
    round: `R${r.round_num}`,
    loss: Number(r.global_loss || 0),
    duration_ms: Number(r.aggregation_duration_ms || 0),
  }));

  return (
    <div className="space-y-6">
      {/* Privacy Isolation Banner */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-2xl bg-emerald-50 border border-emerald-200 shadow-xs">
        <div className="flex items-center gap-2.5 text-emerald-800 text-sm font-semibold">
          <Lock className="w-4 h-4 shrink-0 text-emerald-600" />
          <span>NO RAW LOGS ON SERVER</span>
          <span className="text-emerald-700/80 font-normal hidden sm:inline">
            • {overview?.privacy_summary || 'One shared global model; DP, TLS, and Secure Aggregation are not enabled.'}
          </span>
        </div>
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-bold bg-white text-emerald-700 border border-emerald-200">
          <ShieldCheck className="w-3.5 h-3.5" />
          Server Isolation
        </span>
      </div>

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200/80 rounded-2xl p-4 shadow-xs">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 mb-2">
            <span>Flower gRPC Server</span>
            <Server className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="flex items-center gap-2">
            <span className={`w-2.5 h-2.5 rounded-full ${overview?.flower_online ? 'bg-emerald-500 animate-pulse' : 'bg-amber-500'}`} />
            <span className="text-lg font-bold text-slate-900">
              {overview?.flower_online ? 'ONLINE' : 'STANDBY'}
            </span>
          </div>
          <div className="text-xs font-mono text-slate-500 mt-1">{overview?.flower_address || '127.0.0.1:8080'}</div>
        </div>

        <div className="bg-white border border-slate-200/80 rounded-2xl p-4 shadow-xs">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 mb-2">
            <span>Registered Clients</span>
            <Users className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="text-2xl font-black text-slate-900">{overview?.total_clients ?? 0}</div>
          <div className="text-xs text-slate-500 mt-1">
            {hunters.length + anchors.length + coldStart.length} selected in latest round
          </div>
        </div>

        <div className="bg-white border border-slate-200/80 rounded-2xl p-4 shadow-xs">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 mb-2">
            <span>Completed FL Rounds</span>
            <Activity className="w-4 h-4 text-sky-600" />
          </div>
          <div className="text-2xl font-black text-slate-900">{overview?.completed_rounds ?? 0}</div>
          <div className="text-xs text-slate-500 mt-1">
            OK: <span className="font-mono font-semibold text-emerald-700">{overview?.successful_aggregations ?? 0}</span> • Failed: <span className="font-mono font-semibold text-rose-600">{overview?.failed_aggregations ?? 0}</span>
          </div>
        </div>

        {/* Single shared server-level Latest Global Model card */}
        <div className="bg-white border border-slate-200/80 rounded-2xl p-4 shadow-xs">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 mb-2">
            <span>Latest Global Model</span>
            <Layers className="w-4 h-4 text-purple-600" />
          </div>
          {hasGlobalModel ? (
            <>
              <div className="text-2xl font-black text-purple-700 font-mono">
                v{overview.latest_global_version}
              </div>
              <div className="text-[11px] text-slate-500 mt-1 font-mono truncate">
                {overview.latest_global_round != null ? `R${overview.latest_global_round}` : ''}
                {overview.latest_global_params ? ` • ${Number(overview.latest_global_params).toLocaleString()} params` : ''}
                {fmtTime(overview.latest_global_timestamp) ? ` • ${fmtTime(overview.latest_global_timestamp)}` : ''}
              </div>
            </>
          ) : (
            <>
              <div className="text-lg font-bold text-slate-500">Not yet generated</div>
              <div className="text-[11px] text-slate-400 mt-1">
                Saved after next valid Flower aggregation
              </div>
            </>
          )}
        </div>
      </div>

      {/* Compact Operational Summary */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="bg-white border border-slate-200/80 rounded-2xl px-4 py-3 shadow-xs flex items-center justify-between text-xs">
          <span className="text-slate-500 font-medium">Selection Strategy</span>
          <span className="font-mono font-bold text-indigo-700">
            {overview?.selection_mode || 'ta_csfedavg_pp'} ({hunters.length}H / {anchors.length}A)
          </span>
        </div>
        <div className="bg-white border border-slate-200/80 rounded-2xl px-4 py-3 shadow-xs flex items-center justify-between text-xs">
          <span className="text-slate-500 font-medium flex items-center gap-1"><Clock className="w-3.5 h-3.5" /> Avg Aggregation</span>
          <span className="font-mono font-bold text-slate-900">
            {(overview?.avg_aggregation_ms ?? 0).toFixed(1)} ms (Loss {(overview?.latest_global_loss ?? 0).toFixed(4)})
          </span>
        </div>
        <div className="bg-white border border-slate-200/80 rounded-2xl px-4 py-3 shadow-xs flex items-center justify-between text-xs">
          <span className="text-slate-500 font-medium flex items-center gap-1"><HardDrive className="w-3.5 h-3.5" /> Seed LoRA Adapter</span>
          <span className="font-mono font-bold text-slate-900">
            {overview?.payload_size_mb != null ? `${overview.payload_size_mb} MB` : 'Missing'}
          </span>
        </div>
      </div>

      {/* Latest Selection Snapshot + Recent Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <SectionCard
          title={`Latest Selection Snapshot ${latestSelection?.round_num ? `(Round ${latestSelection.round_num})` : ''}`}
          subtitle="Hunters supply rare/novel threats; the Stability Anchor keeps common traffic steady."
          className="lg:col-span-2"
        >
          {latestRows.length === 0 ? (
            <EmptyState
              title="No selection rounds recorded yet"
              description="Run a Flower round to populate live TA-CSFedAvg++ client decisions."
            />
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {latestRows.slice(0, 6).map((row) => (
                <div
                  key={`${row.round_num}-${row.client_id}`}
                  className={`rounded-xl p-3.5 border ${
                    row.role === 'hunter'
                      ? 'bg-purple-50/70 border-purple-200'
                      : row.role === 'anchor'
                      ? 'bg-emerald-50/70 border-emerald-200'
                      : 'bg-slate-50 border-slate-200'
                  }`}
                >
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-mono text-xs font-bold text-slate-900 flex items-center gap-1.5">
                      {row.role === 'anchor' && <Anchor className="w-3.5 h-3.5 text-emerald-600" />}
                      {row.role === 'hunter' && <Crosshair className="w-3.5 h-3.5 text-purple-600" />}
                      {row.client_id}
                    </span>
                    <RoleBadge role={row.role} />
                  </div>
                  <div className="grid grid-cols-4 gap-1 text-[11px] font-mono text-slate-700 mb-1.5">
                    <div><span className="text-slate-400">N:</span>{Number(row.novelty_score).toFixed(2)}</div>
                    <div><span className="text-slate-400">R:</span>{Number(row.rarity_score).toFixed(2)}</div>
                    <div><span className="text-slate-400">Q:</span>{Number(row.quality_score).toFixed(2)}</div>
                    <div><span className="text-slate-400">U:</span>{Number(row.utility_score).toFixed(2)}</div>
                  </div>
                  <div className="text-[11px] text-slate-500 truncate" title={row.reason}>
                    {row.reason || 'Recorded'}
                  </div>
                </div>
              ))}
            </div>
          )}
        </SectionCard>

        <SectionCard title="Recent Server Activity" subtitle="Latest events from server_logs">
          {recentActivity.length === 0 ? (
            <EmptyState title="No server events yet" />
          ) : (
            <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
              {recentActivity.map((ev) => (
                <div key={ev.id} className="p-2.5 rounded-xl bg-slate-50 border border-slate-200/80 text-[11px]">
                  <div className="flex items-center justify-between gap-2 mb-0.5">
                    <span className="font-mono font-bold text-indigo-700">{ev.event_type}</span>
                    <StatusPill status={ev.log_level === 'ERROR' ? 'error' : ev.log_level === 'WARNING' ? 'pending' : 'healthy'} label={ev.log_level} />
                  </div>
                  <div className="text-slate-600 leading-snug">{ev.message}</div>
                  <div className="text-[10px] font-mono text-slate-400 mt-1">
                    {fmtTime(ev.timestamp)}
                  </div>
                </div>
              ))}
            </div>
          )}
        </SectionCard>
      </div>

      {/* Round Charts (only rendered when history exists) */}
      {roundChart.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <SectionCard title="Global Weighted Loss per Round" subtitle="Real loss reported by selected clients in SQLite">
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={roundChart}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="round" stroke="#64748b" fontSize={12} />
                  <YAxis stroke="#64748b" fontSize={12} />
                  <Tooltip contentStyle={LIGHT_TOOLTIP} />
                  <Line type="monotone" dataKey="loss" stroke="#4f46e5" strokeWidth={2.5} dot={{ r: 4 }} name="Global Loss" />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </SectionCard>

          <SectionCard title="Aggregation Duration per Round (ms)" subtitle="Server-side LoRA aggregation latency per completed round">
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={roundChart}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="round" stroke="#64748b" fontSize={12} />
                  <YAxis stroke="#64748b" fontSize={12} />
                  <Tooltip contentStyle={LIGHT_TOOLTIP} />
                  <Bar dataKey="duration_ms" fill="#10b981" radius={[6, 6, 0, 0]} name="Duration (ms)" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </SectionCard>
        </div>
      )}
    </div>
  );
}
