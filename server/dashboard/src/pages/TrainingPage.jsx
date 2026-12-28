import React from 'react';
import { Activity, CheckCircle2, ShieldAlert, XCircle } from 'lucide-react';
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
import StatusPill from '../components/StatusPill';
import { EmptyState, KpiCard, SectionCard } from '../components/SectionCard';

const LIGHT_TOOLTIP = {
  backgroundColor: '#ffffff',
  borderColor: '#e2e8f0',
  color: '#0f172a',
  borderRadius: '12px',
  boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)',
  fontSize: '12px',
};

export default function TrainingPage({ training }) {
  const rounds = training?.rounds || [];
  const chartData = rounds.map((r) => ({
    round: `R${r.round_num}`,
    loss: Number(r.global_loss || 0),
    accepted: Number(r.updates_accepted || 0),
    rejected: Number(r.updates_rejected || 0),
  }));

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard
          label="Completed Rounds"
          value={training?.total_rounds ?? 0}
          sub="Recorded federated rounds"
          icon={Activity}
          accent="text-indigo-600"
        />
        <KpiCard
          label="Aggregations (OK / Failed)"
          value={`${training?.successful_aggregations ?? 0} / ${training?.failed_aggregations ?? 0}`}
          sub="FLoRA aggregation outcomes"
          icon={CheckCircle2}
          accent="text-emerald-600"
        />
        <KpiCard
          label="Updates Accepted"
          value={training?.total_updates_accepted ?? 0}
          sub="Valid LoRA updates aggregated"
          icon={ShieldAlert}
          accent="text-sky-600"
        />
        <KpiCard
          label="Updates Rejected"
          value={training?.total_updates_rejected ?? 0}
          sub="Dropped NaN/Inf or shape mismatch"
          icon={XCircle}
          accent="text-rose-600"
        />
      </div>

      {rounds.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <SectionCard title="Global Training Loss per Round" subtitle="Weighted average loss reported by selected clients">
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="round" stroke="#64748b" fontSize={12} />
                  <YAxis stroke="#64748b" fontSize={12} />
                  <Tooltip contentStyle={LIGHT_TOOLTIP} />
                  <Line type="monotone" dataKey="loss" stroke="#4f46e5" strokeWidth={2.5} dot={{ r: 4 }} name="Global Loss" />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </SectionCard>

          <SectionCard title="Accepted vs Rejected Updates" subtitle="Server-side validation outcome per round">
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="round" stroke="#64748b" fontSize={12} />
                  <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
                  <Tooltip contentStyle={LIGHT_TOOLTIP} />
                  <Bar dataKey="accepted" fill="#10b981" radius={[5, 5, 0, 0]} name="Accepted" />
                  <Bar dataKey="rejected" fill="#e11d48" radius={[5, 5, 0, 0]} name="Rejected" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </SectionCard>
        </div>
      )}

      <SectionCard
        title="Federated Round History"
        subtitle="Selected Hunters and Anchor, update validation counts, aggregation latency, and resulting global model version."
      >
        {rounds.length === 0 ? (
          <EmptyState
            title="No federated rounds completed yet"
            description="Start the Flower server and clients to populate round history and aggregation metrics."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-500 bg-slate-50 border-y border-slate-200 uppercase text-[10px]">
                <tr>
                  <th className="py-2.5 pl-2 pr-2">Round</th>
                  <th className="py-2.5 px-2">Status</th>
                  <th className="py-2.5 px-2">Hunters / Cold Start</th>
                  <th className="py-2.5 px-2">Anchor</th>
                  <th className="py-2.5 px-2 text-center">Accepted</th>
                  <th className="py-2.5 px-2 text-center">Rejected</th>
                  <th className="py-2.5 px-2 text-right">Samples</th>
                  <th className="py-2.5 px-2 text-right">Loss</th>
                  <th className="py-2.5 px-2 text-right">Agg (ms)</th>
                  <th className="py-2.5 pl-2 pr-2 text-center">Global Ver</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-slate-700 font-mono">
                {rounds.map((r) => (
                  <tr key={r.round_num} className="hover:bg-slate-50">
                    <td className="py-2.5 pl-2 pr-2 font-bold text-slate-900">R{r.round_num}</td>
                    <td className="py-2.5 px-2 font-sans"><StatusPill status={r.status} /></td>
                    <td className="py-2.5 px-2 text-[11px] font-sans">
                      {[...(r.hunters || []), ...(r.cold_start || [])].length > 0
                        ? [...(r.hunters || []), ...(r.cold_start || [])].join(', ')
                        : '—'}
                    </td>
                    <td className="py-2.5 px-2 text-[11px] font-sans text-emerald-700 font-medium">
                      {(r.anchors || []).length > 0 ? r.anchors.join(', ') : '—'}
                    </td>
                    <td className="py-2.5 px-2 text-center text-emerald-700 font-bold">{r.updates_accepted}</td>
                    <td className="py-2.5 px-2 text-center text-rose-600 font-bold">{r.updates_rejected}</td>
                    <td className="py-2.5 px-2 text-right">{r.total_samples}</td>
                    <td className="py-2.5 px-2 text-right">{Number(r.global_loss).toFixed(4)}</td>
                    <td className="py-2.5 px-2 text-right">{Number(r.aggregation_duration_ms).toFixed(1)}</td>
                    <td className="py-2.5 pl-2 pr-2 text-center">
                      {r.model_version != null ? (
                        <span className="font-bold text-indigo-700">v{r.model_version}</span>
                      ) : (
                        <span className="text-slate-400 font-sans">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>
    </div>
  );
}
