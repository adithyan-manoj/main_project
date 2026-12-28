import React, { useMemo, useState } from 'react';
import { Layers, Search, Users } from 'lucide-react';
import RoleBadge from '../components/RoleBadge';
import StatusPill from '../components/StatusPill';
import { EmptyState, KpiCard, SectionCard } from '../components/SectionCard';

function fmtTime(ts) {
  if (!ts) return '—';
  return String(ts).replace('T', ' ').slice(0, 19);
}

export default function ClientsPage({ clientsData }) {
  const clients = clientsData?.clients || [];
  const latestGlobalVersion = clientsData?.latest_global_version ?? null;
  const hasGlobalModel = latestGlobalVersion !== null;
  const [query, setQuery] = useState('');
  const [syncFilter, setSyncFilter] = useState('ALL');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return clients.filter((c) => {
      if (q && !String(c.client_id).toLowerCase().includes(q) && !String(c.org_name || '').toLowerCase().includes(q)) {
        return false;
      }
      if (hasGlobalModel && syncFilter !== 'ALL' && c.sync_status !== syncFilter) return false;
      return true;
    });
  }, [clients, query, syncFilter, hasGlobalModel]);

  const syncedCount = clients.filter((c) => c.sync_status === 'synced').length;
  const outdatedCount = clients.filter((c) => c.sync_status === 'outdated').length;
  const pendingCount = clients.filter((c) => c.sync_status === 'not_downloaded').length;
  const totalParticipations = clients.reduce((acc, c) => acc + Number(c.times_selected || 0), 0);

  return (
    <div className="space-y-6">
      {/* Shared server global model banner (clearly separated from client-local state) */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <KpiCard
          label="Registered Clients"
          value={clients.length}
          sub="Eligible organizations in SQLite registry"
          icon={Users}
          accent="text-indigo-600"
        />
        <KpiCard
          label="Shared Server Global Model"
          value={hasGlobalModel ? `v${latestGlobalVersion}` : 'Not yet generated'}
          sub="One shared model maintained by the central server"
          icon={Layers}
          accent={hasGlobalModel ? 'text-purple-600' : 'text-slate-400'}
        />
        <KpiCard
          label={hasGlobalModel ? 'Client Sync With Global Model' : 'Total Selections Recorded'}
          value={hasGlobalModel ? `${syncedCount} / ${clients.length} synced` : totalParticipations}
          sub={
            hasGlobalModel
              ? `${outdatedCount} outdated • ${pendingCount} not yet downloaded`
              : 'Across recorded federated rounds'
          }
          accent="text-emerald-600"
        />
      </div>

      <SectionCard
        title="Client Registry & Participation"
        subtitle="Clients contribute local LoRA updates to the server's single global model. Sync status reflects actual authenticated model downloads."
        action={
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search client ID..."
                className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-200 bg-slate-50 text-slate-900 focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
              />
            </div>
            {hasGlobalModel && (
              <select
                value={syncFilter}
                onChange={(e) => setSyncFilter(e.target.value)}
                className="px-2.5 py-1.5 text-xs rounded-lg border border-slate-200 bg-slate-50 text-slate-800"
              >
                <option value="ALL">All Sync States</option>
                <option value="synced">Synced</option>
                <option value="outdated">Outdated</option>
                <option value="not_downloaded">Not Downloaded</option>
              </select>
            )}
          </div>
        }
      >
        {filtered.length === 0 ? (
          <EmptyState
            title="No matching registered clients"
            description="Clients register automatically when they connect to the Flower server."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-500 bg-slate-50 border-y border-slate-200 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="py-2.5 pl-2 pr-3">Organisation / Client ID</th>
                  <th className="py-2.5 px-2">Last Seen</th>
                  <th className="py-2.5 px-2 text-center">Last Round</th>
                  <th className="py-2.5 px-2 text-center">Rounds Selected</th>
                  <th className="py-2.5 px-2 text-right">Samples</th>
                  <th className="py-2.5 px-2">Latest Role</th>
                  <th className="py-2.5 px-2 text-right">Score (S_k)</th>
                  <th className="py-2.5 pl-2 pr-2 text-center">Global Model Sync</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-slate-700">
                {filtered.map((c) => (
                  <tr key={c.client_id} className="hover:bg-slate-50">
                    <td className="py-2.5 pl-2 pr-3">
                      <div className="font-mono font-bold text-slate-900">{c.client_id}</div>
                      {c.org_name && c.org_name !== c.client_id && (
                        <div className="text-[10px] text-slate-500">{c.org_name}</div>
                      )}
                    </td>
                    <td className="py-2.5 px-2 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                      <div>{fmtTime(c.last_active)}</div>
                      {c.connection_status === 'stale' && (
                        <span className="inline-block mt-0.5 text-[9px] font-sans font-bold px-1.5 py-0.5 rounded bg-slate-100 text-slate-500 border border-slate-200">
                          STALE
                        </span>
                      )}
                      {c.connection_status === 'recently_seen' && (
                        <span className="inline-block mt-0.5 text-[9px] font-sans font-bold px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200">
                          RECENT
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-2 text-center font-mono">
                      {c.last_participation_round != null ? `R${c.last_participation_round}` : '—'}
                    </td>
                    <td className="py-2.5 px-2 text-center font-mono font-semibold text-slate-900">
                      {c.times_selected ?? 0}
                    </td>
                    <td className="py-2.5 px-2 text-right font-mono text-slate-700">
                      {c.total_samples_contributed ?? 0}
                    </td>
                    <td className="py-2.5 px-2"><RoleBadge role={c.last_role || 'skipped'} /></td>
                    <td className="py-2.5 px-2 text-right font-mono font-semibold text-slate-900">
                      {c.latest_final_score != null ? Number(c.latest_final_score).toFixed(3) : '—'}
                    </td>
                    <td className="py-2.5 pl-2 pr-2 text-center">
                      {hasGlobalModel ? (
                        <div>
                          <StatusPill status={c.sync_status} />
                          {c.last_downloaded_version != null && (
                            <div className="text-[10px] text-slate-400 font-mono mt-0.5">
                              Last DL: v{c.last_downloaded_version}
                            </div>
                          )}
                        </div>
                      ) : (
                        <span className="text-[11px] text-slate-400">No global model yet</span>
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
