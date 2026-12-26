import React from 'react';
import { AlertTriangle, Cpu, Database, HardDrive, Lock, Server, ShieldCheck } from 'lucide-react';
import StatusPill from '../components/StatusPill';
import { EmptyState, KpiCard, SectionCard } from '../components/SectionCard';

export default function LogsPage({ logsData, eventFilter, onFilterChange, privacySample, systemHealth }) {
  const logs = logsData?.logs || [];
  const types = ['ALL', ...(logsData?.event_types || [])];
  const recentErrors = systemHealth?.recent_errors || [];
  const syncErrors = systemHealth?.sync_errors || [];
  const mem = systemHealth?.memory || {};
  const gpu = systemHealth?.gpu || {};

  return (
    <div className="space-y-6">
      {/* Real Server Process Health */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard
          label="Server API & SQLite"
          value={systemHealth?.api_status === 'healthy' ? 'Healthy' : 'Offline'}
          sub={systemHealth?.db_accessible ? `DB OK (${((systemHealth.db_size_bytes || 0) / 1024).toFixed(1)} KB)` : 'DB check failed'}
          icon={Database}
          accent="text-emerald-600"
        />
        <KpiCard
          label="Flower gRPC Service"
          value={systemHealth?.grpc_online ? 'Online' : 'Standby'}
          sub={systemHealth?.grpc_address || '127.0.0.1:8080'}
          icon={Server}
          accent={systemHealth?.grpc_online ? 'text-emerald-600' : 'text-amber-600'}
        />
        <KpiCard
          label="CPU / Memory / Disk"
          value={systemHealth?.cpu_percent != null ? `${systemHealth.cpu_percent}% CPU` : '—'}
          sub={
            mem.percent != null
              ? `RAM ${mem.percent}% (${mem.used_gb}/${mem.total_gb} GB) • Disk ${systemHealth?.disk_percent ?? '?'}%`
              : 'psutil metrics unavailable'
          }
          icon={Cpu}
          accent="text-indigo-600"
        />
        <KpiCard
          label="Server Accelerator"
          value={gpu.available ? 'CUDA Ready' : 'CPU Only'}
          sub={gpu.available ? `${gpu.device} (${Math.round(gpu.vram_total_mb || 0)} MB)` : 'No GPU attached to server process'}
          icon={HardDrive}
          accent="text-sky-600"
        />
      </div>

      {/* Show Error Panels cleanly only when warnings/errors exist, or compact single row when clean */}
      {(recentErrors.length > 0 || syncErrors.length > 0) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {recentErrors.length > 0 && (
            <SectionCard
              title="Training & Aggregation Warnings / Errors"
              subtitle="Filtered from SQLite server_logs"
              action={<StatusPill status="pending" label={`${recentErrors.length} events`} />}
            >
              <div className="space-y-2 max-h-52 overflow-y-auto pr-1">
                {recentErrors.map((e) => (
                  <div key={e.id} className="p-2.5 rounded-xl bg-amber-50/60 border border-amber-200 text-xs">
                    <div className="flex items-center justify-between gap-2 mb-0.5">
                      <span className="font-mono font-bold text-amber-900 flex items-center gap-1">
                        <AlertTriangle className="w-3.5 h-3.5 text-amber-600" /> {e.event_type}
                      </span>
                      <span className="text-[10px] font-mono text-slate-500">{String(e.timestamp).replace('T', ' ').slice(0, 19)}</span>
                    </div>
                    <div className="text-slate-700">{e.message}</div>
                  </div>
                ))}
              </div>
            </SectionCard>
          )}

          {syncErrors.length > 0 && (
            <SectionCard
              title="Model Synchronisation Errors"
              subtitle="Failed downloads recorded in model_distributions"
              action={<StatusPill status="error" label={`${syncErrors.length} failures`} />}
            >
              <div className="space-y-2 max-h-52 overflow-y-auto pr-1">
                {syncErrors.map((d) => (
                  <div key={d.id} className="p-2.5 rounded-xl bg-rose-50 border border-rose-200 text-xs">
                    <div className="font-mono font-bold text-rose-800">v{d.version} → {d.client_id} ({d.status})</div>
                    <div className="text-slate-600 mt-0.5">{d.details || 'No details'}</div>
                  </div>
                ))}
              </div>
            </SectionCard>
          )}
        </div>
      )}

      {/* Privacy Schema Snapshot */}
      <div className="bg-white border border-emerald-200 rounded-2xl p-5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-emerald-600" />
            <div>
              <h2 className="text-sm font-bold text-slate-900">Privacy Payload Schema Snapshot</h2>
              <p className="text-xs text-slate-500">
                Scalar metrics stored centrally ({privacySample?.source || 'schema_preview'}). Raw packets, incidents, and CTI text are never stored on the server.
              </p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1.5 text-[11px] font-bold px-2.5 py-1 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200">
            <Lock className="w-3 h-3" /> Server Isolation
          </span>
        </div>
        <pre className="bg-slate-50 border border-slate-200 rounded-xl p-4 text-xs font-mono text-emerald-800 overflow-x-auto">
          {JSON.stringify(privacySample?.sample_payload || {}, null, 2)}
        </pre>
      </div>

      {/* Filterable Audit Logs */}
      <SectionCard
        title="SQLite Server Audit Trail"
        action={
          <div className="flex items-center gap-2">
            <span className="text-xs text-slate-500">Filter:</span>
            <select
              value={eventFilter}
              onChange={(e) => onFilterChange(e.target.value)}
              className="bg-slate-50 border border-slate-300 text-xs font-mono text-slate-900 rounded-lg px-2.5 py-1.5"
            >
              {types.map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </div>
        }
      >
        {logs.length === 0 ? (
          <EmptyState title="No matching audit log events" />
        ) : (
          <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
            <table className="w-full text-xs text-left">
              <thead className="sticky top-0 bg-slate-50 text-slate-500 text-[11px] uppercase border-y border-slate-200">
                <tr>
                  <th className="py-2 pl-2 pr-3">Timestamp</th>
                  <th className="py-2 px-2">Level</th>
                  <th className="py-2 px-2">Event Type</th>
                  <th className="py-2 pl-2 pr-2">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono">
                {logs.map((l) => (
                  <tr key={l.id} className="hover:bg-slate-50">
                    <td className="py-2 pl-2 pr-3 text-slate-500 whitespace-nowrap">{String(l.timestamp).replace('T', ' ').slice(0, 19)}</td>
                    <td className="py-2 px-2">
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                        l.log_level === 'ERROR'
                          ? 'bg-rose-50 text-rose-700 border-rose-200'
                          : l.log_level === 'WARNING'
                          ? 'bg-amber-50 text-amber-700 border-amber-200'
                          : 'bg-sky-50 text-sky-700 border-sky-200'
                      }`}>
                        {l.log_level}
                      </span>
                    </td>
                    <td className="py-2 px-2 text-indigo-700 font-semibold whitespace-nowrap">{l.event_type}</td>
                    <td className="py-2 pl-2 pr-2 text-slate-700 font-sans">{l.message}</td>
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
