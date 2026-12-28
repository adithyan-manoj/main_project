import React from 'react';
import { AlertTriangle, CheckCircle2, HardDrive, Layers } from 'lucide-react';
import StatusPill from '../components/StatusPill';
import { EmptyState, KpiCard, SectionCard } from '../components/SectionCard';

function fmtBytes(b) {
  if (b == null) return '—';
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtTime(ts) {
  if (!ts) return '—';
  return String(ts).replace('T', ' ').slice(0, 19);
}

export default function ModelsPage({ models }) {
  const latest = models?.latest_model || null;
  const versions = models?.versions || [];
  const clientSync = models?.client_sync || [];
  const seed = models?.seed_checkpoint || null;
  const hasGlobal = models?.latest_version != null;

  return (
    <div className="space-y-6">
      {/* Single Source of Truth KPIs for the Server's ONE Global Model */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard
          label="Global Model Version"
          value={hasGlobal ? `v${models.latest_version}` : 'Not yet generated'}
          sub={latest ? `Round R${latest.round_num} • ${latest.selection_mode || ''}` : 'Awaiting valid FL aggregation'}
          icon={Layers}
          accent={hasGlobal ? 'text-indigo-600' : 'text-slate-400'}
        />
        <KpiCard
          label="Saved Checkpoints"
          value={models?.total_versions ?? 0}
          sub="server/models/global_versions/"
          icon={HardDrive}
          accent="text-sky-600"
        />
        <KpiCard
          label="Clients Synced (Latest)"
          value={hasGlobal ? `${models?.clients_synced ?? 0} / ${clientSync.length}` : '—'}
          sub={hasGlobal ? `${models?.clients_outdated ?? 0} outdated • ${models?.clients_never_downloaded ?? 0} pending` : 'No global checkpoint yet'}
          icon={CheckCircle2}
          accent="text-emerald-600"
        />
        <KpiCard
          label="Download Failures"
          value={models?.download_failures ?? 0}
          sub="Recorded distribution errors"
          icon={AlertTriangle}
          accent="text-rose-600"
        />
      </div>

      {/* Current Shared Global Model + Read-Only Seed Baseline */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <SectionCard
          title="Active Shared Global Model"
          subtitle="Single authoritative SecureBERT-LoRA checkpoint used for the next FL round"
          action={latest ? <StatusPill status={latest.status || 'valid'} /> : <StatusPill status="unavailable" label="NOT YET GENERATED" />}
        >
          {!latest ? (
            <EmptyState
              title="Global checkpoint not yet generated"
              description="Complete a valid Flower aggregation round to save v1 with SHA-256 hash and metadata."
            />
          ) : (
            <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs">
              <div><dt className="text-slate-500">Version</dt><dd className="font-mono font-bold text-indigo-700">v{latest.version}</dd></div>
              <div><dt className="text-slate-500">Aggregation Round</dt><dd className="font-mono font-semibold text-slate-900">R{latest.round_num}</dd></div>
              <div><dt className="text-slate-500">Created At</dt><dd className="font-mono text-slate-800">{fmtTime(latest.timestamp)}</dd></div>
              <div><dt className="text-slate-500">Payload Size</dt><dd className="font-mono text-slate-800">{fmtBytes(latest.payload_bytes)}</dd></div>
              <div><dt className="text-slate-500">Parameters / Tensors</dt><dd className="font-mono text-slate-800">{latest.total_params?.toLocaleString()} / {latest.num_tensors}</dd></div>
              <div><dt className="text-slate-500">Global Loss</dt><dd className="font-mono text-slate-800">{Number(latest.global_loss || 0).toFixed(4)}</dd></div>
              <div className="col-span-2">
                <dt className="text-slate-500">SHA-256 Integrity Hash</dt>
                <dd className="font-mono text-[11px] bg-slate-50 border border-slate-200 rounded-lg px-2.5 py-1.5 mt-0.5 break-all text-slate-800">
                  {latest.sha256 || '—'}
                </dd>
              </div>
            </dl>
          )}
        </SectionCard>

        <SectionCard
          title="Initial Seed Adapter (Read-Only)"
          subtitle="server/models/global_lora_base/ — base weights preserved untouched"
          action={<StatusPill status={seed?.exists ? 'present' : 'missing'} />}
        >
          {!seed?.exists ? (
            <EmptyState title="Seed adapter not found on disk" />
          ) : (
            <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs">
              <div><dt className="text-slate-500">File Size</dt><dd className="font-mono font-semibold text-slate-900">{fmtBytes(seed.payload_bytes)}</dd></div>
              <div><dt className="text-slate-500">Output Classes</dt><dd className="font-mono font-semibold text-slate-900">{seed.num_classes != null ? `${seed.num_classes}-class` : '—'}</dd></div>
              <div><dt className="text-slate-500">Tensor Count</dt><dd className="font-mono text-slate-800">{seed.num_tensors ?? '—'}</dd></div>
              <div><dt className="text-slate-500">LoRA Rank / Alpha</dt><dd className="font-mono text-slate-800">r={seed.r ?? '?'} / α={seed.lora_alpha ?? '?'}</dd></div>
              <div><dt className="text-slate-500">Target Modules</dt><dd className="font-mono text-slate-800">{Array.isArray(seed.target_modules) ? seed.target_modules.join(', ') : '—'}</dd></div>
              <div><dt className="text-slate-500">PEFT Version</dt><dd className="font-mono text-slate-800">{seed.peft_version ?? '—'}</dd></div>
            </dl>
          )}
        </SectionCard>
      </div>

      {/* Historical Version History */}
      <SectionCard
        title="Global Model Version History"
        subtitle="Only validated aggregations are saved. Failed or incompatible updates never create a version."
      >
        {versions.length === 0 ? (
          <EmptyState
            title="No versioned checkpoints yet"
            description="Run a federated round with Flower to create the first global checkpoint (v1)."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left font-mono">
              <thead className="text-slate-500 bg-slate-50 border-y border-slate-200 uppercase text-[10px]">
                <tr>
                  <th className="py-2.5 pl-2 pr-2">Version</th>
                  <th className="py-2.5 px-2">Round</th>
                  <th className="py-2.5 px-2">Created</th>
                  <th className="py-2.5 px-2">SHA-256</th>
                  <th className="py-2.5 px-2 text-right">Clients</th>
                  <th className="py-2.5 px-2 text-right">Loss</th>
                  <th className="py-2.5 px-2 text-right">Size</th>
                  <th className="py-2.5 px-2 text-center">Downloads</th>
                  <th className="py-2.5 pl-2 pr-2 text-center">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-slate-700">
                {versions.map((v) => (
                  <tr key={v.version} className="hover:bg-slate-50">
                    <td className="py-2.5 pl-2 pr-2 font-bold text-indigo-700">v{v.version}</td>
                    <td className="py-2.5 px-2">R{v.round_num}</td>
                    <td className="py-2.5 px-2 whitespace-nowrap text-slate-500">{fmtTime(v.timestamp)}</td>
                    <td className="py-2.5 px-2 text-[11px]">{v.sha256 ? `${v.sha256.slice(0, 16)}…` : '—'}</td>
                    <td className="py-2.5 px-2 text-right">{v.num_clients}</td>
                    <td className="py-2.5 px-2 text-right">{Number(v.global_loss || 0).toFixed(4)}</td>
                    <td className="py-2.5 px-2 text-right">{fmtBytes(v.payload_bytes)}</td>
                    <td className="py-2.5 px-2 text-center font-bold text-slate-900">{v.download_count ?? 0}</td>
                    <td className="py-2.5 pl-2 pr-2 text-center font-sans"><StatusPill status={v.status || 'valid'} /></td>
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
