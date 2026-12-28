import React from 'react';
import { BookOpen, Cpu, Database, Server, Shield } from 'lucide-react';
import StatusPill from '../components/StatusPill';
import { SectionCard } from '../components/SectionCard';

function fmtBytes(b) {
  if (b == null) return '—';
  return `${(b / (1024 * 1024)).toFixed(2)} MB`;
}

export default function ThreatModelsPage({ threatModels }) {
  const srv = threatModels?.server_side || {};
  const cli = threatModels?.client_side || {};
  const seed = srv.securebert_seed_lora || {};
  const globalModel = srv.global_persisted_model || null;
  const localLora = cli.securebert_local_lora || {};
  const sensors = cli.xgboost_sensors || [];
  const splits = cli.cti_splits || {};
  const kb = cli.mitre_knowledge_base || {};
  const classes = srv.mitre_class_names || {};

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-3 px-4 py-3 bg-white border border-slate-200/80 rounded-2xl text-xs text-slate-600 shadow-xs">
        <span className="font-bold text-slate-800">Scope:</span>
        <span className="inline-flex items-center gap-1.5"><StatusPill status="server_side" /> Maintained on Central Server</span>
        <span className="inline-flex items-center gap-1.5"><StatusPill status="client_side" /> Static / Local Edge Components (not centrally aggregated)</span>
      </div>

      {/* Server-Side SecureBERT-LoRA & 6-Class Schema */}
      <SectionCard
        title="Server-Side SecureBERT-LoRA & MITRE Class Schema"
        subtitle="One shared LoRA adapter is aggregated centrally; raw CTI logs never leave client nodes."
        action={<StatusPill status="server_side" />}
      >
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
          <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-1.5 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-bold text-slate-900 flex items-center gap-1.5"><Server className="w-4 h-4 text-indigo-600" /> Seed Base Adapter</span>
              <StatusPill status={seed.exists ? 'present' : 'missing'} />
            </div>
            <div className="font-mono text-slate-600">
              {seed.num_classes != null ? `${seed.num_classes}-class` : '—'} • {fmtBytes(seed.payload_bytes)} • r={seed.r ?? '?'}, α={seed.lora_alpha ?? '?'}
            </div>
            {seed.num_classes === 2 && (
              <div className="text-[11px] text-amber-700">
                Checkpoint is 2-class while CTI CSV splits are 6-class (6-class adapter not yet trained).
              </div>
            )}
          </div>

          <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-1.5 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-bold text-slate-900 flex items-center gap-1.5"><Cpu className="w-4 h-4 text-emerald-600" /> Latest Global Checkpoint</span>
              <StatusPill status={globalModel ? 'valid' : 'unavailable'} label={globalModel ? `v${globalModel.version}` : 'NOT YET GENERATED'} />
            </div>
            {globalModel ? (
              <div className="font-mono text-slate-600">
                R{globalModel.round_num} • {globalModel.num_tensors} tensors • {fmtBytes(globalModel.payload_bytes)}
              </div>
            ) : (
              <div className="text-slate-500">Generated automatically after the next valid FL aggregation.</div>
            )}
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
          {Object.entries(classes).map(([k, name]) => (
            <div key={k} className="p-2.5 rounded-xl border border-slate-200 bg-white text-[11px]">
              <div className="font-mono font-bold text-indigo-700">Class {k}</div>
              <div className="text-slate-700 mt-0.5 leading-snug">{name}</div>
            </div>
          ))}
        </div>
      </SectionCard>

      {/* Client-Side XGBoost Sensors */}
      <SectionCard
        title="Client-Side XGBoost Ingress Sensors"
        subtitle="Local static models used for Stage 1 triage at each edge client (not federated)."
        action={<StatusPill status="client_side" />}
      >
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-500 bg-slate-50 border-y border-slate-200 uppercase text-[10px]">
              <tr>
                <th className="py-2.5 pl-2 pr-3">Sensor</th>
                <th className="py-2.5 px-2">Dataset</th>
                <th className="py-2.5 px-2">Artifact File</th>
                <th className="py-2.5 px-2 text-center">Local Disk</th>
                <th className="py-2.5 pl-2 pr-2 text-center">Federated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-slate-700">
              {sensors.map((s) => (
                <tr key={s.id} className="hover:bg-slate-50">
                  <td className="py-2.5 pl-2 pr-3 font-semibold text-slate-900 flex items-center gap-1.5">
                    <Shield className="w-3.5 h-3.5 text-sky-600" /> {s.name}
                  </td>
                  <td className="py-2.5 px-2 font-mono text-[11px]">{s.dataset}</td>
                  <td className="py-2.5 px-2 font-mono text-[11px] text-slate-500">{s.artifact_file}</td>
                  <td className="py-2.5 px-2 text-center"><StatusPill status={s.local_artifact_present ? 'present' : 'missing'} /></td>
                  <td className="py-2.5 pl-2 pr-2 text-center text-slate-500 font-medium">No (Static Local)</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </SectionCard>

      {/* Client-Side CTI Dataset Splits & MITRE KB */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <SectionCard title="Client CTI Dataset Splits" subtitle="Aggregate row counts only — zero text exposed" action={<StatusPill status="client_side" />}>
          <div className="space-y-2 text-xs">
            {['train', 'val', 'test'].map((k) => {
              const info = splits[k] || {};
              return (
                <div key={k} className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                  <span className="font-mono font-semibold uppercase text-slate-700">{k}_cti.csv</span>
                  {info.exists ? (
                    <span className="font-mono font-bold text-emerald-700">{info.row_count ?? '—'} rows</span>
                  ) : (
                    <StatusPill status="missing" />
                  )}
                </div>
              );
            })}
            <div className="pt-1 text-[11px] text-slate-500 flex items-center gap-1">
              <Database className="w-3.5 h-3.5" /> Local client SecureBERT adapter: {localLora.exists ? `${localLora.num_classes}-class (${fmtBytes(localLora.payload_bytes)})` : 'Missing'}
            </div>
          </div>
        </SectionCard>

        <SectionCard title="MITRE ATT&CK Knowledge Base & Local RAG" subtitle="Runs privately on edge clients (ChromaDB + Ollama llama3.2:3b)" action={<StatusPill status="client_side" />}>
          <div className="space-y-2.5 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-600 flex items-center gap-1.5"><BookOpen className="w-3.5 h-3.5 text-sky-600" /> Local ChromaDB Store</span>
              <StatusPill status={kb.present_on_local_disk ? 'present' : 'missing'} />
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-600">Indexed Chunks (mitre_enterprise)</span>
              <span className="font-mono font-bold text-slate-900">{kb.mitre_enterprise_chunks ?? '—'}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-600">Embedding Model</span>
              <span className="font-mono text-slate-800">{kb.embedding_model || '—'}</span>
            </div>
            <p className="text-[11px] text-slate-500 pt-1 border-t border-slate-100">
              Live Ollama RAG availability and sensor counts stay local to each edge client and are not sent to the central server.
            </p>
          </div>
        </SectionCard>
      </div>
    </div>
  );
}
