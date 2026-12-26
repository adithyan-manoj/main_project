import React, { useEffect, useMemo, useState } from 'react';
import { Save, SlidersHorizontal, AlertCircle } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import RoleBadge from '../components/RoleBadge';
import { saveConfig } from '../api';

const LIGHT_TOOLTIP = {
  backgroundColor: '#ffffff',
  borderColor: '#e2e8f0',
  color: '#0f172a',
  borderRadius: '12px',
  boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)',
};

export default function SelectionPage({ latestSelection, config, onConfigSaved }) {
  const rows = latestSelection?.rows || [];
  const [selectedId, setSelectedId] = useState(null);
  const [draftMode, setDraftMode] = useState(config?.selection_mode || 'ta_csfedavg_pp');
  const [draftWeights, setDraftWeights] = useState(
    config?.weights || { novelty: 0.25, rarity: 0.30, quality: 0.25, utility: 0.20 }
  );
  const [draftUcb, setDraftUcb] = useState(config?.ucb_beta ?? 0.15);
  const [draftPenalty, setDraftPenalty] = useState(config?.repeat_penalty_gamma ?? 0.10);
  const [dirty, setDirty] = useState(false);
  const [saveMsg, setSaveMsg] = useState('');

  // Sync saved server config into controls on initial load (unless user is actively editing)
  useEffect(() => {
    if (!config || dirty) return;
    if (config.selection_mode) setDraftMode(config.selection_mode);
    if (config.weights) setDraftWeights(config.weights);
    if (config.ucb_beta !== undefined) setDraftUcb(config.ucb_beta);
    if (config.repeat_penalty_gamma !== undefined) setDraftPenalty(config.repeat_penalty_gamma);
  }, [config, dirty]);

  const activeClient = useMemo(() => {
    if (!rows.length) return null;
    return rows.find((r) => r.client_id === selectedId) || rows[0];
  }, [rows, selectedId]);

  const skippedRows = rows.filter((r) => r.role === 'skipped');

  const signalData = activeClient
    ? [
        { signal: 'Novelty (N_k)', value: Number(activeClient.novelty_score || 0) },
        { signal: 'Rarity (R_k)', value: Number(activeClient.rarity_score || 0) },
        { signal: 'Quality (Q_k)', value: Number(activeClient.quality_score || 0) },
        { signal: 'Utility (U_k)', value: Number(activeClient.utility_score || 0) },
        { signal: 'Threat (T_k)', value: Number(activeClient.threat_score || 0) },
      ]
    : [];

  const handleSave = async () => {
    try {
      await saveConfig({
        selection_mode: draftMode,
        weights: draftWeights,
        ucb_beta: Number(draftUcb),
        repeat_penalty_gamma: Number(draftPenalty),
      });
      setDirty(false);
      setSaveMsg('Saved! Live strategy reloads automatically next FL round.');
      if (onConfigSaved) onConfigSaved();
      setTimeout(() => setSaveMsg(''), 3500);
    } catch (err) {
      setSaveMsg(`Error: ${err.message}`);
    }
  };

  return (
    <div className="space-y-6">
      {/* Leaderboard Table */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div>
            <h2 className="text-base font-bold text-slate-900">
              TA-CSFedAvg++ Client Leaderboard {latestSelection?.round_num ? `(Round ${latestSelection.round_num})` : ''}
            </h2>
            <p className="text-xs text-slate-500">
              Click any client row to inspect its 4-signal breakdown. S_k = T_k + UCB Bonus − Repeat Penalty.
            </p>
          </div>
          <span className="text-xs font-mono font-semibold px-2.5 py-1 rounded-full bg-indigo-50 text-indigo-700 border border-indigo-200">
            {rows.length} clients evaluated
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-500 bg-slate-50 border-y border-slate-200 uppercase tracking-wider text-[11px]">
              <tr>
                <th className="py-2.5 pl-2 pr-3">Client / Org</th>
                <th className="py-2.5 px-2">Role</th>
                <th className="py-2.5 px-2 text-right">N_k</th>
                <th className="py-2.5 px-2 text-right">R_k</th>
                <th className="py-2.5 px-2 text-right">Q_k</th>
                <th className="py-2.5 px-2 text-right">U_k</th>
                <th className="py-2.5 px-2 text-right">T_k</th>
                <th className="py-2.5 px-2 text-right text-sky-700">+UCB</th>
                <th className="py-2.5 px-2 text-right text-rose-600">−Pen</th>
                <th className="py-2.5 px-2 text-right text-slate-900">Final S_k</th>
                <th className="py-2.5 px-2 text-right">Cos Align</th>
                <th className="py-2.5 pl-2 pr-2 text-right">LoRA Div</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono text-slate-700">
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={12} className="py-8 text-center text-slate-400 font-sans">
                    No client selection data recorded yet.
                  </td>
                </tr>
              ) : (
                rows.map((r) => {
                  const isSel = activeClient?.client_id === r.client_id;
                  return (
                    <tr
                      key={`${r.round_num}-${r.client_id}`}
                      onClick={() => setSelectedId(r.client_id)}
                      className={`cursor-pointer transition-colors ${
                        isSel ? 'bg-indigo-50/80' : 'hover:bg-slate-50'
                      }`}
                    >
                      <td className="py-2.5 pl-2 pr-3 font-bold text-slate-900">{r.client_id}</td>
                      <td className="py-2.5 px-2 font-sans"><RoleBadge role={r.role} /></td>
                      <td className="py-2.5 px-2 text-right">{Number(r.novelty_score).toFixed(2)}</td>
                      <td className="py-2.5 px-2 text-right">{Number(r.rarity_score).toFixed(2)}</td>
                      <td className="py-2.5 px-2 text-right">{Number(r.quality_score).toFixed(2)}</td>
                      <td className="py-2.5 px-2 text-right">{Number(r.utility_score).toFixed(2)}</td>
                      <td className="py-2.5 px-2 text-right text-indigo-700 font-semibold">{Number(r.threat_score).toFixed(3)}</td>
                      <td className="py-2.5 px-2 text-right text-sky-700">+{Number(r.exploration_bonus).toFixed(3)}</td>
                      <td className="py-2.5 px-2 text-right text-rose-600">-{Number(r.repeat_penalty).toFixed(3)}</td>
                      <td className="py-2.5 px-2 text-right font-bold text-slate-900">{Number(r.final_score).toFixed(3)}</td>
                      <td className="py-2.5 px-2 text-right">{Number(r.cosine_alignment).toFixed(2)}</td>
                      <td className="py-2.5 pl-2 pr-2 text-right">{Number(r.lora_divergence).toFixed(4)}</td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Breakdown + Weight Controls */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs">
          <h3 className="text-sm font-bold text-slate-900 mb-1">
            4-Signal Breakdown {activeClient ? `— ${activeClient.client_id}` : ''}
          </h3>
          <p className="text-xs text-slate-500 mb-4">
            {activeClient ? activeClient.reason : 'Select a client row above to inspect its signals.'}
          </p>
          <div className="h-56">
            {signalData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-400">No client selected</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={signalData} layout="vertical" margin={{ left: 20 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis type="number" domain={[0, 1]} stroke="#64748b" fontSize={12} />
                  <YAxis type="category" dataKey="signal" stroke="#334155" fontSize={11} width={95} />
                  <Tooltip contentStyle={LIGHT_TOOLTIP} />
                  <Bar dataKey="value" fill="#9333ea" radius={[0, 6, 6, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Weight Config Panel */}
        <div className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <SlidersHorizontal className="w-4 h-4 text-indigo-600" />
              Strategy & Weight Tuning
            </h3>
            <select
              value={draftMode}
              onChange={(e) => { setDirty(true); setDraftMode(e.target.value); }}
              className="bg-slate-50 border border-slate-300 text-xs font-mono text-slate-900 rounded-lg px-2.5 py-1.5"
            >
              <option value="ta_csfedavg_pp">ta_csfedavg_pp</option>
              <option value="threat_only">threat_only</option>
              <option value="csfedavg">csfedavg</option>
              <option value="random">random</option>
            </select>
          </div>

          <div className="space-y-2.5">
            {[
              ['novelty', 'Novelty (wN)'],
              ['rarity', 'Rarity (wR)'],
              ['quality', 'Quality (wQ)'],
              ['utility', 'Utility / Align (wU)'],
            ].map(([key, label]) => (
              <div key={key} className="space-y-1">
                <div className="flex justify-between text-xs">
                  <span className="text-slate-600 font-medium">{label}</span>
                  <span className="font-mono font-semibold text-indigo-700">{Number(draftWeights[key] ?? 0).toFixed(2)}</span>
                </div>
                <input
                  type="range"
                  min="0"
                  max="1"
                  step="0.05"
                  value={draftWeights[key] ?? 0}
                  onChange={(e) => {
                    setDirty(true);
                    setDraftWeights({ ...draftWeights, [key]: Number(e.target.value) });
                  }}
                  className="w-full accent-indigo-600"
                />
              </div>
            ))}
          </div>

          <div className="grid grid-cols-2 gap-3 pt-1">
            <label className="text-xs text-slate-600 font-medium space-y-1 block">
              <span>UCB Bonus (β)</span>
              <input
                type="number"
                step="0.05"
                min="0"
                max="1"
                value={draftUcb}
                onChange={(e) => { setDirty(true); setDraftUcb(e.target.value); }}
                className="w-full bg-slate-50 border border-slate-300 rounded-lg px-2.5 py-1.5 font-mono text-slate-900"
              />
            </label>
            <label className="text-xs text-slate-600 font-medium space-y-1 block">
              <span>Repeat Penalty (γ)</span>
              <input
                type="number"
                step="0.05"
                min="0"
                max="1"
                value={draftPenalty}
                onChange={(e) => { setDirty(true); setDraftPenalty(e.target.value); }}
                className="w-full bg-slate-50 border border-slate-300 rounded-lg px-2.5 py-1.5 font-mono text-slate-900"
              />
            </label>
          </div>

          <div className="flex items-center justify-between pt-2">
            <button
              onClick={handleSave}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-bold text-white shadow-xs cursor-pointer"
            >
              <Save className="w-3.5 h-3.5" /> Save Config
            </button>
            {saveMsg && <span className="text-xs font-medium text-emerald-700">{saveMsg}</span>}
          </div>
        </div>
      </div>

      {/* Why-Not Panel */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs">
        <h3 className="text-sm font-bold text-slate-900 mb-2 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 text-amber-500" />
          Why Skipped Clients Were Not Selected
        </h3>
        {skippedRows.length === 0 ? (
          <p className="text-xs text-slate-500">No skipped clients in the latest round.</p>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {skippedRows.map((s) => (
              <div key={s.client_id} className="p-3 rounded-xl bg-slate-50 border border-slate-200">
                <div className="flex items-center justify-between mb-1">
                  <span className="font-mono text-xs font-bold text-slate-900">{s.client_id}</span>
                  <RoleBadge role="skipped" />
                </div>
                <p className="text-xs text-slate-600">{s.reason}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
