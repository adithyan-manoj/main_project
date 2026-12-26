import React, { useMemo } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

const CLASS_KEYS = ['0', '1', '2', '3', '4', '5'];

const LIGHT_TOOLTIP = {
  backgroundColor: '#ffffff',
  borderColor: '#e2e8f0',
  color: '#0f172a',
  borderRadius: '12px',
  boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)',
};

function cellColor(count, maxVal) {
  if (!count || maxVal <= 0) return 'bg-slate-50 text-slate-400';
  const ratio = count / maxVal;
  if (ratio > 0.7) return 'bg-purple-600 text-white';
  if (ratio > 0.4) return 'bg-purple-200 text-purple-900';
  if (ratio > 0.15) return 'bg-indigo-100 text-indigo-800';
  return 'bg-indigo-50 text-indigo-700';
}

export default function RarityPage({ classDist, history, clients }) {
  const perClient = classDist?.per_client || {};
  const classNames = classDist?.class_names || {
    '0': 'Benign', '1': 'T1498 DoS', '2': 'T1110 Brute',
    '3': 'T1059 Script', '4': 'T1190 Web', '5': 'T1098 Priv',
  };
  const clientIds = Object.keys(perClient);

  const maxCount = useMemo(() => {
    let m = 0;
    clientIds.forEach((cid) => {
      CLASS_KEYS.forEach((ck) => {
        const v = Number(perClient[cid]?.[ck] || 0);
        if (v > m) m = v;
      });
    });
    return m;
  }, [perClient, clientIds]);

  const fairnessData = (clients || []).map((c) => ({
    client: c.client_id,
    selected: Number(c.times_selected || 0),
    streak: Number(c.consecutive_streak || 0),
  }));

  const timeline = useMemo(() => {
    const rows = history?.rows || [];
    const rounds = [...new Set(rows.map((r) => r.round_num))].sort((a, b) => a - b);
    const cids = [...new Set(rows.map((r) => r.client_id))].sort();
    const map = {};
    rows.forEach((r) => {
      map[`${r.round_num}:${r.client_id}`] = r.role;
    });
    return { rounds, cids, map };
  }, [history]);

  const roleCell = (role) => {
    if (role === 'hunter') return { txt: 'H', cls: 'bg-purple-100 text-purple-800 border-purple-200' };
    if (role === 'anchor') return { txt: 'A', cls: 'bg-emerald-100 text-emerald-800 border-emerald-200' };
    if (role === 'cold_start') return { txt: 'C', cls: 'bg-sky-100 text-sky-800 border-sky-200' };
    if (role === 'skipped') return { txt: '–', cls: 'bg-slate-50 text-slate-400 border-slate-200' };
    if (!role) return { txt: '', cls: 'bg-white border-slate-100' };
    return { txt: role[0].toUpperCase(), cls: 'bg-amber-100 text-amber-800 border-amber-200' };
  };

  return (
    <div className="space-y-6">
      {/* Client x MITRE Class Heatmap */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs">
        <h2 className="text-base font-bold text-slate-900 mb-1">Client × MITRE Class Distribution Heatmap</h2>
        <p className="text-xs text-slate-500 mb-4">
          Privacy-safe integer counts only. Clients holding rare classes (e.g., T1190 / T1098) earn higher Rarity (R_k).
        </p>

        {clientIds.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-500 bg-slate-50 border border-dashed border-slate-300 rounded-xl">
            No class count data yet. Run a federated round to populate the heatmap.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-slate-500 text-[11px] uppercase border-b border-slate-200">
                  <th className="py-2 pr-3 text-left">Client</th>
                  {CLASS_KEYS.map((ck) => (
                    <th key={ck} className="py-2 px-2 text-center">
                      <div className="text-slate-700 font-bold">C{ck}</div>
                      <div className="font-normal normal-case text-[10px] text-slate-400 truncate max-w-[110px]">
                        {classNames[ck] || ''}
                      </div>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono">
                {clientIds.map((cid) => (
                  <tr key={cid}>
                    <td className="py-2 pr-3 font-bold text-slate-900">{cid}</td>
                    {CLASS_KEYS.map((ck) => {
                      const val = Number(perClient[cid]?.[ck] || 0);
                      return (
                        <td key={ck} className="p-1 text-center">
                          <div className={`rounded-lg py-1.5 font-bold ${cellColor(val, maxCount)}`}>{val}</div>
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Fairness Bar Chart */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs">
        <h3 className="text-sm font-bold text-slate-900 mb-1">Client Selection Fairness (Total Rounds Selected)</h3>
        <p className="text-xs text-slate-500 mb-4">
          UCB exploration + repeat penalty prevent one client from monopolizing training.
        </p>
        <div className="h-60">
          {fairnessData.length === 0 ? (
            <div className="h-full flex items-center justify-center text-xs text-slate-400">No clients registered yet</div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={fairnessData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="client" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={LIGHT_TOOLTIP} />
                <Bar dataKey="selected" fill="#0284c7" radius={[6, 6, 0, 0]} name="Times Selected" />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Round-by-Round Selection Timeline */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div>
            <h3 className="text-sm font-bold text-slate-900">Round-by-Round Selection Timeline</h3>
            <p className="text-xs text-slate-500">H = Threat Hunter • A = Stability Anchor • C = Cold Start • – = Skipped</p>
          </div>
        </div>

        {timeline.rounds.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-400">No timeline history yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs font-mono">
              <thead>
                <tr className="text-slate-500 border-b border-slate-200">
                  <th className="py-2 pr-3 text-left">Client</th>
                  {timeline.rounds.map((rn) => (
                    <th key={rn} className="py-2 px-1.5 text-center">R{rn}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {timeline.cids.map((cid) => (
                  <tr key={cid}>
                    <td className="py-2 pr-3 font-bold text-slate-900">{cid}</td>
                    {timeline.rounds.map((rn) => {
                      const info = roleCell(timeline.map[`${rn}:${cid}`]);
                      return (
                        <td key={rn} className="p-1 text-center">
                          <span className={`inline-block w-7 py-1 rounded-md border text-[11px] font-bold ${info.cls}`}>
                            {info.txt}
                          </span>
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
