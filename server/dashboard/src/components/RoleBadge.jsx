import React from 'react';

const STYLES = {
  hunter: 'bg-purple-50 text-purple-700 border-purple-200',
  anchor: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  cold_start: 'bg-sky-50 text-sky-700 border-sky-200',
  random: 'bg-slate-100 text-slate-700 border-slate-200',
  csfedavg: 'bg-amber-50 text-amber-700 border-amber-200',
  skipped: 'bg-slate-50 text-slate-500 border-slate-200',
};

const LABELS = {
  hunter: 'HUNTER',
  anchor: 'ANCHOR',
  cold_start: 'COLD START',
  random: 'RANDOM',
  csfedavg: 'CSFEDAVG',
  skipped: 'SKIPPED',
};

export default function RoleBadge({ role = 'skipped' }) {
  const key = String(role || 'skipped').toLowerCase();
  const cls = STYLES[key] || STYLES.skipped;
  const label = LABELS[key] || key.toUpperCase();
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-bold tracking-wide border ${cls}`}>
      {label}
    </span>
  );
}
