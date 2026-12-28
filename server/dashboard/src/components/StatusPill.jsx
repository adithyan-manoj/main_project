import React from 'react';

const STYLES = {
  completed: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  valid: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  synced: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  healthy: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  online: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  present: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  outdated: 'bg-amber-50 text-amber-700 border-amber-200',
  standby: 'bg-amber-50 text-amber-700 border-amber-200',
  pending: 'bg-amber-50 text-amber-700 border-amber-200',
  not_downloaded: 'bg-amber-50 text-amber-700 border-amber-200',
  partial: 'bg-amber-50 text-amber-700 border-amber-200',
  failed: 'bg-rose-50 text-rose-700 border-rose-200',
  error: 'bg-rose-50 text-rose-700 border-rose-200',
  missing: 'bg-rose-50 text-rose-700 border-rose-200',
  offline: 'bg-rose-50 text-rose-700 border-rose-200',
  server_side: 'bg-indigo-50 text-indigo-700 border-indigo-200',
  client_side: 'bg-sky-50 text-sky-700 border-sky-200',
  no_global_model: 'bg-slate-100 text-slate-600 border-slate-200',
  not_tracked_live: 'bg-slate-100 text-slate-600 border-slate-200',
  not_reported: 'bg-slate-100 text-slate-600 border-slate-200',
  unavailable: 'bg-slate-100 text-slate-600 border-slate-200',
};

const LABELS = {
  not_tracked_live: 'NOT TRACKED LIVE',
  not_downloaded: 'NOT DOWNLOADED',
  no_global_model: 'NO GLOBAL MODEL',
  not_reported: 'NOT REPORTED',
  server_side: 'SERVER-SIDE',
  client_side: 'CLIENT-SIDE',
};

export default function StatusPill({ status = 'unavailable', label = null }) {
  const key = String(status || 'unavailable').toLowerCase().replace(/\s+/g, '_');
  const cls = STYLES[key] || STYLES.unavailable;
  const text = label || LABELS[key] || key.replace(/_/g, ' ').toUpperCase();
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold tracking-wide border whitespace-nowrap ${cls}`}>
      {text}
    </span>
  );
}
