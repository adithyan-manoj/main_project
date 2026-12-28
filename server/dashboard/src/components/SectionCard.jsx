import React from 'react';

export function SectionCard({ title, subtitle = null, action = null, children, className = '' }) {
  return (
    <div className={`bg-white border border-slate-200/80 rounded-2xl p-5 shadow-xs ${className}`}>
      {(title || action) && (
        <div className="flex flex-wrap items-start justify-between gap-2 mb-4">
          <div>
            {title && <h2 className="text-sm sm:text-base font-bold text-slate-900">{title}</h2>}
            {subtitle && <p className="text-xs text-slate-500 mt-0.5">{subtitle}</p>}
          </div>
          {action}
        </div>
      )}
      {children}
    </div>
  );
}

export function EmptyState({ title = 'No data available', description = null }) {
  return (
    <div className="text-center py-8 px-4 bg-slate-50 border border-dashed border-slate-300 rounded-xl">
      <p className="text-xs font-semibold text-slate-700">{title}</p>
      {description && <p className="text-[11px] text-slate-500 mt-1 max-w-md mx-auto">{description}</p>}
    </div>
  );
}

export function KpiCard({ label, value, sub = null, icon: Icon = null, accent = 'text-indigo-600' }) {
  return (
    <div className="bg-white border border-slate-200/80 rounded-2xl p-4 shadow-xs">
      <div className="flex items-center justify-between text-xs font-medium text-slate-500 mb-2">
        <span>{label}</span>
        {Icon && <Icon className={`w-4 h-4 shrink-0 ${accent}`} />}
      </div>
      <div className="text-xl sm:text-2xl font-black text-slate-900 leading-tight">{value}</div>
      {sub && <div className="text-[11px] text-slate-500 mt-1">{sub}</div>}
    </div>
  );
}
