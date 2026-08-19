import React from 'react';
import { RefreshCw } from 'lucide-react';

export const StatusCard = ({
  title,
  subtitle,
  items,
  lastChecked,
  onRefresh,
  loading,
}) => {
  return (
    <div className="bg-[#121824] border border-slate-800 rounded-xl p-6 shadow-xl relative overflow-hidden font-sans">
      {/* Decorative accent background blur */}
      <div className="absolute top-0 right-0 -mr-10 -mt-10 w-32 h-32 bg-cyan-500/5 rounded-full blur-2xl pointer-events-none"></div>

      <div className="flex items-center justify-between mb-6 border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-lg font-bold text-slate-100 uppercase tracking-wide">
            {title}
          </h2>
          {subtitle && (
            <p className="text-xs text-slate-400 mt-0.5">{subtitle}</p>
          )}
        </div>
        {onRefresh && (
          <button
            onClick={onRefresh}
            disabled={loading}
            className="p-2 rounded-lg bg-slate-800/80 hover:bg-slate-700 text-slate-400 hover:text-cyan-400 transition-colors disabled:opacity-50"
            title="Refresh System Status"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        )}
      </div>

      {/* Items list matching exact required text */}
      <div className="space-y-4 text-sm font-sans">
        {items.map((item, idx) => (
          <div
            key={idx}
            className="flex items-center justify-between p-3 rounded-lg bg-[#0a0d14]/60 border border-slate-800/80 hover:border-slate-700 transition-all"
          >
            <div className="flex items-center space-x-3">
              <span
                className={`text-lg leading-none ${
                  item.active ? 'text-emerald-400 glow-emerald' : 'text-red-400'
                }`}
              >
                ●
              </span>
              <span className="text-slate-200 font-medium">{item.label}</span>
            </div>
            <span
              className={`text-xs px-2.5 py-0.5 rounded-full font-semibold ${
                item.active
                  ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                  : 'bg-red-500/10 text-red-400 border border-red-500/20'
              }`}
            >
              {item.statusText}
            </span>
          </div>
        ))}
      </div>

      {lastChecked && (
        <div className="mt-4 pt-3 border-t border-slate-800/60 flex items-center justify-between text-xs text-slate-500 font-sans font-medium">
          <span>Last Health Polling</span>
          <span>{lastChecked}</span>
        </div>
      )}
    </div>
  );
};
