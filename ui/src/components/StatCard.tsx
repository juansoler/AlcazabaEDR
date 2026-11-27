import React from 'react';

export function StatCard({
  title,
  value,
  icon: Icon,
  color,
  subtitle
}: {
  title: string;
  value: number;
  icon: React.ElementType;
  color: string;
  subtitle?: string;
}) {
  const colorClasses: Record<string, { bg: string; text: string; icon: string }> = {
    emerald: { bg: 'bg-emerald-900/20', text: 'text-emerald-400', icon: 'text-emerald-500' },
    blue: { bg: 'bg-blue-900/20', text: 'text-blue-400', icon: 'text-blue-500' },
    orange: { bg: 'bg-orange-900/20', text: 'text-orange-400', icon: 'text-orange-500' },
    violet: { bg: 'bg-violet-900/20', text: 'text-violet-400', icon: 'text-violet-500' },
  };

  const colors = colorClasses[color] || colorClasses.emerald;

  return (
    <div className={`${colors.bg} rounded-xl border border-slate-700 p-4`}>
      <div className="flex items-center justify-between">
        <div>
          <p className="text-sm text-slate-400">{title}</p>
          <p className={`text-3xl font-bold ${colors.text} mt-1`}>{value}</p>
          {subtitle && <p className="text-xs text-slate-500 mt-1">{subtitle}</p>}
        </div>
        <div className={`${colors.icon}`}>
          <Icon className="w-8 h-8" />
        </div>
      </div>
    </div>
  );
}
