import { Bell, AlertTriangle, AlertCircle, Info, Server, Clock, Target } from 'lucide-react';
import type { Alert } from '@/lib/types';
import { formatTimestamp } from '@/lib/utils';

export function AlertRow({
  alert,
  onClick,
  compact = false
}: {
  alert: Alert;
  onClick: () => void;
  compact?: boolean;
}) {
  const severityColors: Record<string, { bg: string; border: string; badge: string }> = {
    critical: { bg: 'bg-red-900/20', border: 'border-red-800', badge: 'bg-red-900/50 text-red-400' },
    high: { bg: 'bg-orange-900/20', border: 'border-orange-800', badge: 'bg-orange-900/50 text-orange-400' },
    medium: { bg: 'bg-yellow-900/20', border: 'border-yellow-800', badge: 'bg-yellow-900/50 text-yellow-400' },
    low: { bg: 'bg-green-900/20', border: 'border-green-800', badge: 'bg-green-900/50 text-green-400' },
  };

  const colors = severityColors[alert.severity] || severityColors.medium;

  return (
    <div
      className={`p-4 hover:bg-slate-800/50 cursor-pointer transition-colors ${compact ? '' : colors.bg} border-l-4 ${colors.border}`}
      onClick={onClick}
    >
      <div className="flex items-start gap-4">
        <div className={`w-10 h-10 rounded-full flex items-center justify-center flex-shrink-0 ${colors.badge}`}>
          {alert.severity === 'critical' && <Bell className="w-5 h-5" />}
          {alert.severity === 'high' && <AlertTriangle className="w-5 h-5" />}
          {alert.severity === 'medium' && <AlertCircle className="w-5 h-5" />}
          {alert.severity === 'low' && <Info className="w-5 h-5" />}
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2">
            <span className={`px-2 py-0.5 rounded text-xs font-medium uppercase ${colors.badge}`}>
              {alert.severity}
            </span>
            <span className="font-semibold truncate">{alert.ruleTitle}</span>
          </div>
          <p className="text-sm text-slate-400 mt-1 line-clamp-2">{alert.description}</p>
          {!compact && (
            <div className="flex items-center gap-4 mt-2 text-xs text-slate-500">
              <span className="flex items-center gap-1">
                <Server className="w-3 h-3" />
                {alert.hostId}
              </span>
              <span className="flex items-center gap-1">
                <Clock className="w-3 h-3" />
                {formatTimestamp(alert.timestamp)}
              </span>
              {alert.score !== undefined && (
                <span className="flex items-center gap-1">
                  <Target className="w-3 h-3" />
                  Score: {alert.score}
                </span>
              )}
            </div>
          )}
        </div>
        {!compact && alert.mitreTechniques && alert.mitreTechniques.length > 0 && (
          <div className="flex flex-wrap gap-1">
            {alert.mitreTechniques.slice(0, 2).map((tech, i) => (
              <span key={i} className="text-xs px-2 py-0.5 bg-purple-900/30 text-purple-400 rounded">
                {tech}
              </span>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
