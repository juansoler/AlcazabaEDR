import {
  Bell, AlertTriangle, AlertCircle, Info, Server, Clock, Target,
  Skull, FileLock, Ban, CheckCircle2
} from 'lucide-react';
import type { Alert, PendingActionRequest } from '@/lib/types';
import { formatTimestamp } from '@/lib/utils';

export function extractAlertTargets(alert: Alert) {
  const ed = (alert.eventData || {}) as Record<string, unknown>;
  const enr = alert.enrichment;
  const pid = ed['pid'] ? String(ed['pid']) : '';
  const processName = ed['name'] ? String(ed['name']) : ed['process_name'] ? String(ed['process_name']) : '';
  const filePath = ed['path'] ? String(ed['path']) : ed['file_path'] ? String(ed['file_path']) : '';
  const remoteIp = ed['remote_address'] ? String(ed['remote_address']) : ed['ip'] ? String(ed['ip']) : '';
  const rawPort = ed['remote_port'] ?? ed['dst_port'] ?? enr?.remote_port;
  const parsedPort = typeof rawPort === 'number' ? rawPort : rawPort ? Number(rawPort) : 0;
  const remotePort = Number.isFinite(parsedPort) && parsedPort > 0 ? parsedPort : 0;
  const parentName =
    enr?.process_inspect?.parent_chain?.[0]?.name ||
    enr?.process_context?.parent_name ||
    (ed['parent_name'] ? String(ed['parent_name']) : '');
  const parentPath =
    enr?.process_inspect?.parent_chain?.[0]?.exe ||
    enr?.process_context?.parent_path ||
    (ed['parent_path'] ? String(ed['parent_path']) : '');
  const user =
    enr?.process_inspect?.user ||
    enr?.process_context?.user ||
    (ed['user'] ? String(ed['user']) : '');
  const domain = ed['domain'] ? String(ed['domain']) : '';
  const url = ed['url'] ? String(ed['url']) : '';
  const commandLine = ed['command_line'] ? String(ed['command_line']) : '';
  return { pid, processName, filePath, remoteIp, remotePort, parentName, parentPath, user, domain, url, commandLine };
}

export function AlertRow({
  alert,
  onClick,
  onQuickAction,
  onResolve,
  compact = false,
  muted = false,
}: {
  alert: Alert;
  onClick: () => void;
  onQuickAction?: (req: PendingActionRequest) => void;
  onResolve?: (alertId: string) => void;
  compact?: boolean;
  muted?: boolean;
}) {
  const severityStyles: Record<string, { border: string; badge: string }> = {
    critical: { border: 'border-l-red-500', badge: 'bg-red-500/15 text-red-400 border border-red-500/30' },
    high: { border: 'border-l-orange-500', badge: 'bg-orange-500/15 text-orange-400 border border-orange-500/30' },
    medium: { border: 'border-l-slate-600', badge: 'bg-slate-800 text-amber-300 border border-slate-700' },
    low: { border: 'border-l-slate-700', badge: 'bg-slate-800 text-slate-300 border border-slate-700' },
    informational: { border: 'border-l-slate-700', badge: 'bg-slate-800 text-slate-400 border border-slate-700' },
  };

  const styles = severityStyles[alert.severity] || severityStyles.medium;
  const { pid, processName, filePath, remoteIp, commandLine } = extractAlertTargets(alert);
  const isResolved = alert.status && alert.status !== 'new';

  return (
    <div
      className={`p-4 hover:bg-slate-800/45 cursor-pointer transition-colors border-l-4 ${styles.border} ${
        muted ? 'opacity-80' : ''
      }`}
      onClick={onClick}
    >
      <div className="flex items-start gap-3.5">
        <div className={`w-9 h-9 rounded-lg flex items-center justify-center flex-shrink-0 ${styles.badge}`}>
          {alert.severity === 'critical' && <Bell className="w-4 h-4" />}
          {alert.severity === 'high' && <AlertTriangle className="w-4 h-4" />}
          {alert.severity === 'medium' && <AlertCircle className="w-4 h-4" />}
          {(alert.severity === 'low' || alert.severity === 'informational') && <Info className="w-4 h-4" />}
        </div>

        <div className="flex-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`px-2 py-0.5 rounded text-[11px] font-semibold uppercase ${styles.badge}`}>
              {alert.severity}
            </span>
            <span className="font-semibold text-slate-100 truncate">{alert.ruleTitle}</span>
            {(alert.detectionMethod || alert.source) && (
              <span className="px-2 py-0.5 rounded text-[10px] font-mono uppercase bg-slate-800 text-slate-300 border border-slate-700">
                {alert.source || alert.detectionMethod}
              </span>
            )}
            {isResolved && (
              <span className="px-2 py-0.5 rounded text-[11px] font-medium bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                {alert.status === 'mitigated' ? 'Mitigada' : alert.status === 'dismissed' ? 'Descartada' : 'Resuelta'}
              </span>
            )}
          </div>

          <p className="text-sm text-slate-400 mt-1 line-clamp-1">{alert.description}</p>

          {(processName || pid || commandLine) && !compact && (
            <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs font-mono text-slate-300 bg-slate-950/60 px-2.5 py-1 rounded border border-slate-800">
              {processName && <span className="text-emerald-300">{processName}</span>}
              {pid && <span className="text-amber-300">PID {pid}</span>}
              {commandLine && <span className="text-slate-400 truncate max-w-xl">{commandLine}</span>}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-4 mt-2 text-xs text-slate-500">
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
        </div>

        {onQuickAction && !isResolved && (
          <div
            className="flex items-center gap-1.5 flex-shrink-0"
            onClick={(e) => e.stopPropagation()}
          >
            {pid && (
              <button
                onClick={() =>
                  onQuickAction({
                    alertId: alert.id,
                    actionType: 'terminate',
                    targetId: pid,
                    targetType: 'process',
                    hostId: alert.hostId,
                    processName,
                    ruleTitle: alert.ruleTitle,
                    allowQuarantineImage: true,
                  })
                }
                className="px-2.5 py-1.5 rounded-lg text-xs font-medium bg-red-600 hover:bg-red-700 text-white flex items-center gap-1.5 transition-colors"
                title={`Terminar proceso PID ${pid}`}
              >
                <Skull className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Terminar</span>
              </button>
            )}
            {filePath && (
              <button
                onClick={() =>
                  onQuickAction({
                    alertId: alert.id,
                    actionType: 'quarantine',
                    targetId: filePath,
                    targetType: 'file',
                    hostId: alert.hostId,
                    processName,
                    ruleTitle: alert.ruleTitle,
                  })
                }
                className="px-2.5 py-1.5 rounded-lg text-xs font-medium bg-orange-600/90 hover:bg-orange-600 text-white flex items-center gap-1.5 transition-colors"
                title="Poner archivo en cuarentena"
              >
                <FileLock className="w-3.5 h-3.5" />
              </button>
            )}
            {remoteIp && (
              <button
                onClick={() =>
                  onQuickAction({
                    alertId: alert.id,
                    actionType: 'block',
                    targetId: remoteIp,
                    targetType: 'network',
                    hostId: alert.hostId,
                    processName,
                    ruleTitle: alert.ruleTitle,
                  })
                }
                className="px-2.5 py-1.5 rounded-lg text-xs font-medium bg-purple-600/90 hover:bg-purple-600 text-white flex items-center gap-1.5 transition-colors"
                title={`Bloquear IP ${remoteIp}`}
              >
                <Ban className="w-3.5 h-3.5" />
              </button>
            )}
            {onResolve && (
              <button
                onClick={() => onResolve(alert.id)}
                className="px-2 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 flex items-center gap-1 transition-colors"
                title="Marcar como resuelta"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
