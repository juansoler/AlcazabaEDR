import { useState } from 'react';
import {
  Search, Filter, Flame, ListFilter, CheckCircle2, ChevronDown, ChevronRight, CheckCheck
} from 'lucide-react';
import type { Agent, Alert, PendingActionRequest } from '@/lib/types';
import { AlertRow, extractAlertTargets } from './AlertRow';
import { formatTimestamp } from '@/lib/utils';

type TriageTab = 'urgent' | 'low_noise' | 'resolved';

export function AlertsView({
  alerts,
  agents,
  onAlertClick,
  onQuickAction,
  onUpdateStatus,
  severityFilter,
  setSeverityFilter,
  hostFilter,
  setHostFilter,
  searchQuery,
  setSearchQuery,
}: {
  alerts: Alert[];
  agents: Agent[];
  onAlertClick: (alert: Alert) => void;
  onQuickAction: (req: PendingActionRequest) => void;
  onUpdateStatus: (alertIds: string[], status: 'resolved' | 'dismissed' | 'new', resolution?: string) => void;
  severityFilter: string;
  setSeverityFilter: (filter: string) => void;
  hostFilter: string;
  setHostFilter: (filter: string) => void;
  searchQuery: string;
  setSearchQuery: (query: string) => void;
  alertStats: { critical: number; high: number; medium: number; low: number };
}) {
  const [triageTab, setTriageTab] = useState<TriageTab>('urgent');
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});

  const isActive = (a: Alert) => !a.status || a.status === 'new';
  const isUrgent = (a: Alert) => a.severity === 'critical' || a.severity === 'high';

  const urgentAlerts = alerts.filter(a => isActive(a) && isUrgent(a));
  const minorAlerts = alerts.filter(a => isActive(a) && !isUrgent(a));
  const resolvedAlerts = alerts.filter(a => !isActive(a));

  // Agrupar alertas leves por (regla + proceso + host) para evitar saturación visual
  const minorGroups = Object.values(
    minorAlerts.reduce<Record<string, { key: string; sample: Alert; items: Alert[] }>>((acc, a) => {
      const { processName } = extractAlertTargets(a);
      const key = `${a.ruleId}|${processName}|${a.hostId}`;
      if (!acc[key]) {
        acc[key] = { key, sample: a, items: [] };
      }
      acc[key].items.push(a);
      return acc;
    }, {})
  );

  const toggleGroup = (key: string) => {
    setExpandedGroups(prev => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <div className="space-y-5">
      {/* Triage Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 bg-slate-900 p-1 rounded-xl border border-slate-800">
          <button
            onClick={() => setTriageTab('urgent')}
            className={`px-3.5 py-2 rounded-lg text-sm font-medium flex items-center gap-2 transition-colors ${
              triageTab === 'urgent'
                ? 'bg-red-600/20 text-red-300 border border-red-500/40'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            <Flame className="w-4 h-4 text-red-400" />
            <span>Prioritarias (Críticas / Altas)</span>
            <span className="px-2 py-0.5 text-xs rounded-full bg-red-600 text-white font-semibold">
              {urgentAlerts.length}
            </span>
          </button>

          <button
            onClick={() => setTriageTab('low_noise')}
            className={`px-3.5 py-2 rounded-lg text-sm font-medium flex items-center gap-2 transition-colors ${
              triageTab === 'low_noise'
                ? 'bg-slate-800 text-white border border-slate-700'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            <ListFilter className="w-4 h-4 text-slate-400" />
            <span>Actividad Leve</span>
            <span className="px-2 py-0.5 text-xs rounded-full bg-slate-800 text-slate-300 border border-slate-700">
              {minorAlerts.length}
            </span>
          </button>

          <button
            onClick={() => setTriageTab('resolved')}
            className={`px-3.5 py-2 rounded-lg text-sm font-medium flex items-center gap-2 transition-colors ${
              triageTab === 'resolved'
                ? 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/40'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            <span>Mitigadas / Historial</span>
            <span className="px-2 py-0.5 text-xs rounded-full bg-slate-800 text-slate-300">
              {resolvedAlerts.length}
            </span>
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="bg-slate-900 rounded-xl p-3.5 border border-slate-800 flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2 flex-1 min-w-64">
          <Search className="w-4 h-4 text-slate-400" />
          <input
            type="text"
            placeholder="Buscar por regla, proceso, descripción o host..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm flex-1 focus:outline-none focus:border-emerald-500"
          />
        </div>

        <div className="flex items-center gap-2">
          <Filter className="w-4 h-4 text-slate-400" />
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm focus:outline-none focus:border-emerald-500"
          >
            <option value="all">Todas las severidades</option>
            <option value="critical">Críticas</option>
            <option value="high">Altas</option>
            <option value="medium">Medias</option>
            <option value="low">Bajas</option>
          </select>

          <select
            value={hostFilter}
            onChange={(e) => setHostFilter(e.target.value)}
            className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm focus:outline-none focus:border-emerald-500"
          >
            <option value="all">Todos los hosts</option>
            {agents.map(agent => (
              <option key={agent.hostId} value={agent.hostId}>
                {agent.hostname}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Urgent Tab */}
      {triageTab === 'urgent' && (
        <div className="bg-slate-900 rounded-xl border border-slate-800 overflow-hidden">
          <div className="divide-y divide-slate-800/80 max-h-[650px] overflow-y-auto">
            {urgentAlerts.map(alert => (
              <AlertRow
                key={alert.id}
                alert={alert}
                onClick={() => onAlertClick(alert)}
                onQuickAction={onQuickAction}
                onResolve={(id) => onUpdateStatus([id], 'resolved', 'Marcada como resuelta por operador')}
              />
            ))}
            {urgentAlerts.length === 0 && (
              <div className="p-10 text-center text-slate-400">
                <CheckCircle2 className="w-10 h-10 text-emerald-500 mx-auto mb-2 opacity-80" />
                <p className="font-medium text-slate-200">Sin amenazas críticas ni altas pendientes</p>
                <p className="text-xs text-slate-500 mt-1">
                  {minorAlerts.length > 0
                    ? `Hay ${minorAlerts.length} eventos de severidad media/baja agrupados en "Actividad Leve".`
                    : 'Todo el entorno está limpio.'}
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Minor / Low Noise Tab (Grouped & Discreet) */}
      {triageTab === 'low_noise' && (
        <div className="bg-slate-900 rounded-xl border border-slate-800 overflow-hidden">
          <div className="p-3.5 border-b border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <span>Agrupadas por regla, proceso y endpoint para no entorpecer la operación.</span>
            {minorAlerts.length > 0 && (
              <button
                onClick={() =>
                  onUpdateStatus(
                    minorAlerts.map(a => a.id),
                    'dismissed',
                    'Descartadas en lote desde Actividad Leve'
                  )
                }
                className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1.5"
              >
                <CheckCheck className="w-3.5 h-3.5" />
                Descartar todas ({minorAlerts.length})
              </button>
            )}
          </div>
          <div className="divide-y divide-slate-800/70 max-h-[600px] overflow-y-auto">
            {minorGroups.map(group => {
              const expanded = Boolean(expandedGroups[group.key]);
              const { processName } = extractAlertTargets(group.sample);
              return (
                <div key={group.key}>
                  <div
                    className="p-3.5 hover:bg-slate-800/40 cursor-pointer flex items-center justify-between gap-3"
                    onClick={() => toggleGroup(group.key)}
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      {expanded ? (
                        <ChevronDown className="w-4 h-4 text-slate-500 flex-shrink-0" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-slate-500 flex-shrink-0" />
                      )}
                      <span className="px-2 py-0.5 rounded text-[11px] uppercase bg-slate-800 text-slate-300 border border-slate-700">
                        {group.sample.severity}
                      </span>
                      <span className="text-sm font-medium text-slate-200 truncate">
                        {group.sample.ruleTitle}
                      </span>
                      {processName && (
                        <span className="text-xs font-mono text-slate-400 truncate">{processName}</span>
                      )}
                      <span className="text-xs text-slate-500">{group.sample.hostId}</span>
                    </div>

                    <div className="flex items-center gap-2 flex-shrink-0" onClick={(e) => e.stopPropagation()}>
                      <span className="px-2 py-0.5 rounded-full text-xs bg-slate-800 text-slate-300">
                        ×{group.items.length}
                      </span>
                      <span className="text-xs text-slate-500 hidden md:inline">
                        {formatTimestamp(group.sample.timestamp)}
                      </span>
                      <button
                        onClick={() =>
                          onUpdateStatus(
                            group.items.map(i => i.id),
                            'dismissed',
                            'Grupo descartado por operador'
                          )
                        }
                        className="px-2.5 py-1 rounded text-xs bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700"
                      >
                        Descartar
                      </button>
                    </div>
                  </div>
                  {expanded && (
                    <div className="bg-slate-950/50 divide-y divide-slate-800/50 pl-6">
                      {group.items.map(item => (
                        <AlertRow
                          key={item.id}
                          alert={item}
                          compact
                          muted
                          onClick={() => onAlertClick(item)}
                          onQuickAction={onQuickAction}
                          onResolve={(id) => onUpdateStatus([id], 'dismissed', 'Descartada por operador')}
                        />
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
            {minorGroups.length === 0 && (
              <div className="p-8 text-center text-slate-500 text-sm">
                No hay actividad leve pendiente.
              </div>
            )}
          </div>
        </div>
      )}

      {/* Resolved / Mitigated Tab */}
      {triageTab === 'resolved' && (
        <div className="bg-slate-900 rounded-xl border border-slate-800 overflow-hidden">
          <div className="divide-y divide-slate-800/70 max-h-[600px] overflow-y-auto">
            {resolvedAlerts.map(alert => (
              <AlertRow
                key={alert.id}
                alert={alert}
                muted
                onClick={() => onAlertClick(alert)}
              />
            ))}
            {resolvedAlerts.length === 0 && (
              <div className="p-8 text-center text-slate-500 text-sm">
                Aún no hay alertas mitigadas o resueltas en el historial reciente.
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
