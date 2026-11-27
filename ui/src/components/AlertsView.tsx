import { Search, Filter } from 'lucide-react';
import type { Agent, Alert } from '@/lib/types';
import { AlertRow } from './AlertRow';

export function AlertsView({
  alerts,
  agents,
  onAlertClick,
  severityFilter,
  setSeverityFilter,
  hostFilter,
  setHostFilter,
  searchQuery,
  setSearchQuery,
  alertStats
}: {
  alerts: Alert[];
  agents: Agent[];
  onAlertClick: (alert: Alert) => void;
  severityFilter: string;
  setSeverityFilter: (filter: string) => void;
  hostFilter: string;
  setHostFilter: (filter: string) => void;
  searchQuery: string;
  setSearchQuery: (query: string) => void;
  alertStats: { critical: number; high: number; medium: number; low: number };
}) {
  return (
    <div className="space-y-6">
      {/* Filters */}
      <div className="bg-slate-900 rounded-xl p-4 border border-slate-700">
        <div className="flex flex-wrap items-center gap-4">
          <div className="flex items-center gap-2 flex-1 min-w-64">
            <Search className="w-5 h-5 text-slate-400" />
            <input
              type="text"
              placeholder="Buscar alertas..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm flex-1 focus:outline-none focus:border-emerald-500"
            />
          </div>

          <div className="flex items-center gap-2">
            <Filter className="w-5 h-5 text-slate-400" />
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500"
            >
              <option value="all">Todas las severidades</option>
              <option value="critical">Críticas ({alertStats.critical})</option>
              <option value="high">Altas ({alertStats.high})</option>
              <option value="medium">Medias ({alertStats.medium})</option>
              <option value="low">Bajas ({alertStats.low})</option>
            </select>

            <select
              value={hostFilter}
              onChange={(e) => setHostFilter(e.target.value)}
              className="bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-emerald-500"
            >
              <option value="all">Todos los hosts</option>
              {agents.map(agent => (
                <option key={agent.hostId} value={agent.hostId}>{agent.hostname}</option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {/* Alert Stats */}
      <div className="grid grid-cols-4 gap-4">
        <div className="bg-red-900/20 border border-red-800 rounded-lg p-4">
          <div className="text-2xl font-bold text-red-500">{alertStats.critical}</div>
          <div className="text-sm text-slate-400">Críticas</div>
        </div>
        <div className="bg-orange-900/20 border border-orange-800 rounded-lg p-4">
          <div className="text-2xl font-bold text-orange-500">{alertStats.high}</div>
          <div className="text-sm text-slate-400">Altas</div>
        </div>
        <div className="bg-yellow-900/20 border border-yellow-800 rounded-lg p-4">
          <div className="text-2xl font-bold text-yellow-500">{alertStats.medium}</div>
          <div className="text-sm text-slate-400">Medias</div>
        </div>
        <div className="bg-green-900/20 border border-green-800 rounded-lg p-4">
          <div className="text-2xl font-bold text-green-500">{alertStats.low}</div>
          <div className="text-sm text-slate-400">Bajas</div>
        </div>
      </div>

      {/* Alerts List */}
      <div className="bg-slate-900 rounded-xl border border-slate-700">
        <div className="p-4 border-b border-slate-700">
          <h3 className="text-lg font-semibold">
            Alertas ({alerts.length})
          </h3>
        </div>
        <div className="divide-y divide-slate-800 max-h-[600px] overflow-y-auto">
          {alerts.map(alert => (
            <AlertRow key={alert.id} alert={alert} onClick={() => onAlertClick(alert)} />
          ))}
          {alerts.length === 0 && (
            <div className="p-8 text-center text-slate-500">
              No se encontraron alertas
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
