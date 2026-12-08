import {
  Server, Activity, AlertTriangle, Shield, TrendingUp,
  Flame, ChevronRight, CheckCircle2
} from 'lucide-react';
import {
  PieChart, Pie, AreaChart, Area, XAxis, YAxis, CartesianGrid,
  Tooltip, Legend, ResponsiveContainer, Cell
} from 'recharts';
import type { Agent, Alert, DashboardStats, PendingActionRequest } from '@/lib/types';
import { StatCard } from './StatCard';
import { AlertRow } from './AlertRow';

export function DashboardView({
  stats,
  agents,
  alerts,
  pieData,
  onAlertClick,
  onQuickAction,
  onViewAll
}: {
  stats: DashboardStats | null;
  agents: Agent[];
  alerts: Alert[];
  pieData: { name: string; value: number; color: string }[];
  onAlertClick: (alert: Alert) => void;
  onQuickAction: (req: PendingActionRequest) => void;
  onViewAll: () => void;
}) {
  const urgentActive = alerts.filter(
    a => (a.severity === 'critical' || a.severity === 'high') && (!a.status || a.status === 'new')
  );
  const minorActiveCount = alerts.filter(
    a => a.severity !== 'critical' && a.severity !== 'high' && (!a.status || a.status === 'new')
  ).length;
  // Prepare data for charts
  const severityDistribution = pieData;

  const alertTrendData = alerts
    .slice(0, 20)
    .reverse()
    .map((alert, index) => ({
      time: index,
      severity: alert.severity,
      score: alert.score || 50,
    }));

  return (
    <div className="space-y-6">
      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Agentes Conectados"
          value={stats?.agentsConnected || agents.length}
          icon={Server}
          color="emerald"
          subtitle={`${agents.filter(a => a.status === 'online').length} online`}
        />
        <StatCard
          title="Eventos Procesados"
          value={stats?.eventsProcessed || 0}
          icon={Activity}
          color="blue"
        />
        <StatCard
          title="Total Alertas"
          value={stats?.alertsGenerated || alerts.length}
          icon={AlertTriangle}
          color="orange"
          subtitle={`${stats?.criticalAlerts || 0} críticas`}
        />
        <StatCard
          title="Detecciones Habilitadas"
          value={stats?.detectionEngines?.engines || 3}
          icon={Shield}
          color="violet"
          subtitle={stats?.detectionEngines?.enabled ? 'Activo' : 'Inactivo'}
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Severity Distribution */}
        <div className="bg-slate-900 rounded-xl p-4 border border-slate-700">
          <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
            <AlertTriangle className="w-5 h-5 text-orange-500" />
            Distribución por Severidad
          </h3>
          <ResponsiveContainer width="100%" height={200}>
            <PieChart>
              <Pie
                data={severityDistribution}
                cx="50%"
                cy="50%"
                innerRadius={40}
                outerRadius={80}
                paddingAngle={5}
                dataKey="value"
              >
                {severityDistribution.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={entry.color} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '8px' }}
                formatter={(value: number) => [value, 'Alertas']}
              />
              <Legend />
            </PieChart>
          </ResponsiveContainer>
        </div>

        {/* Alert Timeline */}
        <div className="bg-slate-900 rounded-xl p-4 border border-slate-700 lg:col-span-2">
          <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
            <TrendingUp className="w-5 h-5 text-blue-500" />
            Tendencia de Alertas
          </h3>
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={alertTrendData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
              <XAxis dataKey="time" hide />
              <YAxis stroke="#94a3b8" />
              <Tooltip
                contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '8px' }}
              />
              <Area type="monotone" dataKey="score" stroke="#f59e0b" fill="#f59e0b" fillOpacity={0.3} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Urgent Threats Requiring Action */}
      <div className="bg-slate-900 rounded-xl border border-slate-800 overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Flame className="w-5 h-5 text-red-500" />
            <h3 className="text-lg font-semibold">Amenazas Activas que Requieren Atención</h3>
            {urgentActive.length > 0 && (
              <span className="px-2 py-0.5 text-xs font-semibold rounded-full bg-red-600 text-white">
                {urgentActive.length}
              </span>
            )}
          </div>
          <button
            onClick={onViewAll}
            className="text-sm text-emerald-400 hover:text-emerald-300 flex items-center gap-1"
          >
            Ir a triaje <ChevronRight className="w-4 h-4" />
          </button>
        </div>
        <div className="divide-y divide-slate-800">
          {urgentActive.slice(0, 6).map(alert => (
            <AlertRow
              key={alert.id}
              alert={alert}
              onClick={() => onAlertClick(alert)}
              onQuickAction={onQuickAction}
            />
          ))}
          {urgentActive.length === 0 && (
            <div className="p-8 text-center text-slate-400">
              <CheckCircle2 className="w-9 h-9 text-emerald-500 mx-auto mb-2 opacity-80" />
              <p className="font-medium text-slate-200">Sin amenazas críticas ni altas pendientes</p>
              {minorActiveCount > 0 && (
                <p className="text-xs text-slate-500 mt-1">
                  {minorActiveCount} alertas leves en segundo plano (visibles en la pestaña Alertas → Actividad Leve).
                </p>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Agents Status */}
      <div className="bg-slate-900 rounded-xl border border-slate-700">
        <div className="p-4 border-b border-slate-700">
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <Server className="w-5 h-5 text-emerald-500" />
            Estado de Agentes
          </h3>
        </div>
        <div className="p-4 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {agents.map(agent => (
            <div key={agent.hostId} className="bg-slate-800 rounded-lg p-4 border border-slate-700">
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-2">
                  <div className={`w-2 h-2 rounded-full ${agent.status === 'online' ? 'bg-emerald-500' : 'bg-red-500'}`} />
                  <span className="font-medium">{agent.hostname}</span>
                </div>
                <span className="text-xs text-slate-400">{agent.status}</span>
              </div>
              <div className="text-sm text-slate-400 space-y-1">
                <p>ID: {agent.hostId}</p>
                <p>OS: {agent.os} {agent.arch}</p>
                <p>IP: {agent.ip}</p>
                <p>Version: {agent.version}</p>
              </div>
            </div>
          ))}
          {agents.length === 0 && (
            <div className="col-span-full text-center py-8 text-slate-500">
              No hay agentes conectados
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
