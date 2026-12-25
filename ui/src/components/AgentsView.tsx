import { useState } from 'react';
import {
  Server, RefreshCw, ShieldAlert, ShieldOff, Terminal as TerminalIcon,
  ArrowUpCircle, FileCheck2, Wifi, WifiOff, AlertTriangle, Search, Flame, Wrench
} from 'lucide-react';
import type { Agent, HostGroup } from '@/lib/types';

export function AgentsView({
  agents,
  groups = [],
  serverVersion,
  onAgentClick,
  onManageAgent,
  onIsolate,
  onUnisolate,
  onForceUpdate,
  onSyncRules,
  onViewAlerts,
  actionInProgress
}: {
  agents: Agent[];
  groups?: HostGroup[];
  serverVersion?: string;
  onAgentClick: (agent: Agent) => void;
  onManageAgent: (agent: Agent) => void;
  onIsolate: (hostId: string) => void;
  onUnisolate: (hostId: string) => void;
  onForceUpdate: (hostId: string) => void;
  onSyncRules: (hostId: string) => void;
  onViewAlerts: (hostId: string) => void;
  actionInProgress: string | null;
}) {
  const [search, setSearch] = useState('');
  const [groupFilter, setGroupFilter] = useState('');

  const filtered = agents.filter(a => {
    if (groupFilter && !(a.groups || []).some(g => g.id === groupFilter)) {
      return false;
    }
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      a.hostname.toLowerCase().includes(q) ||
      a.hostId.toLowerCase().includes(q) ||
      a.ip.toLowerCase().includes(q) ||
      a.os.toLowerCase().includes(q) ||
      a.version.toLowerCase().includes(q)
    );
  });

  const onlineCount = agents.filter(a => a.status === 'online').length;
  const streamCount = agents.filter(a => a.streamConnected).length;
  const outdatedAgents = agents.filter(a => a.updateAvailable && a.streamConnected);
  const isolatedCount = agents.filter(a => a.isolated).length;

  const updateAllOutdated = async () => {
    for (const a of outdatedAgents) {
      onForceUpdate(a.hostId);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold">Agentes y Endpoints</h2>
          <p className="text-sm text-slate-400">
            Monitorización en tiempo real, versión de agente, firmas YARA y respuesta remota
            {serverVersion ? ` • Versión servidor: ${serverVersion}` : ''}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {outdatedAgents.length > 0 && (
            <button
              onClick={updateAllOutdated}
              disabled={actionInProgress !== null}
              className="px-3.5 py-2 rounded-lg text-sm font-medium bg-amber-600 hover:bg-amber-700 text-white flex items-center gap-2 disabled:opacity-50"
            >
              <ArrowUpCircle className="w-4 h-4" />
              Actualizar desactualizados ({outdatedAgents.length})
            </button>
          )}
        </div>
      </div>

      {/* Fleet KPIs */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
          <div className="text-xs text-slate-400">Total Endpoints</div>
          <div className="text-2xl font-bold mt-1">{agents.length}</div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
          <div className="text-xs text-slate-400">Online</div>
          <div className="text-2xl font-bold text-emerald-400 mt-1">{onlineCount}</div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
          <div className="text-xs text-slate-400">Streams gRPC</div>
          <div className="text-2xl font-bold text-blue-400 mt-1">{streamCount}</div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
          <div className="text-xs text-slate-400">Desactualizados</div>
          <div className={`text-2xl font-bold mt-1 ${outdatedAgents.length > 0 ? 'text-amber-400' : 'text-slate-300'}`}>
            {agents.filter(a => a.updateAvailable).length}
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
          <div className="text-xs text-slate-400">Aislados</div>
          <div className={`text-2xl font-bold mt-1 ${isolatedCount > 0 ? 'text-red-400' : 'text-slate-300'}`}>
            {isolatedCount}
          </div>
        </div>
      </div>

      {/* Search */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2 flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filtrar por hostname, ID, IP, OS o versión..."
            className="bg-transparent text-sm flex-1 focus:outline-none"
          />
        </div>
        {groups.length > 0 && (
          <select
            value={groupFilter}
            onChange={(e) => setGroupFilter(e.target.value)}
            className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="">Todos los grupos</option>
            {groups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
        {filtered.map(agent => {
          const isOnline = agent.status === 'online';
          const isStream = Boolean(agent.streamConnected);
          const isUpdating = actionInProgress === `update-${agent.hostId}`;
          const isSyncing = actionInProgress === `rules-${agent.hostId}`;
          const isIsolating = actionInProgress === `isolate-${agent.hostId}` || actionInProgress === `unisolate-${agent.hostId}`;

          return (
            <div
              key={agent.hostId}
              className={`bg-slate-900 rounded-xl border transition-colors ${
                agent.isolated
                  ? 'border-red-500/60'
                  : agent.updateAvailable
                  ? 'border-amber-500/50'
                  : 'border-slate-700 hover:border-slate-600'
              }`}
            >
              {/* Card Header */}
              <div className="p-4 border-b border-slate-800 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2.5 min-w-0">
                  <div className={`w-3 h-3 rounded-full flex-shrink-0 ${isOnline ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`} />
                  <span className="font-semibold truncate">{agent.hostname}</span>
                </div>
                <div className="flex items-center gap-1.5 flex-shrink-0">
                  {agent.isolated && (
                    <span className="text-[11px] px-2 py-0.5 rounded-full bg-red-500/20 text-red-300 border border-red-500/40 font-semibold">
                      AISLADO
                    </span>
                  )}
                  <span className={`text-[11px] px-2 py-0.5 rounded-full flex items-center gap-1 ${
                    isOnline ? 'bg-emerald-900/50 text-emerald-400' : 'bg-red-900/50 text-red-400'
                  }`}>
                    {isStream ? <Wifi className="w-3 h-3" /> : <WifiOff className="w-3 h-3" />}
                    {agent.status}
                  </span>
                </div>
              </div>

              {/* Telemetry Body */}
              <div className="p-4 space-y-2 text-sm">
                <div className="flex justify-between gap-2">
                  <span className="text-slate-400">Host ID</span>
                  <span className="font-mono text-xs truncate">{agent.hostId}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-400">Sistema / IP</span>
                  <span className="text-xs font-mono">{agent.os} {agent.arch} • {agent.ip || 'N/A'}</span>
                </div>
                <div className="flex justify-between items-center gap-2">
                  <span className="text-slate-400">Versión Agente</span>
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono text-xs font-semibold text-white">{agent.version || 'dev'}</span>
                    {agent.updateAvailable ? (
                      <span className="px-1.5 py-0.5 text-[10px] rounded bg-amber-500/20 text-amber-300 border border-amber-500/40 flex items-center gap-1">
                        <AlertTriangle className="w-2.5 h-2.5" />
                        Desactualizado
                      </span>
                    ) : (
                      <span className="px-1.5 py-0.5 text-[10px] rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                        Al día
                      </span>
                    )}
                  </div>
                </div>
                <div className="flex justify-between items-center gap-2">
                  <span className="text-slate-400">Firmas YARA</span>
                  <span className="text-xs font-mono text-slate-200 flex items-center gap-1">
                    <FileCheck2 className="w-3.5 h-3.5 text-emerald-400" />
                    {agent.signaturesCount ?? 0} reglas
                    {agent.signaturesSha256 ? ` (${agent.signaturesSha256.slice(0, 8)})` : ''}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-400">Eventos / Cuarentena</span>
                  <span className="text-xs font-mono">
                    {agent.eventsSent || '0'} ev • {agent.quarantineCount ?? 0} cuar • {agent.detectionsCount ?? 0} det
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-400">Último latido</span>
                  <span className="text-xs text-slate-300">
                    {agent.lastHeartbeat > 0 ? new Date(agent.lastHeartbeat * 1000).toLocaleString() : 'N/A'}
                  </span>
                </div>
                {agent.updateError && (
                  <div className="text-xs text-red-400 bg-red-950/40 border border-red-900/60 rounded p-2">
                    Error actualización: {agent.updateError}
                  </div>
                )}

                {/* Compact Resource Telemetry & Group Badges */}
                {(agent.memTotalMb ?? 0) > 0 && (
                  <div className="pt-2 border-t border-slate-800/80 grid grid-cols-2 gap-2.5 text-[11px]">
                    <div>
                      <div className="flex justify-between text-slate-400">
                        <span>CPU</span><span>{(agent.cpuPercent ?? 0).toFixed(0)}%</span>
                      </div>
                      <div className="h-1 bg-slate-800 rounded-full mt-0.5 overflow-hidden">
                        <div className="h-full bg-emerald-500" style={{ width: `${Math.min(100, agent.cpuPercent ?? 0)}%` }} />
                      </div>
                    </div>
                    <div>
                      <div className="flex justify-between text-slate-400">
                        <span>RAM</span><span>{(agent.memPercent ?? 0).toFixed(0)}%</span>
                      </div>
                      <div className="h-1 bg-slate-800 rounded-full mt-0.5 overflow-hidden">
                        <div className="h-full bg-blue-500" style={{ width: `${Math.min(100, agent.memPercent ?? 0)}%` }} />
                      </div>
                    </div>
                    <div>
                      <div className="flex justify-between text-slate-400">
                        <span>Disco I/O</span><span>{(agent.diskIoPercent ?? 0).toFixed(0)}%</span>
                      </div>
                      <div className="h-1 bg-slate-800 rounded-full mt-0.5 overflow-hidden">
                        <div
                          className={`h-full ${
                            (agent.diskIoPercent ?? 0) >= 85
                              ? 'bg-red-500'
                              : (agent.diskIoPercent ?? 0) >= 65
                              ? 'bg-amber-500'
                              : 'bg-cyan-500'
                          }`}
                          style={{ width: `${Math.min(100, agent.diskIoPercent ?? 0)}%` }}
                        />
                      </div>
                      <div className="text-[10px] text-slate-500 mt-0.5 truncate">
                        L {(agent.diskReadMbps ?? 0).toFixed(1)} · E {(agent.diskWriteMbps ?? 0).toFixed(1)} MB/s
                      </div>
                    </div>
                    <div>
                      <div className="flex justify-between text-slate-400">
                        <span>Espacio</span>
                        <span>{Math.round(agent.diskUsedGb ?? 0)}/{Math.round(agent.diskTotalGb ?? 0)}GB</span>
                      </div>
                      <div className="h-1 bg-slate-800 rounded-full mt-0.5 overflow-hidden">
                        <div
                          className={`h-full ${(agent.diskPercent ?? 0) >= 90 ? 'bg-red-500' : 'bg-amber-500'}`}
                          style={{ width: `${Math.min(100, agent.diskPercent ?? 0)}%` }}
                        />
                      </div>
                      <div className="text-[10px] text-slate-500 mt-0.5">
                        {(agent.diskPercent ?? 0).toFixed(0)}% ocupado
                      </div>
                    </div>
                  </div>
                )}
                {agent.groups && agent.groups.length > 0 && (
                  <div className="flex flex-wrap gap-1 pt-1">
                    {agent.groups.map(g => (
                      <span key={g.id} className="px-2 py-0.5 text-[10px] rounded-full bg-slate-800 text-slate-200 border border-slate-700 flex items-center gap-1">
                        <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: g.color || '#10b981' }} />
                        {g.name}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {/* Remote Control Actions */}
              <div className="p-3 border-t border-slate-800 grid grid-cols-2 gap-2">
                <button
                  onClick={() => onManageAgent(agent)}
                  className="col-span-2 flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-700 text-white transition-colors"
                  title="Abrir panel de gestión: Recursos, Apps, Servicios, Parches, Energía"
                >
                  <Wrench className="w-3.5 h-3.5" />
                  Gestionar Equipo (Apps / Recursos / Servicios)
                </button>
                <button
                  onClick={() => onForceUpdate(agent.hostId)}
                  disabled={!isStream || isUpdating}
                  className={`flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-lg text-xs font-medium transition-colors disabled:opacity-40 ${
                    agent.updateAvailable
                      ? 'bg-amber-600 hover:bg-amber-700 text-white'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700'
                  }`}
                  title="Forzar actualización del binario del agente"
                >
                  {isUpdating ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <ArrowUpCircle className="w-3.5 h-3.5" />}
                  Forzar Update
                </button>

                <button
                  onClick={() => onSyncRules(agent.hostId)}
                  disabled={!isStream || isSyncing}
                  className="flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors disabled:opacity-40"
                  title="Sincronizar firmas YARA en el agente"
                >
                  {isSyncing ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <FileCheck2 className="w-3.5 h-3.5" />}
                  Sync Firmas
                </button>

                {agent.isolated ? (
                  <button
                    onClick={() => onUnisolate(agent.hostId)}
                    disabled={!isStream || isIsolating}
                    className="flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-700 text-white transition-colors disabled:opacity-40"
                  >
                    <ShieldOff className="w-3.5 h-3.5" />
                    Quitar Aislamiento
                  </button>
                ) : (
                  <button
                    onClick={() => onIsolate(agent.hostId)}
                    disabled={!isStream || isIsolating}
                    className="flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-lg text-xs font-medium bg-red-900/50 hover:bg-red-800/70 text-red-200 border border-red-700/60 transition-colors disabled:opacity-40"
                  >
                    <ShieldAlert className="w-3.5 h-3.5" />
                    Aislar Host
                  </button>
                )}

                <div className="flex gap-1.5">
                  <button
                    onClick={() => onAgentClick(agent)}
                    className="flex-1 flex items-center justify-center gap-1 px-2 py-2 bg-slate-800 border border-slate-700 rounded-lg text-xs text-slate-200 hover:bg-slate-700 transition-colors"
                    title="Abrir consola remota"
                  >
                    <TerminalIcon className="w-3.5 h-3.5" />
                    Consola
                  </button>
                  <button
                    onClick={() => onViewAlerts(agent.hostId)}
                    className="px-2.5 py-2 bg-slate-800 border border-slate-700 rounded-lg text-xs text-orange-300 hover:bg-slate-700 transition-colors"
                    title="Ver alertas de este host"
                  >
                    <Flame className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </div>
          );
        })}

        {filtered.length === 0 && (
          <div className="col-span-full text-center py-12 text-slate-500">
            <Server className="w-16 h-16 mx-auto mb-4 opacity-50" />
            <p>No hay agentes que coincidan con el filtro</p>
            <p className="text-sm mt-2">Los agentes aparecerán aquí cuando se conecten</p>
          </div>
        )}
      </div>
    </div>
  );
}
