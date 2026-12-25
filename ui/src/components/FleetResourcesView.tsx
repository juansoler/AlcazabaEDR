import { useState, useEffect, useCallback } from 'react';
import {
  Cpu, FolderKanban, ShieldCheck, RefreshCw, Plus, Trash2, Terminal, Database, Wrench
} from 'lucide-react';
import {
  ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, CartesianGrid
} from 'recharts';
import type { Agent, HostGroup, LiveQueryResult, PostureReport, ResourceSample } from '@/lib/types';
import { apiFetch } from '@/lib/api';

type SubTab = 'resources' | 'groups' | 'hunting';

const PRESET_QUERIES = [
  { label: 'Procesos', sql: 'SELECT pid, name, path, user FROM processes LIMIT 50' },
  { label: 'Usuarios', sql: 'SELECT username, directory FROM users' },
  { label: 'Inicio (Autorun)', sql: 'SELECT name, path, source FROM startup_items' },
  { label: 'Puertos en escucha', sql: 'SELECT protocol, address, port, pid, process_name FROM listening_ports' },
  { label: 'Conexiones red', sql: 'SELECT protocol, local_address, local_port, remote_address, remote_port, state, pid FROM network_connections LIMIT 50' },
];

function metricBarColor(pct: number) {
  if (pct >= 85) return 'bg-red-500';
  if (pct >= 65) return 'bg-amber-500';
  return 'bg-emerald-500';
}

export function FleetResourcesView({
  agents,
  groups,
  onGroupsChanged,
  onManageAgent,
  onGoToApps,
  onNotify,
}: {
  agents: Agent[];
  groups: HostGroup[];
  onGroupsChanged: () => void;
  onManageAgent: (agent: Agent) => void;
  onGoToApps: () => void;
  onNotify: (msg: string, type: 'success' | 'error' | 'warning' | 'info') => void;
}) {
  const [subTab, setSubTab] = useState<SubTab>('resources');
  const [selectedHostId, setSelectedHostId] = useState<string>(agents[0]?.hostId || '');
  const [history, setHistory] = useState<ResourceSample[]>([]);

  // Groups
  const [newGroup, setNewGroup] = useState({ name: '', description: '', color: '#10b981', host_ids: [] as string[] });

  // Posture & Live Query
  const [posture, setPosture] = useState<PostureReport | null>(null);
  const [sql, setSql] = useState(PRESET_QUERIES[0].sql);
  const [engine, setEngine] = useState('auto');
  const [queryResult, setQueryResult] = useState<LiveQueryResult | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!selectedHostId && agents.length > 0) {
      setSelectedHostId(agents[0].hostId);
    }
  }, [agents, selectedHostId]);

  const loadHostHistory = useCallback(async (hostId: string) => {
    if (!hostId) return;
    const r = await apiFetch(`/agents/${hostId}/resources`);
    if (r.ok) {
      const d = await r.json();
      if (Array.isArray(d.history)) setHistory(d.history);
    }
  }, []);

  useEffect(() => {
    if (subTab === 'resources' && selectedHostId) {
      loadHostHistory(selectedHostId);
    }
  }, [subTab, selectedHostId, loadHostHistory]);

  const onlineAgents = agents.filter(a => (a.memTotalMb ?? 0) > 0 || a.status === 'online');
  const avgCpu = onlineAgents.length > 0
    ? onlineAgents.reduce((s, a) => s + (a.cpuPercent ?? 0), 0) / onlineAgents.length
    : 0;
  const avgMem = onlineAgents.length > 0
    ? onlineAgents.reduce((s, a) => s + (a.memPercent ?? 0), 0) / onlineAgents.length
    : 0;
  const avgDisk = onlineAgents.length > 0
    ? onlineAgents.reduce((s, a) => s + (a.diskPercent ?? 0), 0) / onlineAgents.length
    : 0;
  const avgDiskIo = onlineAgents.length > 0
    ? onlineAgents.reduce((s, a) => s + (a.diskIoPercent ?? 0), 0) / onlineAgents.length
    : 0;
  const overloadedCount = agents.filter(a =>
    (a.cpuPercent ?? 0) > 85 || (a.memPercent ?? 0) > 85 || (a.diskIoPercent ?? 0) > 85
  ).length;

  const createGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    const r = await apiFetch('/fleet/groups', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(newGroup),
    });
    const d = await r.json().catch(() => ({}));
    if (r.ok) {
      onNotify(`Grupo "${newGroup.name}" creado`, 'success');
      setNewGroup({ name: '', description: '', color: '#10b981', host_ids: [] });
      onGroupsChanged();
    } else {
      onNotify(d.error || 'Error creando grupo', 'error');
    }
  };

  const deleteGroup = async (id: string) => {
    if (!confirm('¿Eliminar este grupo de equipos?')) return;
    const r = await apiFetch(`/fleet/groups/${id}`, { method: 'DELETE' });
    if (r.ok) {
      onNotify('Grupo eliminado', 'success');
      onGroupsChanged();
    }
  };

  const toggleHostInGroup = async (group: HostGroup, hostId: string) => {
    const exists = group.host_ids.includes(hostId);
    const r = exists
      ? await apiFetch(`/fleet/groups/${group.id}/hosts/${hostId}`, { method: 'DELETE' })
      : await apiFetch(`/fleet/groups/${group.id}/hosts`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ host_ids: [hostId] }),
        });
    if (r.ok) {
      onGroupsChanged();
    }
  };

  const refreshGroupInventory = async (groupId: string) => {
    setLoading(true);
    try {
      const r = await apiFetch('/fleet/inventory/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ group_ids: [groupId] }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        onNotify(`Inventario recolectado en ${d.count ?? 0} equipo(s) del grupo`, 'success');
      }
    } finally {
      setLoading(false);
    }
  };

  const runPostureScan = async () => {
    if (!selectedHostId) return;
    setLoading(true);
    try {
      const r = await apiFetch(`/agents/${selectedHostId}/posture`, { method: 'POST' });
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.report) {
        setPosture(d.report);
      } else {
        onNotify(d.error || 'Error en escaneo CIS', 'error');
      }
    } finally {
      setLoading(false);
    }
  };

  const runLiveQuery = async () => {
    if (!selectedHostId) return;
    setLoading(true);
    try {
      const r = await apiFetch(`/agents/${selectedHostId}/query`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: sql, engine }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.result) {
        setQueryResult(d.result);
      } else {
        onNotify(d.error || 'Error ejecutando query', 'error');
      }
    } finally {
      setLoading(false);
    }
  };

  const chartData = history.map(s => ({
    time: new Date(s.timestamp * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
    CPU: s.cpu_percent,
    RAM: s.mem_percent,
    'Disco I/O': s.disk_io_percent ?? 0,
  }));

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold">Grupos y Recursos del Sistema</h2>
        <p className="text-sm text-slate-400">
          Monitorización de CPU, RAM y Disco en la flota, agrupación de equipos, postura CIS y Live Query
        </p>
      </div>

      {/* Sub-navigation */}
      <div className="flex gap-2 border-b border-slate-800 pb-2 overflow-x-auto">
        {[
          { id: 'resources', label: 'Recursos de Flota', icon: Cpu },
          { id: 'groups', label: `Grupos de Equipos (${groups.length})`, icon: FolderKanban },
          { id: 'hunting', label: 'Postura CIS y Live Query', icon: ShieldCheck },
        ].map(t => (
          <button
            key={t.id}
            onClick={() => setSubTab(t.id as SubTab)}
            className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
              subTab === t.id
                ? 'bg-emerald-600 text-white'
                : 'bg-slate-900 text-slate-400 hover:text-white border border-slate-800'
            }`}
          >
            <t.icon className="w-4 h-4" />
            {t.label}
          </button>
        ))}
      </div>

      {/* RESOURCES TAB */}
      {subTab === 'resources' && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-400">CPU Media Flota</div>
              <div className="text-2xl font-bold text-emerald-400 mt-1">{avgCpu.toFixed(1)}%</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-400">RAM Media Flota</div>
              <div className="text-2xl font-bold text-blue-400 mt-1">{avgMem.toFixed(1)}%</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-400">Disco I/O Medio</div>
              <div className="text-2xl font-bold text-cyan-400 mt-1">{avgDiskIo.toFixed(1)}%</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-400">Espacio Medio</div>
              <div className="text-2xl font-bold text-amber-400 mt-1">{avgDisk.toFixed(1)}%</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-400">Equipos Sobrecargados (&gt;85%)</div>
              <div className={`text-2xl font-bold mt-1 ${overloadedCount > 0 ? 'text-red-400' : 'text-slate-300'}`}>
                {overloadedCount}
              </div>
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <table className="w-full text-sm">
              <thead className="bg-slate-950/70 text-slate-400 text-xs">
                <tr>
                  <th className="text-left p-3">Equipo</th>
                  <th className="text-left p-3">CPU</th>
                  <th className="text-left p-3">Memoria RAM</th>
                  <th className="text-left p-3">Disco I/O (L/E)</th>
                  <th className="text-left p-3">Espacio</th>
                  <th className="text-right p-3">Procesos</th>
                  <th className="text-right p-3">Acciones</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {agents.map(a => {
                  const cpu = a.cpuPercent ?? 0;
                  const mem = a.memPercent ?? 0;
                  const diskIo = a.diskIoPercent ?? 0;
                  const diskRead = a.diskReadMbps ?? 0;
                  const diskWrite = a.diskWriteMbps ?? 0;
                  const disk = a.diskPercent ?? 0;
                  return (
                    <tr
                      key={a.hostId}
                      onClick={() => setSelectedHostId(a.hostId)}
                      className={`cursor-pointer hover:bg-slate-800/40 ${selectedHostId === a.hostId ? 'bg-slate-800/60' : ''}`}
                    >
                      <td className="p-3">
                        <div className="font-medium text-white">{a.hostname}</div>
                        <div className="text-xs text-slate-400 font-mono">{a.os} • {a.ip || 'N/A'}</div>
                      </td>
                      <td className="p-3 w-36">
                        <div className="flex justify-between text-xs mb-1">
                          <span>{cpu.toFixed(1)}%</span>
                          <span className="text-slate-500">{a.cpuCores ?? '?'}c</span>
                        </div>
                        <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                          <div className={`h-full ${metricBarColor(cpu)}`} style={{ width: `${Math.min(100, cpu)}%` }} />
                        </div>
                      </td>
                      <td className="p-3 w-40">
                        <div className="flex justify-between text-xs mb-1">
                          <span>{mem.toFixed(1)}%</span>
                          <span className="text-slate-500">{a.memUsedMb ?? 0}/{a.memTotalMb ?? 0}MB</span>
                        </div>
                        <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                          <div className={`h-full ${metricBarColor(mem)}`} style={{ width: `${Math.min(100, mem)}%` }} />
                        </div>
                      </td>
                      <td className="p-3 w-44">
                        <div className="flex justify-between text-xs mb-1">
                          <span>{diskIo.toFixed(1)}%</span>
                          <span className="text-slate-500">L {diskRead.toFixed(1)} / E {diskWrite.toFixed(1)} MB/s</span>
                        </div>
                        <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                          <div
                            className={`h-full ${diskIo >= 85 ? 'bg-red-500' : diskIo >= 65 ? 'bg-amber-500' : 'bg-cyan-500'}`}
                            style={{ width: `${Math.min(100, diskIo)}%` }}
                          />
                        </div>
                      </td>
                      <td className="p-3 w-40">
                        <div className="flex justify-between text-xs mb-1">
                          <span>{disk.toFixed(1)}%</span>
                          <span className="text-slate-500">{Math.round(a.diskUsedGb ?? 0)}/{Math.round(a.diskTotalGb ?? 0)}GB</span>
                        </div>
                        <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                          <div className={`h-full ${metricBarColor(disk)}`} style={{ width: `${Math.min(100, disk)}%` }} />
                        </div>
                      </td>
                      <td className="p-3 text-right font-mono text-xs">{a.procCount ?? 0}</td>
                      <td className="p-3 text-right">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            onManageAgent(a);
                          }}
                          className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white text-xs inline-flex items-center gap-1"
                        >
                          <Wrench className="w-3 h-3" /> Gestionar
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {chartData.length > 1 && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="flex items-center justify-between mb-3">
                <span className="text-xs font-medium text-slate-300">
                  Histórico de {agents.find(a => a.hostId === selectedHostId)?.hostname || selectedHostId}
                </span>
                <button
                  onClick={() => loadHostHistory(selectedHostId)}
                  className="text-xs text-slate-400 hover:text-white flex items-center gap-1"
                >
                  <RefreshCw className="w-3 h-3" /> Actualizar
                </button>
              </div>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                    <YAxis domain={[0, 100]} stroke="#64748b" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                    <Area type="monotone" dataKey="CPU" stroke="#10b981" fill="#10b981" fillOpacity={0.2} />
                    <Area type="monotone" dataKey="RAM" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.15} />
                    <Area type="monotone" dataKey="Disco I/O" stroke="#06b6d4" fill="#06b6d4" fillOpacity={0.15} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}
        </div>
      )}

      {/* GROUPS TAB */}
      {subTab === 'groups' && (
        <div className="space-y-5">
          <form onSubmit={createGroup} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="font-semibold text-white">Crear Grupo de Equipos</h3>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
              <input
                required
                placeholder="Nombre (ej: Finanzas, Servidores Linux)"
                value={newGroup.name}
                onChange={e => setNewGroup(g => ({ ...g, name: e.target.value }))}
                className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
              />
              <input
                placeholder="Descripción (opcional)"
                value={newGroup.description}
                onChange={e => setNewGroup(g => ({ ...g, description: e.target.value }))}
                className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
              />
              <div className="flex items-center gap-2">
                <span className="text-slate-400">Color:</span>
                <input
                  type="color"
                  value={newGroup.color}
                  onChange={e => setNewGroup(g => ({ ...g, color: e.target.value }))}
                  className="bg-transparent h-8 w-12 cursor-pointer"
                />
              </div>
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-medium flex items-center justify-center gap-1.5"
              >
                <Plus className="w-4 h-4" /> Crear Grupo
              </button>
            </div>
          </form>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {groups.map(grp => (
              <div key={grp.id} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span className="w-3.5 h-3.5 rounded-full" style={{ backgroundColor: grp.color || '#10b981' }} />
                    <div>
                      <div className="font-semibold text-white">{grp.name}</div>
                      {grp.description && <div className="text-xs text-slate-400">{grp.description}</div>}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      onClick={() => refreshGroupInventory(grp.id)}
                      disabled={loading}
                      className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
                    >
                      Escanear Apps
                    </button>
                    <button
                      onClick={onGoToApps}
                      className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-xs text-white"
                    >
                      Desplegar App
                    </button>
                    <button
                      onClick={() => deleteGroup(grp.id)}
                      className="p-1.5 rounded bg-slate-800 hover:bg-red-900/50 text-slate-400 hover:text-red-300"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>

                <div className="text-xs text-slate-400">Miembros ({grp.host_ids.length}):</div>
                <div className="max-h-40 overflow-y-auto grid grid-cols-1 sm:grid-cols-2 gap-1.5 bg-slate-950/60 border border-slate-800 rounded-lg p-2">
                  {agents.map(a => {
                    const checked = grp.host_ids.includes(a.hostId);
                    return (
                      <label key={a.hostId} className="flex items-center gap-2 text-xs px-2 py-1 rounded hover:bg-slate-900 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleHostInGroup(grp, a.hostId)}
                        />
                        <span className="text-white truncate">{a.hostname}</span>
                      </label>
                    );
                  })}
                </div>
              </div>
            ))}
            {groups.length === 0 && (
              <div className="col-span-full bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-slate-500">
                No hay grupos creados todavía. Crea uno para desplegar actualizaciones o aplicar políticas por departamento.
              </div>
            )}
          </div>
        </div>
      )}

      {/* POSTURE & LIVE QUERY TAB */}
      {subTab === 'hunting' && (
        <div className="space-y-5">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 flex items-center gap-3">
            <span className="text-xs text-slate-400">Endpoint objetivo:</span>
            <select
              value={selectedHostId}
              onChange={e => setSelectedHostId(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm"
            >
              {agents.map(a => <option key={a.hostId} value={a.hostId}>{a.hostname} ({a.os})</option>)}
            </select>
            <button
              onClick={runPostureScan}
              disabled={!selectedHostId || loading}
              className="ml-auto px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-medium"
            >
              Ejecutar Escaneo CIS
            </button>
          </div>

          {posture && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
              <div className="flex items-center gap-4">
                <div className="text-2xl font-bold text-emerald-400">{posture.score}/100</div>
                <div className="text-xs text-slate-400">
                  {posture.passed} aprobados • {posture.failed} fallidos • {posture.warned} advertencias
                </div>
              </div>
              <div className="space-y-1.5 max-h-64 overflow-y-auto">
                {posture.checks.map(c => (
                  <div key={c.id} className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800 flex items-start justify-between gap-3 text-xs">
                    <div>
                      <div className="font-medium text-white">{c.title}</div>
                      <div className="text-slate-400">Actual: {c.current} • Esperado: {c.expected}</div>
                      {c.remediation && c.status !== 'pass' && <div className="text-amber-300 mt-1">{c.remediation}</div>}
                    </div>
                    <span className={`px-2 py-0.5 rounded uppercase font-semibold ${
                      c.status === 'pass' ? 'bg-emerald-500/20 text-emerald-300' :
                      c.status === 'fail' ? 'bg-red-500/20 text-red-300' : 'bg-amber-500/20 text-amber-300'
                    }`}>{c.status}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-white flex items-center gap-2">
                <Database className="w-4 h-4 text-blue-400" />
                Live Query SQL
              </h3>
              <select
                value={engine}
                onChange={e => setEngine(e.target.value)}
                className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1 text-xs"
              >
                <option value="auto">Motor: Auto</option>
                <option value="native">Motor: Nativo</option>
                <option value="osquery">Motor: Osquery</option>
              </select>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {PRESET_QUERIES.map(q => (
                <button
                  key={q.label}
                  onClick={() => setSql(q.sql)}
                  className="px-2.5 py-1 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs text-slate-300"
                >
                  {q.label}
                </button>
              ))}
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                value={sql}
                onChange={e => setSql(e.target.value)}
                className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 font-mono text-xs text-emerald-300"
              />
              <button
                onClick={runLiveQuery}
                disabled={!selectedHostId || loading}
                className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium flex items-center gap-1.5"
              >
                <Terminal className="w-3.5 h-3.5" /> Ejecutar
              </button>
            </div>
            {queryResult && (
              <div className="overflow-x-auto max-h-72 border border-slate-800 rounded-lg">
                <table className="w-full text-xs">
                  <thead className="bg-slate-950 text-slate-400">
                    <tr>
                      {queryResult.columns.map(col => <th key={col} className="text-left p-2 font-mono">{col}</th>)}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {queryResult.rows.map((row, idx) => (
                      <tr key={idx} className="hover:bg-slate-800/40">
                        {queryResult.columns.map(col => (
                          <td key={col} className="p-2 font-mono text-slate-300 whitespace-nowrap">{String(row[col] ?? '')}</td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
