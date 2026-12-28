import { useState, useEffect, useCallback, useRef } from 'react';
import {
  X, Cpu, Package, Wrench, ShieldCheck, Power, RefreshCw, Play, Square,
  RotateCw, Trash2, ArrowUpCircle, Download, AlertTriangle, CheckCircle2,
  Skull, Terminal, Database
} from 'lucide-react';
import {
  ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, CartesianGrid
} from 'recharts';
import type {
  Agent, InstalledApp, LiveQueryResult, OSUpdatesReport, PendingActionRequest,
  PostureReport, ResourceSample, ServiceInfo, SystemResources
} from '@/lib/types';
import { apiFetch } from '@/lib/api';

type TabID = 'resources' | 'apps' | 'services' | 'updates' | 'posture' | 'power';

const PRESET_QUERIES = [
  { label: 'Procesos', sql: 'SELECT pid, name, path, user FROM processes LIMIT 50' },
  { label: 'Usuarios', sql: 'SELECT username, directory FROM users' },
  { label: 'Inicio (Autorun)', sql: 'SELECT name, path, source FROM startup_items' },
  { label: 'Puertos en escucha', sql: 'SELECT protocol, address, port, pid, process_name FROM listening_ports' },
  { label: 'Conexiones red', sql: 'SELECT protocol, local_address, local_port, remote_address, remote_port, state, pid FROM network_connections LIMIT 50' },
];

export function EndpointManageModal({
  agent,
  initialTab = 'resources',
  onClose,
  onQuickAction,
  onNotify,
}: {
  agent: Agent;
  initialTab?: TabID;
  onClose: () => void;
  onQuickAction: (req: PendingActionRequest) => void;
  onNotify: (msg: string, type: 'success' | 'error' | 'warning' | 'info') => void;
}) {
  const [tab, setTab] = useState<TabID>(initialTab);
  const [loading, setLoading] = useState(false);

  // Resources
  const [resources, setResources] = useState<SystemResources | null>(null);
  const [history, setHistory] = useState<ResourceSample[]>([]);

  // Apps
  const [apps, setApps] = useState<InstalledApp[]>([]);
  const [appSearch, setAppSearch] = useState('');
  const [checkCVEs, setCheckCVEs] = useState(false);
  const [vulnsCount, setVulnsCount] = useState(0);
  const [adhocPkg, setAdhocPkg] = useState({ name: '', pkgId: '', provider: 'auto', version: '' });

  // Services
  const [services, setServices] = useState<ServiceInfo[]>([]);
  const [svcSearch, setSvcSearch] = useState('');

  // OS Updates
  const [updatesRep, setUpdatesRep] = useState<OSUpdatesReport | null>(null);
  const [applyingUpdates, setApplyingUpdates] = useState(false);
  const [applyLog, setApplyLog] = useState<{ status: 'running' | 'completed' | 'failed'; message: string } | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Posture & Live Query
  const [posture, setPosture] = useState<PostureReport | null>(null);
  const [sql, setSql] = useState(PRESET_QUERIES[0].sql);
  const [queryEngine, setQueryEngine] = useState('auto');
  const [queryResult, setQueryResult] = useState<LiveQueryResult | null>(null);

  // Power
  const [powerDelay, setPowerDelay] = useState(30);
  const [powerMsg, setPowerMsg] = useState('Mantenimiento programado por Sentinel EDR');

  const fetchResources = useCallback(async () => {
    setLoading(true);
    try {
      const r = await apiFetch(`/agents/${agent.hostId}/resources`);
      const d = await r.json().catch(() => ({}));
      if (d.resources) setResources(d.resources);
      if (Array.isArray(d.history)) setHistory(d.history);
    } finally {
      setLoading(false);
    }
  }, [agent.hostId]);

  const fetchInventory = useCallback(async (withCVEs = checkCVEs) => {
    setLoading(true);
    try {
      const r = await apiFetch(`/agents/${agent.hostId}/inventory${withCVEs ? '?check_cves=true' : ''}`);
      const d = await r.json().catch(() => ({}));
      if (r.ok && Array.isArray(d.packages)) {
        setApps(d.packages);
        setVulnsCount(Array.isArray(d.vulnerabilities) ? d.vulnerabilities.length : 0);
      } else if (d.error) {
        onNotify(d.error, 'error');
      }
    } finally {
      setLoading(false);
    }
  }, [agent.hostId, checkCVEs, onNotify]);

  const fetchServices = useCallback(async () => {
    setLoading(true);
    try {
      const r = await apiFetch(`/agents/${agent.hostId}/services`);
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.result?.services) {
        setServices(d.result.services);
      } else if (d.error) {
        onNotify(d.error, 'error');
      }
    } finally {
      setLoading(false);
    }
  }, [agent.hostId, onNotify]);

  const fetchUpdates = useCallback(async (refresh = false) => {
    setLoading(true);
    try {
      const r = await apiFetch(`/agents/${agent.hostId}/updates${refresh ? '?refresh=true' : ''}`);
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.report) {
        setUpdatesRep(d.report);
      } else if (d.error) {
        onNotify(d.error, 'error');
      }
    } finally {
      setLoading(false);
    }
  }, [agent.hostId, onNotify]);

  useEffect(() => {
    if (tab === 'resources') fetchResources();
    if (tab === 'apps' && apps.length === 0) fetchInventory(false);
    if (tab === 'services' && services.length === 0) fetchServices();
    if (tab === 'updates' && !updatesRep) fetchUpdates(false);
  }, [tab, apps.length, services.length, updatesRep, fetchResources, fetchInventory, fetchServices, fetchUpdates]);

  const runSoftwareOp = async (op: 'install' | 'update' | 'uninstall', payload: Record<string, unknown>, label: string) => {
    if (!confirm(`¿Confirmar ${op.toUpperCase()} de "${label}" en ${agent.hostname}?`)) return;
    setLoading(true);
    try {
      const r = await apiFetch(`/agents/${agent.hostId}/software/${op}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...payload, confirmed: true }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        onNotify(`Trabajo de ${op} enviado (${d.status || 'ok'})`, 'success');
      } else {
        onNotify(d.error || `Error en ${op}`, 'error');
      }
    } finally {
      setLoading(false);
    }
  };

  const controlService = async (name: string, action: 'start' | 'stop' | 'restart') => {
    if (!confirm(`¿Confirmar "${action}" en el servicio "${name}" de ${agent.hostname}?`)) return;
    setLoading(true);
    try {
      const r = await apiFetch(`/agents/${agent.hostId}/services/control`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ service_name: name, action, confirmed: true }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.status === 'completed') {
        onNotify(`Servicio ${name}: ${action} completado`, 'success');
        await fetchServices();
      } else {
        onNotify(d.message || d.error || 'Error controlando servicio', 'error');
      }
    } finally {
      setLoading(false);
    }
  };

  const applyOSUpdates = async (packages: string[] = []) => {
    const scope = packages.length > 0 ? `${packages.length} actualización(es)` : 'todas las actualizaciones pendientes';
    if (!confirm(`¿Confirmar instalación de ${scope} en ${agent.hostname}?`)) return;
    setApplyingUpdates(true);
    setApplyLog({ status: 'running', message: 'Enviando orden de actualización al endpoint...' });
    try {
      const r = await apiFetch(`/agents/${agent.hostId}/updates/apply`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packages, confirmed: true }),
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok || d.status === 'failed' || d.status === 'no_agent' || d.status === 'disabled') {
        const errMsg = d.message || d.error || 'Error aplicando parches';
        setApplyLog({ status: 'failed', message: errMsg });
        onNotify(errMsg, 'error');
        return;
      }
      if (d.status === 'completed') {
        const okMsg = d.message || 'Actualizaciones aplicadas correctamente';
        setApplyLog({ status: 'completed', message: okMsg });
        onNotify('Actualizaciones aplicadas correctamente', 'success');
        await fetchUpdates(true);
        return;
      }
      if (d.status === 'sent' && d.action_id) {
        setApplyLog({
          status: 'running',
          message: d.message || 'Instalación en curso en el endpoint. Esperando resultado...',
        });
        onNotify('Actualizaciones en curso en el endpoint...', 'info');
        const deadline = Date.now() + 15 * 60 * 1000;
        while (mountedRef.current && Date.now() < deadline) {
          await new Promise(resolve => setTimeout(resolve, 4000));
          if (!mountedRef.current) return;
          const pollRes = await apiFetch(`/agents/${agent.hostId}/updates/actions/${encodeURIComponent(d.action_id)}`);
          if (!pollRes.ok) continue;
          const pollData = await pollRes.json().catch(() => ({}));
          if (pollData.status === 'completed') {
            setApplyLog({ status: 'completed', message: pollData.message || 'Actualizaciones aplicadas correctamente' });
            onNotify('Actualizaciones aplicadas correctamente', 'success');
            await fetchUpdates(true);
            return;
          }
          if (pollData.status === 'failed' || pollData.status === 'no_agent' || pollData.status === 'disabled') {
            const errMsg = pollData.message || 'Error aplicando parches';
            setApplyLog({ status: 'failed', message: errMsg });
            onNotify(errMsg, 'error');
            return;
          }
        }
        if (mountedRef.current) {
          setApplyLog({ status: 'failed', message: 'Tiempo de espera agotado esperando confirmación del endpoint.' });
          onNotify('Tiempo de espera agotado al aplicar parches', 'warning');
        }
        return;
      }
      setApplyLog({ status: 'completed', message: d.message || 'Actualizaciones enviadas' });
      onNotify(d.message || 'Actualizaciones enviadas', 'info');
    } finally {
      if (mountedRef.current) setApplyingUpdates(false);
    }
  };

  const runPostureScan = async () => {
    setLoading(true);
    try {
      const r = await apiFetch(`/agents/${agent.hostId}/posture`, { method: 'POST' });
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.report) {
        setPosture(d.report);
      } else {
        onNotify(d.error || 'Error ejecutando escaneo CIS', 'error');
      }
    } finally {
      setLoading(false);
    }
  };

  const runLiveQuery = async () => {
    setLoading(true);
    try {
      const r = await apiFetch(`/agents/${agent.hostId}/query`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: sql, engine: queryEngine }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.result) {
        setQueryResult(d.result);
      } else {
        onNotify(d.error || 'Error ejecutando consulta', 'error');
      }
    } finally {
      setLoading(false);
    }
  };

  const runPower = async (action: 'reboot' | 'shutdown' | 'cancel') => {
    const label = action === 'reboot' ? 'REINICIAR' : action === 'shutdown' ? 'APAGAR' : 'CANCELAR apagado en';
    if (!confirm(`¿Seguro que deseas ${label} ${agent.hostname}?`)) return;
    setLoading(true);
    try {
      const r = await apiFetch(`/agents/${agent.hostId}/power`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action,
          delay_seconds: powerDelay,
          message: powerMsg,
          confirmed: true,
        }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.status === 'completed') {
        onNotify(d.message || 'Comando de energía ejecutado', 'success');
      } else {
        onNotify(d.message || d.error || 'Error ejecutando energía', 'error');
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

  const filteredApps = apps.filter(a =>
    !appSearch.trim() ||
    a.name.toLowerCase().includes(appSearch.toLowerCase()) ||
    (a.publisher || '').toLowerCase().includes(appSearch.toLowerCase())
  );

  const filteredServices = services.filter(s =>
    !svcSearch.trim() ||
    s.name.toLowerCase().includes(svcSearch.toLowerCase()) ||
    s.display_name.toLowerCase().includes(svcSearch.toLowerCase())
  );

  const tabs: { id: TabID; label: string; icon: typeof Cpu }[] = [
    { id: 'resources', label: 'Recursos', icon: Cpu },
    { id: 'apps', label: 'Apps Instaladas', icon: Package },
    { id: 'services', label: 'Servicios', icon: Wrench },
    { id: 'updates', label: 'Parches SO', icon: Download },
    { id: 'posture', label: 'Postura y Query', icon: ShieldCheck },
    { id: 'power', label: 'Energía', icon: Power },
  ];

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm flex items-center justify-center z-50 p-4">
      <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-6xl h-[88vh] flex flex-col overflow-hidden shadow-2xl">
        {/* Header */}
        <div className="p-4 border-b border-slate-800 flex items-center justify-between bg-slate-900">
          <div>
            <div className="flex items-center gap-2.5">
              <span className={`w-2.5 h-2.5 rounded-full ${agent.streamConnected ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`} />
              <h2 className="text-lg font-bold text-white">{agent.hostname}</h2>
              <span className="text-xs font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                {agent.os} {agent.arch} • {agent.ip || 'N/A'}
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5 font-mono">
              {agent.hostId} {agent.osVersion ? `• ${agent.osVersion}` : ''}
            </p>
          </div>
          <button onClick={onClose} className="p-2 hover:bg-slate-800 rounded-lg text-slate-400 hover:text-white">
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Tabs */}
        <div className="px-4 pt-2 border-b border-slate-800 flex gap-1 overflow-x-auto bg-slate-950/40">
          {tabs.map(t => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`flex items-center gap-2 px-3.5 py-2.5 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
                tab === t.id
                  ? 'border-emerald-500 text-emerald-400'
                  : 'border-transparent text-slate-400 hover:text-white'
              }`}
            >
              <t.icon className="w-4 h-4" />
              {t.label}
            </button>
          ))}
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {/* RESOURCES TAB */}
          {tab === 'resources' && (
            <div className="space-y-5">
              <div className="flex items-center justify-between">
                <h3 className="font-semibold text-white">Telemetría del Sistema en Tiempo Real</h3>
                <button
                  onClick={fetchResources}
                  disabled={loading}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 flex items-center gap-1.5"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
                  Actualizar Snapshot
                </button>
              </div>

              <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
                <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5">
                  <div className="text-xs text-slate-400">CPU ({resources?.cpu_cores ?? agent.cpuCores ?? '?'} cores)</div>
                  <div className="text-2xl font-bold text-emerald-400 mt-1">
                    {(resources?.cpu_percent ?? agent.cpuPercent ?? 0).toFixed(1)}%
                  </div>
                  <div className="text-[11px] text-slate-500 truncate mt-0.5">{resources?.cpu_model || agent.osVersion || ''}</div>
                </div>
                <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5">
                  <div className="text-xs text-slate-400">Memoria RAM</div>
                  <div className="text-2xl font-bold text-blue-400 mt-1">
                    {(resources?.mem_percent ?? agent.memPercent ?? 0).toFixed(1)}%
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    {resources?.mem_used_mb ?? agent.memUsedMb ?? 0} / {resources?.mem_total_mb ?? agent.memTotalMb ?? 0} MB
                  </div>
                </div>
                <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5">
                  <div className="text-xs text-slate-400">Disco I/O (L/E)</div>
                  <div className="text-2xl font-bold text-cyan-400 mt-1">
                    {(resources?.disk_io_percent ?? agent.diskIoPercent ?? 0).toFixed(1)}%
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    L {(resources?.disk_read_mbps ?? agent.diskReadMbps ?? 0).toFixed(1)} · E {(resources?.disk_write_mbps ?? agent.diskWriteMbps ?? 0).toFixed(1)} MB/s
                  </div>
                </div>
                <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5">
                  <div className="text-xs text-slate-400">Espacio Disco</div>
                  <div className="text-2xl font-bold text-amber-400 mt-1">
                    {(resources?.disks?.[0]?.used_percent ?? agent.diskPercent ?? 0).toFixed(1)}%
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    {Math.round(resources?.disks?.[0]?.used_gb ?? agent.diskUsedGb ?? 0)} / {Math.round(resources?.disks?.[0]?.total_gb ?? agent.diskTotalGb ?? 0)} GB
                  </div>
                </div>
                <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5">
                  <div className="text-xs text-slate-400">Procesos / Uptime</div>
                  <div className="text-2xl font-bold text-purple-400 mt-1">
                    {resources?.process_count ?? agent.procCount ?? 0}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    Uptime OS: {Math.floor((resources?.os_uptime_sec ?? agent.osUptimeSec ?? 0) / 3600)}h
                  </div>
                </div>
              </div>

              {chartData.length > 1 && (
                <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4">
                  <div className="text-xs font-medium text-slate-400 mb-3">Histórico reciente (heartbeats)</div>
                  <div className="h-48">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={chartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                        <YAxis domain={[0, 100]} stroke="#64748b" fontSize={11} />
                        <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                        <Area type="monotone" dataKey="CPU" stroke="#10b981" fill="#10b981" fillOpacity={0.18} />
                        <Area type="monotone" dataKey="RAM" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.15} />
                        <Area type="monotone" dataKey="Disco I/O" stroke="#06b6d4" fill="#06b6d4" fillOpacity={0.15} />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              )}

              {resources?.disks && resources.disks.length > 0 && (
                <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-2">
                  <div className="text-xs font-medium text-slate-400">Volúmenes y Discos</div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {resources.disks.map(d => (
                      <div key={d.mount} className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                        <div className="flex justify-between text-xs mb-1.5">
                          <span className="font-mono text-white">{d.mount} ({d.fs_type})</span>
                          <span className="text-slate-300">{d.used_gb} / {d.total_gb} GB ({d.used_percent}%)</span>
                        </div>
                        <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
                          <div
                            className={`h-full ${d.used_percent > 85 ? 'bg-red-500' : 'bg-emerald-500'}`}
                            style={{ width: `${Math.min(100, d.used_percent)}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {resources?.top_processes && resources.top_processes.length > 0 && (
                <div className="bg-slate-950/70 border border-slate-800 rounded-xl overflow-hidden">
                  <div className="p-3 border-b border-slate-800 text-xs font-medium text-slate-400">
                    Top Procesos por Memoria
                  </div>
                  <table className="w-full text-xs">
                    <thead className="bg-slate-900 text-slate-400">
                      <tr>
                        <th className="text-left p-2.5">PID</th>
                        <th className="text-left p-2.5">Proceso</th>
                        <th className="text-right p-2.5">Memoria</th>
                        <th className="text-right p-2.5">% RAM</th>
                        <th className="text-right p-2.5">Hilos</th>
                        <th className="text-right p-2.5">Acción</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {resources.top_processes.map(p => (
                        <tr key={p.pid} className="hover:bg-slate-900/60">
                          <td className="p-2.5 font-mono text-slate-300">{p.pid}</td>
                          <td className="p-2.5 font-medium text-white">{p.name}</td>
                          <td className="p-2.5 text-right font-mono">{p.memory_mb.toFixed(1)} MB</td>
                          <td className="p-2.5 text-right font-mono">{p.mem_percent.toFixed(1)}%</td>
                          <td className="p-2.5 text-right font-mono">{p.threads ?? '-'}</td>
                          <td className="p-2.5 text-right">
                            <button
                              onClick={() => onQuickAction({
                                alertId: 'test',
                                actionType: 'terminate',
                                targetId: String(p.pid),
                                targetType: 'process',
                                hostId: agent.hostId,
                                processName: p.name,
                                notAfter: resources.collected_at,
                              })}
                              className="px-2 py-1 rounded bg-red-900/40 hover:bg-red-800/70 text-red-300 inline-flex items-center gap-1"
                            >
                              <Skull className="w-3 h-3" /> Matar
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* APPS TAB */}
          {tab === 'apps' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2 flex-1 min-w-[220px]">
                  <input
                    type="text"
                    value={appSearch}
                    onChange={e => setAppSearch(e.target.value)}
                    placeholder="Filtrar aplicaciones instaladas..."
                    className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm flex-1 focus:outline-none focus:border-emerald-500"
                  />
                </div>
                <div className="flex items-center gap-3">
                  <label className="flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={checkCVEs}
                      onChange={e => {
                        setCheckCVEs(e.target.checked);
                        fetchInventory(e.target.checked);
                      }}
                    />
                    Comprobar CVEs (OSV.dev)
                  </label>
                  <button
                    onClick={() => fetchInventory(checkCVEs)}
                    disabled={loading}
                    className="px-3 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-700 text-white flex items-center gap-1.5"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
                    Refrescar ({apps.length})
                  </button>
                </div>
              </div>

              {vulnsCount > 0 && (
                <div className="bg-red-950/40 border border-red-700/60 rounded-lg p-3 text-xs text-red-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4" />
                  Se detectaron {vulnsCount} vulnerabilidad(es) CVE conocidas en el software de este equipo.
                </div>
              )}

              {/* Quick install bar */}
              <div className="bg-slate-950/60 border border-slate-800 rounded-xl p-3 flex flex-wrap items-center gap-2">
                <span className="text-xs text-slate-400 font-medium">Instalar paquete:</span>
                <input
                  type="text"
                  value={adhocPkg.pkgId}
                  onChange={e => setAdhocPkg(p => ({ ...p, pkgId: e.target.value, name: e.target.value }))}
                  placeholder={agent.os === 'windows' ? 'ID winget/choco (ej: 7zip.7zip)' : 'Paquete apt/dnf/apk (ej: htop)'}
                  className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-xs flex-1 min-w-[200px]"
                />
                <select
                  value={adhocPkg.provider}
                  onChange={e => setAdhocPkg(p => ({ ...p, provider: e.target.value }))}
                  className="bg-slate-900 border border-slate-700 rounded px-2 py-1.5 text-xs"
                >
                  <option value="auto">Auto</option>
                  <option value="winget">winget</option>
                  <option value="choco">choco</option>
                  <option value="apt">apt</option>
                  <option value="dnf">dnf</option>
                  <option value="apk">apk</option>
                  <option value="snap">snap</option>
                </select>
                <button
                  onClick={() => runSoftwareOp('install', {
                    package_name: adhocPkg.name || adhocPkg.pkgId,
                    pkg_identifier: adhocPkg.pkgId,
                    provider: adhocPkg.provider,
                  }, adhocPkg.pkgId)}
                  disabled={!adhocPkg.pkgId.trim() || loading}
                  className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-700 text-xs font-medium text-white disabled:opacity-40"
                >
                  Instalar
                </button>
              </div>

              <div className="bg-slate-950/70 border border-slate-800 rounded-xl overflow-hidden">
                <table className="w-full text-xs">
                  <thead className="bg-slate-900 text-slate-400">
                    <tr>
                      <th className="text-left p-2.5">Aplicación</th>
                      <th className="text-left p-2.5">Versión</th>
                      <th className="text-left p-2.5">Fabricante</th>
                      <th className="text-left p-2.5">Origen</th>
                      <th className="text-right p-2.5">Acciones</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {filteredApps.slice(0, 200).map((app, idx) => (
                      <tr key={`${app.name}-${app.version}-${idx}`} className="hover:bg-slate-900/60">
                        <td className="p-2.5 font-medium text-white">{app.name}</td>
                        <td className="p-2.5 font-mono text-slate-300">{app.version || '-'}</td>
                        <td className="p-2.5 text-slate-400 truncate max-w-[180px]">{app.publisher || '-'}</td>
                        <td className="p-2.5 text-slate-400">{app.source || app.ecosystem}</td>
                        <td className="p-2.5 text-right space-x-1.5 whitespace-nowrap">
                          <button
                            onClick={() => runSoftwareOp('update', {
                              package_name: app.name,
                              pkg_identifier: app.package_id || app.name,
                              provider: 'auto',
                            }, app.name)}
                            className="px-2 py-1 rounded bg-blue-900/40 hover:bg-blue-800/70 text-blue-300 inline-flex items-center gap-1"
                          >
                            <ArrowUpCircle className="w-3 h-3" /> Actualizar
                          </button>
                          <button
                            onClick={() => runSoftwareOp('uninstall', {
                              package_name: app.name,
                              pkg_identifier: app.package_id || app.name,
                              product_code: app.product_code,
                              uninstall_string: app.quiet_uninstall_string || app.uninstall_string,
                              provider: 'auto',
                            }, app.name)}
                            className="px-2 py-1 rounded bg-red-900/40 hover:bg-red-800/70 text-red-300 inline-flex items-center gap-1"
                          >
                            <Trash2 className="w-3 h-3" /> Desinstalar
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* SERVICES TAB */}
          {tab === 'services' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-3">
                <input
                  type="text"
                  value={svcSearch}
                  onChange={e => setSvcSearch(e.target.value)}
                  placeholder="Buscar servicio..."
                  className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm flex-1"
                />
                <button
                  onClick={fetchServices}
                  disabled={loading}
                  className="px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 flex items-center gap-1.5"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
                  Refrescar ({services.length})
                </button>
              </div>
              <div className="bg-slate-950/70 border border-slate-800 rounded-xl overflow-hidden">
                <table className="w-full text-xs">
                  <thead className="bg-slate-900 text-slate-400">
                    <tr>
                      <th className="text-left p-2.5">Nombre</th>
                      <th className="text-left p-2.5">Display</th>
                      <th className="text-left p-2.5">Estado</th>
                      <th className="text-left p-2.5">Inicio</th>
                      <th className="text-right p-2.5">Control</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {filteredServices.slice(0, 200).map(s => (
                      <tr key={s.name} className="hover:bg-slate-900/60">
                        <td className="p-2.5 font-mono text-white">{s.name}</td>
                        <td className="p-2.5 text-slate-300">{s.display_name}</td>
                        <td className="p-2.5">
                          <span className={`px-2 py-0.5 rounded-full text-[11px] ${
                            s.status === 'running' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-800 text-slate-400'
                          }`}>
                            {s.status}
                          </span>
                        </td>
                        <td className="p-2.5 text-slate-400">{s.start_type}</td>
                        <td className="p-2.5 text-right space-x-1 whitespace-nowrap">
                          {s.status !== 'running' && (
                            <button
                              onClick={() => controlService(s.name, 'start')}
                              className="px-2 py-1 rounded bg-emerald-900/40 hover:bg-emerald-800/70 text-emerald-300 inline-flex items-center gap-1"
                            >
                              <Play className="w-3 h-3" /> Iniciar
                            </button>
                          )}
                          {s.status === 'running' && (
                            <>
                              <button
                                onClick={() => controlService(s.name, 'restart')}
                                className="px-2 py-1 rounded bg-blue-900/40 hover:bg-blue-800/70 text-blue-300 inline-flex items-center gap-1"
                              >
                                <RotateCw className="w-3 h-3" /> Reiniciar
                              </button>
                              <button
                                onClick={() => controlService(s.name, 'stop')}
                                className="px-2 py-1 rounded bg-red-900/40 hover:bg-red-800/70 text-red-300 inline-flex items-center gap-1"
                              >
                                <Square className="w-3 h-3" /> Parar
                              </button>
                            </>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* UPDATES TAB */}
          {tab === 'updates' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="font-semibold text-white">Parches y Actualizaciones del Sistema Operativo</h3>
                  <p className="text-xs text-slate-400">
                    Gestor: {updatesRep?.manager || agent.os} • Pendientes: {updatesRep?.count ?? 0}
                    {updatesRep?.reboot_required ? ' • Reinicio requerido' : ''}
                  </p>
                </div>
                <div className="flex gap-2">
                  <button
                    onClick={() => fetchUpdates(true)}
                    disabled={loading || applyingUpdates}
                    className="px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 disabled:opacity-50 border border-slate-700 flex items-center gap-1.5"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
                    Buscar Parches
                  </button>
                  {(updatesRep?.count ?? 0) > 0 && (
                    <button
                      onClick={() => applyOSUpdates([])}
                      disabled={loading || applyingUpdates}
                      className="px-3 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white flex items-center gap-1.5"
                    >
                      <Download className={`w-3.5 h-3.5 ${applyingUpdates ? 'animate-bounce' : ''}`} />
                      {applyingUpdates ? 'Aplicando...' : `Aplicar Todos (${updatesRep?.count})`}
                    </button>
                  )}
                </div>
              </div>

              {applyLog && (
                <div
                  className={`border rounded-lg p-3 text-xs space-y-1.5 ${
                    applyLog.status === 'completed'
                      ? 'bg-emerald-950/30 border-emerald-800 text-emerald-200'
                      : applyLog.status === 'failed'
                        ? 'bg-red-950/40 border-red-800 text-red-200'
                        : 'bg-blue-950/30 border-blue-800 text-blue-200'
                  }`}
                >
                  <div className="font-semibold flex items-center gap-1.5">
                    {applyLog.status === 'completed' && <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />}
                    {applyLog.status === 'failed' && <AlertTriangle className="w-3.5 h-3.5 text-red-400" />}
                    {applyLog.status === 'running' && <RefreshCw className="w-3.5 h-3.5 text-blue-400 animate-spin" />}
                    {applyLog.status === 'completed'
                      ? 'Actualización completada'
                      : applyLog.status === 'failed'
                        ? 'Error al aplicar actualizaciones'
                        : 'Aplicando actualizaciones...'}
                  </div>
                  <pre className="whitespace-pre-wrap break-words font-mono text-[11px] max-h-48 overflow-y-auto opacity-90">
                    {applyLog.message}
                  </pre>
                </div>
              )}

              {updatesRep?.error && (
                <div className="bg-red-950/40 border border-red-800 rounded-lg p-3 text-xs text-red-300">{updatesRep.error}</div>
              )}

              <div className="bg-slate-950/70 border border-slate-800 rounded-xl overflow-hidden">
                <table className="w-full text-xs">
                  <thead className="bg-slate-900 text-slate-400">
                    <tr>
                      <th className="text-left p-2.5">ID / Paquete</th>
                      <th className="text-left p-2.5">Título</th>
                      <th className="text-left p-2.5">Versión</th>
                      <th className="text-left p-2.5">Categoría</th>
                      <th className="text-right p-2.5">Acción</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {(updatesRep?.updates || []).map(u => (
                      <tr key={u.id} className="hover:bg-slate-900/60">
                        <td className="p-2.5 font-mono text-amber-300">{u.id}</td>
                        <td className="p-2.5 text-white">{u.title}</td>
                        <td className="p-2.5 font-mono text-slate-400">{u.available_version || '-'}</td>
                        <td className="p-2.5 text-slate-400">{u.category || u.severity || '-'}</td>
                        <td className="p-2.5 text-right">
                          <button
                            onClick={() => applyOSUpdates([u.id])}
                            disabled={loading || applyingUpdates}
                            className="px-2 py-1 rounded bg-emerald-900/40 hover:bg-emerald-800/70 disabled:opacity-50 text-emerald-300"
                          >
                            Instalar
                          </button>
                        </td>
                      </tr>
                    ))}
                    {(updatesRep?.updates?.length ?? 0) === 0 && (
                      <tr>
                        <td colSpan={5} className="p-6 text-center text-slate-500">
                          {updatesRep ? 'No hay actualizaciones pendientes' : 'Pulsa "Buscar Parches" para analizar el equipo'}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* POSTURE & LIVE QUERY TAB */}
          {tab === 'posture' && (
            <div className="space-y-6">
              <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <div>
                    <h4 className="font-semibold text-white flex items-center gap-2">
                      <ShieldCheck className="w-4 h-4 text-emerald-400" />
                      Postura de Seguridad (CIS / Hardening)
                    </h4>
                    <p className="text-xs text-slate-400">Evalúa firewall, cifrado de disco, UAC/SSH y políticas del endpoint</p>
                  </div>
                  <button
                    onClick={runPostureScan}
                    disabled={loading}
                    className="px-3 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-700 text-white"
                  >
                    Ejecutar Escaneo CIS
                  </button>
                </div>
                {posture && (
                  <div className="space-y-3">
                    <div className="flex items-center gap-4 text-sm">
                      <span className="text-2xl font-bold text-emerald-400">{posture.score}/100</span>
                      <span className="text-emerald-400">{posture.passed} pass</span>
                      <span className="text-red-400">{posture.failed} fail</span>
                      <span className="text-amber-400">{posture.warned} warn</span>
                    </div>
                    <div className="space-y-1.5 max-h-56 overflow-y-auto">
                      {posture.checks.map(c => (
                        <div key={c.id} className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 flex items-start justify-between gap-3 text-xs">
                          <div>
                            <div className="font-medium text-white">{c.title}</div>
                            <div className="text-slate-400">Actual: {c.current} • Esperado: {c.expected}</div>
                            {c.remediation && c.status !== 'pass' && (
                              <div className="text-amber-300 mt-1">{c.remediation}</div>
                            )}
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
              </div>

              <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <h4 className="font-semibold text-white flex items-center gap-2">
                    <Database className="w-4 h-4 text-blue-400" />
                    Live Query SQL (Solo lectura)
                  </h4>
                  <select
                    value={queryEngine}
                    onChange={e => setQueryEngine(e.target.value)}
                    className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs"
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
                      className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-slate-300"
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
                    className="flex-1 bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 font-mono text-xs text-emerald-300"
                  />
                  <button
                    onClick={runLiveQuery}
                    disabled={loading}
                    className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-xs font-medium text-white flex items-center gap-1.5"
                  >
                    <Terminal className="w-3.5 h-3.5" /> Ejecutar
                  </button>
                </div>
                {queryResult && (
                  <div className="overflow-x-auto max-h-60 border border-slate-800 rounded-lg">
                    <table className="w-full text-xs">
                      <thead className="bg-slate-900 text-slate-400">
                        <tr>
                          {queryResult.columns.map(col => (
                            <th key={col} className="text-left p-2 font-mono">{col}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {queryResult.rows.map((row, i) => (
                          <tr key={i} className="hover:bg-slate-900/50">
                            {queryResult.columns.map(col => (
                              <td key={col} className="p-2 font-mono text-slate-300 whitespace-nowrap">
                                {String(row[col] ?? '')}
                              </td>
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

          {/* POWER TAB */}
          {tab === 'power' && (
            <div className="max-w-xl space-y-4">
              <div className="bg-amber-950/30 border border-amber-800/60 rounded-xl p-4 text-xs text-amber-200 flex items-start gap-2.5">
                <AlertTriangle className="w-5 h-5 text-amber-400 flex-shrink-0" />
                <div>
                  Las acciones de energía se programan con un retardo configurable (5–3600 s) y muestran un aviso al usuario del endpoint antes de ejecutarse.
                </div>
              </div>
              <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-4">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Retardo (segundos)</label>
                  <input
                    type="number"
                    min={5}
                    max={3600}
                    value={powerDelay}
                    onChange={e => setPowerDelay(Number(e.target.value))}
                    className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm w-40"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Mensaje de aviso al usuario</label>
                  <input
                    type="text"
                    value={powerMsg}
                    onChange={e => setPowerMsg(e.target.value)}
                    className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm w-full"
                  />
                </div>
                <div className="flex flex-wrap gap-3 pt-2">
                  <button
                    onClick={() => runPower('reboot')}
                    disabled={loading}
                    className="px-4 py-2.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-sm font-medium flex items-center gap-2"
                  >
                    <RotateCw className="w-4 h-4" /> Reiniciar Equipo
                  </button>
                  <button
                    onClick={() => runPower('shutdown')}
                    disabled={loading}
                    className="px-4 py-2.5 rounded-lg bg-red-600 hover:bg-red-700 text-white text-sm font-medium flex items-center gap-2"
                  >
                    <Power className="w-4 h-4" /> Apagar Equipo
                  </button>
                  <button
                    onClick={() => runPower('cancel')}
                    disabled={loading}
                    className="px-4 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-sm font-medium flex items-center gap-2"
                  >
                    <CheckCircle2 className="w-4 h-4 text-emerald-400" /> Cancelar Programado
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
