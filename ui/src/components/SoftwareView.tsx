import { useState, useEffect, useCallback, useRef } from 'react';
import {
  Package, RefreshCw, Upload, Rocket, ShieldAlert, ShieldCheck, ListChecks, Search,
  Trash2, ArrowUpCircle, Plus, CheckCircle2, XCircle, Clock, Play, ChevronDown, ChevronRight, Ban
} from 'lucide-react';
import type {
  Agent, AggregatedApp, DeploymentJob, HostGroup, PolicyViolation,
  SoftwarePackage, SoftwarePolicy
} from '@/lib/types';
import { apiFetch } from '@/lib/api';

type SubTab = 'inventory' | 'catalog' | 'jobs' | 'policies';

const QUICK_TEMPLATES: Array<{ name: string; os: string; provider: string; package_id: string }> = [
  { name: 'Google Chrome', os: 'windows', provider: 'winget', package_id: 'Google.Chrome' },
  { name: 'Mozilla Firefox', os: 'windows', provider: 'winget', package_id: 'Mozilla.Firefox' },
  { name: '7-Zip', os: 'windows', provider: 'winget', package_id: '7zip.7zip' },
  { name: 'VLC Media Player', os: 'windows', provider: 'winget', package_id: 'VideoLAN.VLC' },
  { name: 'Git', os: 'windows', provider: 'winget', package_id: 'Git.Git' },
  { name: 'Notepad++', os: 'windows', provider: 'winget', package_id: 'Notepad++.Notepad++' },
  { name: 'htop (Linux)', os: 'linux', provider: 'apt', package_id: 'htop' },
  { name: 'curl (Linux)', os: 'linux', provider: 'apt', package_id: 'curl' },
];

export function SoftwareView({
  agents,
  groups,
  onNotify,
}: {
  agents: Agent[];
  groups: HostGroup[];
  onNotify: (msg: string, type: 'success' | 'error' | 'warning' | 'info') => void;
}) {
  const [subTab, setSubTab] = useState<SubTab>('inventory');
  const [loading, setLoading] = useState(false);

  // Inventory
  const [apps, setApps] = useState<AggregatedApp[]>([]);
  const [search, setSearch] = useState('');
  const [hostFilter, setHostFilter] = useState('');
  const [groupFilter, setGroupFilter] = useState('');
  const [expandedApp, setExpandedApp] = useState<string | null>(null);
  const [blockedInventoryApps, setBlockedInventoryApps] = useState<Record<string, boolean>>({});

  const blockInventoryApp = async (app: AggregatedApp) => {
    if (!confirm(`¿Bloquear el uso de "${app.name}" en toda la flota y terminar sus procesos en ejecución?`)) return;
    setLoading(true);
    try {
      const r = await apiFetch('/appcontrol/block-app', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          app_name: app.name,
          host_id: app.hosts[0]?.host_id || '',
          kill_running: true,
        }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        setBlockedInventoryApps(prev => ({ ...prev, [app.name]: true }));
        onNotify(`Uso bloqueado para "${app.name}" (${d.added_rules ?? 0} regla(s) añadidas, sincronizado con ${d.synced_hosts ?? 0} equipo(s))`, 'success');
      } else {
        onNotify(d.error || `Error bloqueando "${app.name}"`, 'error');
      }
    } finally {
      setLoading(false);
    }
  };

  // Catalog
  const [packages, setPackages] = useState<SoftwarePackage[]>([]);
  const [newPkg, setNewPkg] = useState({ name: '', version: '', os: 'windows', provider: 'winget', package_id: '', silent_args: '' });
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [uploadMeta, setUploadMeta] = useState({ name: '', version: '', os: 'windows', silent_args: '' });
  const uploadInputRef = useRef<HTMLInputElement>(null);

  // Deploy modal
  const [deployModal, setDeployModal] = useState<{
    open: boolean;
    operation: 'install' | 'update' | 'uninstall';
    packageId?: string;
    packageName: string;
    provider: string;
    pkgIdentifier: string;
    version: string;
    selectedGroups: string[];
    selectedHosts: string[];
  }>({
    open: false,
    operation: 'install',
    packageName: '',
    provider: 'winget',
    pkgIdentifier: '',
    version: '',
    selectedGroups: [],
    selectedHosts: [],
  });

  // Jobs
  const [jobs, setJobs] = useState<DeploymentJob[]>([]);
  const [expandedJob, setExpandedJob] = useState<string | null>(null);

  // Policies
  const [policies, setPolicies] = useState<SoftwarePolicy[]>([]);
  const [violations, setViolations] = useState<PolicyViolation[]>([]);
  const [newPolicy, setNewPolicy] = useState({
    name: '',
    type: 'prohibited' as 'prohibited' | 'min_version',
    match_pattern: '',
    min_version: '',
    severity: 'high',
    group_ids: [] as string[],
  });

  const loadInventory = useCallback(async () => {
    const params = new URLSearchParams();
    if (search.trim()) params.set('q', search.trim());
    if (hostFilter) params.set('host_id', hostFilter);
    if (groupFilter) params.set('group_id', groupFilter);
    const r = await apiFetch(`/fleet/inventory?${params.toString()}`);
    if (r.ok) {
      const d = await r.json();
      setApps(d.apps || []);
    }
  }, [search, hostFilter, groupFilter]);

  const loadCatalog = useCallback(async () => {
    const r = await apiFetch('/fleet/packages');
    if (r.ok) {
      const d = await r.json();
      setPackages(d.packages || []);
    }
  }, []);

  const loadJobs = useCallback(async () => {
    const r = await apiFetch('/fleet/jobs');
    if (r.ok) {
      const d = await r.json();
      setJobs(d.jobs || []);
    }
  }, []);

  const loadPoliciesAndCompliance = useCallback(async () => {
    const [pr, cr] = await Promise.all([
      apiFetch('/fleet/policies'),
      apiFetch('/fleet/compliance'),
    ]);
    if (pr.ok) {
      const d = await pr.json();
      setPolicies(d.policies || []);
    }
    if (cr.ok) {
      const d = await cr.json();
      setViolations(d.violations || []);
    }
  }, []);

  useEffect(() => {
    loadInventory();
    loadCatalog();
    loadJobs();
    loadPoliciesAndCompliance();
  }, [loadInventory, loadCatalog, loadJobs, loadPoliciesAndCompliance]);

  const refreshFleetInventory = async () => {
    setLoading(true);
    try {
      const body: Record<string, unknown> = {};
      if (groupFilter) body.group_ids = [groupFilter];
      if (hostFilter) body.host_ids = [hostFilter];
      const r = await apiFetch('/fleet/inventory/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        onNotify(`Inventario actualizado en ${d.count ?? 0} equipo(s)`, 'success');
        await Promise.all([loadInventory(), loadPoliciesAndCompliance()]);
      } else {
        onNotify(d.error || 'Error refrescando inventario', 'error');
      }
    } finally {
      setLoading(false);
    }
  };

  const addNativePackage = async (pkg: typeof newPkg) => {
    setLoading(true);
    try {
      const r = await apiFetch('/fleet/packages', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(pkg),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        onNotify(`Paquete "${pkg.name}" añadido al catálogo`, 'success');
        setNewPkg({ name: '', version: '', os: 'windows', provider: 'winget', package_id: '', silent_args: '' });
        await loadCatalog();
      } else {
        onNotify(d.error || 'Error añadiendo paquete', 'error');
      }
    } finally {
      setLoading(false);
    }
  };

  const uploadCustomInstaller = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!uploadFile) {
      onNotify('Selecciona un archivo .msi, .exe, .deb o .rpm antes de subir', 'warning');
      return;
    }
    setUploading(true);
    try {
      const fd = new FormData();
      fd.append('file', uploadFile);
      if (uploadMeta.name) fd.append('name', uploadMeta.name);
      if (uploadMeta.version) fd.append('version', uploadMeta.version);
      fd.append('os', uploadMeta.os);
      if (uploadMeta.silent_args) fd.append('silent_args', uploadMeta.silent_args);

      const r = await apiFetch('/fleet/packages/upload', { method: 'POST', body: fd });
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        const msg = d.appcontrol_preauthorized
          ? `Instalador subido y preautorizado en Control de Apps (SHA-256: ${String(d.package?.sha256 || '').slice(0, 12)})`
          : `Instalador subido (SHA-256: ${String(d.package?.sha256 || '').slice(0, 12)})`;
        onNotify(msg, 'success');
        setUploadFile(null);
        if (uploadInputRef.current) uploadInputRef.current.value = '';
        setUploadMeta({ name: '', version: '', os: 'windows', silent_args: '' });
        await loadCatalog();
      } else {
        onNotify(d.error || 'Error subiendo instalador', 'error');
      }
    } finally {
      setUploading(false);
    }
  };

  const deletePackage = async (id: string) => {
    if (!confirm('¿Eliminar este paquete del catálogo?')) return;
    const r = await apiFetch(`/fleet/packages/${id}`, { method: 'DELETE' });
    if (r.ok) {
      onNotify('Paquete eliminado', 'success');
      await loadCatalog();
    }
  };

  const submitDeployJob = async () => {
    if (deployModal.selectedGroups.length === 0 && deployModal.selectedHosts.length === 0) {
      onNotify('Selecciona al menos un grupo o un equipo', 'warning');
      return;
    }
    setLoading(true);
    try {
      const r = await apiFetch('/fleet/jobs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          operation: deployModal.operation,
          package_id: deployModal.packageId,
          package_name: deployModal.packageName,
          provider: deployModal.provider,
          pkg_identifier: deployModal.pkgIdentifier,
          version: deployModal.version,
          group_ids: deployModal.selectedGroups,
          host_ids: deployModal.selectedHosts,
          confirmed: true,
        }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        const msg = d.appcontrol_preauthorized
          ? `Despliegue "${deployModal.packageName}" creado y preautorizado en Control de Apps (${d.status})`
          : `Despliegue "${deployModal.packageName}" creado (${d.status})`;
        onNotify(msg, 'success');
        setDeployModal(m => ({ ...m, open: false }));
        setSubTab('jobs');
        await loadJobs();
      } else {
        onNotify(d.error || 'Error creando trabajo', 'error');
      }
    } finally {
      setLoading(false);
    }
  };

  const retryJob = async (jobId: string) => {
    const r = await apiFetch(`/fleet/jobs/${jobId}/retry`, { method: 'POST' });
    if (r.ok) {
      onNotify('Reintento enviado a los equipos pendientes/fallidos', 'info');
      await loadJobs();
    }
  };

  const createPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    const r = await apiFetch('/fleet/policies', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...newPolicy, enabled: true }),
    });
    const d = await r.json().catch(() => ({}));
    if (r.ok) {
      onNotify(`Política "${newPolicy.name}" creada`, 'success');
      setNewPolicy({ name: '', type: 'prohibited', match_pattern: '', min_version: '', severity: 'high', group_ids: [] });
      await loadPoliciesAndCompliance();
    } else {
      onNotify(d.error || 'Error creando política', 'error');
    }
  };

  const remediateAll = async (policyId = '') => {
    if (!confirm('¿Confirmar remediación automática (desinstalar/actualizar) en todos los equipos afectados?')) return;
    setLoading(true);
    try {
      const r = await apiFetch('/fleet/compliance/remediate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ policy_id: policyId, confirmed: true }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        onNotify(`Se lanzaron ${d.count ?? 0} trabajo(s) de remediación`, 'success');
        setSubTab('jobs');
        await loadJobs();
      } else {
        onNotify(d.error || 'Error remediando incumplimientos', 'error');
      }
    } finally {
      setLoading(false);
    }
  };

  const singleHostOp = async (hostId: string, op: 'update' | 'uninstall', app: { name: string; package_id?: string; product_code?: string; uninstall_string?: string; quiet_uninstall_string?: string }) => {
    if (!confirm(`¿Confirmar ${op === 'uninstall' ? 'DESINSTALACIÓN' : 'ACTUALIZACIÓN'} de "${app.name}" en ${hostId}?`)) return;
    const r = await apiFetch(`/agents/${hostId}/software/${op}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        package_name: app.name,
        pkg_identifier: app.package_id || app.name,
        product_code: app.product_code,
        uninstall_string: app.quiet_uninstall_string || app.uninstall_string,
        provider: 'auto',
        confirmed: true,
      }),
    });
    if (r.ok) {
      onNotify(`Orden de ${op} enviada a ${hostId}`, 'success');
      await loadJobs();
    } else {
      const d = await r.json().catch(() => ({}));
      onNotify(d.error || 'Error enviando orden', 'error');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold">Gestión de Aplicaciones</h2>
          <p className="text-sm text-slate-400">
            Inventario global, despliegue remoto de software, actualizaciones y control de apps no autorizadas
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={refreshFleetInventory}
            disabled={loading}
            className="px-3.5 py-2 rounded-lg text-sm font-medium bg-emerald-600 hover:bg-emerald-700 text-white flex items-center gap-2 disabled:opacity-50"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            Refrescar Flota
          </button>
        </div>
      </div>

      {/* Sub-navigation */}
      <div className="flex gap-2 border-b border-slate-800 pb-2 overflow-x-auto">
        {[
          { id: 'inventory', label: `Inventario (${apps.length})`, icon: Package },
          { id: 'catalog', label: `Catálogo y Despliegues (${packages.length})`, icon: Rocket },
          { id: 'jobs', label: `Trabajos (${jobs.length})`, icon: ListChecks },
          { id: 'policies', label: `Políticas y Cumplimiento (${violations.length})`, icon: ShieldAlert },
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

      {/* INVENTORY */}
      {subTab === 'inventory' && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 flex flex-wrap gap-3 items-center">
            <div className="flex items-center gap-2 flex-1 min-w-[220px]">
              <Search className="w-4 h-4 text-slate-400" />
              <input
                type="text"
                value={search}
                onChange={e => setSearch(e.target.value)}
                placeholder="Buscar app o fabricante..."
                className="bg-transparent text-sm flex-1 focus:outline-none"
              />
            </div>
            <select
              value={groupFilter}
              onChange={e => setGroupFilter(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs"
            >
              <option value="">Todos los grupos</option>
              {groups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
            </select>
            <select
              value={hostFilter}
              onChange={e => setHostFilter(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs"
            >
              <option value="">Todos los equipos</option>
              {agents.map(a => <option key={a.hostId} value={a.hostId}>{a.hostname}</option>)}
            </select>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <table className="w-full text-sm">
              <thead className="bg-slate-950/70 text-slate-400 text-xs">
                <tr>
                  <th className="text-left p-3">Aplicación</th>
                  <th className="text-left p-3">Ecosistema</th>
                  <th className="text-left p-3">Versiones</th>
                  <th className="text-right p-3">Equipos</th>
                  <th className="text-right p-3">Acciones</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {apps.slice(0, 150).map(app => {
                  const key = `${app.name}|${app.ecosystem}`;
                  const isOpen = expandedApp === key;
                  return (
                    <>
                      <tr key={key} className="hover:bg-slate-800/40">
                        <td className="p-3">
                          <button
                            onClick={() => setExpandedApp(isOpen ? null : key)}
                            className="flex items-center gap-2 font-medium text-white text-left"
                          >
                            {isOpen ? <ChevronDown className="w-4 h-4 text-slate-400" /> : <ChevronRight className="w-4 h-4 text-slate-400" />}
                            <div>
                              <div>{app.name}</div>
                              {app.publisher && <div className="text-xs text-slate-500">{app.publisher}</div>}
                            </div>
                          </button>
                        </td>
                        <td className="p-3 text-xs text-slate-300">{app.ecosystem}</td>
                        <td className="p-3 text-xs font-mono text-slate-300">{app.versions.join(', ') || '-'}</td>
                        <td className="p-3 text-right font-semibold text-emerald-400">{app.host_count}</td>
                        <td className="p-3 text-right space-x-1.5 whitespace-nowrap">
                          {blockedInventoryApps[app.name] ? (
                            <span className="px-2.5 py-1 rounded bg-red-500/15 text-red-300 border border-red-500/40 text-xs inline-flex items-center gap-1">
                              <Ban className="w-3 h-3" /> Bloqueada
                            </span>
                          ) : (
                            <button
                              onClick={() => blockInventoryApp(app)}
                              disabled={loading}
                              className="px-2.5 py-1 rounded bg-amber-900/40 hover:bg-amber-800/70 text-amber-300 text-xs inline-flex items-center gap-1 disabled:opacity-50"
                            >
                              <Ban className="w-3 h-3" /> Bloquear uso
                            </button>
                          )}
                          <button
                            onClick={() => setDeployModal({
                              open: true,
                              operation: 'update',
                              packageName: app.name,
                              provider: 'auto',
                              pkgIdentifier: app.hosts[0]?.package_id || app.name,
                              version: '',
                              selectedGroups: [],
                              selectedHosts: app.hosts.map(h => h.host_id),
                            })}
                            className="px-2.5 py-1 rounded bg-blue-900/40 hover:bg-blue-800/70 text-blue-300 text-xs"
                          >
                            Actualizar todos
                          </button>
                          <button
                            onClick={() => setDeployModal({
                              open: true,
                              operation: 'uninstall',
                              packageName: app.name,
                              provider: 'auto',
                              pkgIdentifier: app.hosts[0]?.package_id || app.name,
                              version: '',
                              selectedGroups: [],
                              selectedHosts: app.hosts.map(h => h.host_id),
                            })}
                            className="px-2.5 py-1 rounded bg-red-900/40 hover:bg-red-800/70 text-red-300 text-xs"
                          >
                            Desinstalar todos
                          </button>
                        </td>
                      </tr>
                      {isOpen && (
                        <tr key={`${key}-hosts`} className="bg-slate-950/60">
                          <td colSpan={5} className="p-3">
                            <div className="space-y-1.5 pl-6">
                              {app.hosts.map(h => (
                                <div key={`${h.host_id}-${h.version}`} className="flex items-center justify-between text-xs bg-slate-900 border border-slate-800 rounded-lg px-3 py-2">
                                  <div>
                                    <span className="font-semibold text-white">{h.hostname}</span>
                                    <span className="text-slate-400 ml-2 font-mono">v{h.version || '-'} ({h.os})</span>
                                  </div>
                                  <div className="flex gap-2">
                                    <button
                                      onClick={() => singleHostOp(h.host_id, 'update', { name: app.name, ...h })}
                                      className="px-2 py-1 rounded bg-blue-900/40 text-blue-300 hover:bg-blue-800/70 inline-flex items-center gap-1"
                                    >
                                      <ArrowUpCircle className="w-3 h-3" /> Actualizar
                                    </button>
                                    <button
                                      onClick={() => singleHostOp(h.host_id, 'uninstall', { name: app.name, ...h })}
                                      className="px-2 py-1 rounded bg-red-900/40 text-red-300 hover:bg-red-800/70 inline-flex items-center gap-1"
                                    >
                                      <Trash2 className="w-3 h-3" /> Desinstalar
                                    </button>
                                  </div>
                                </div>
                              ))}
                            </div>
                          </td>
                        </tr>
                      )}
                    </>
                  );
                })}
                {apps.length === 0 && (
                  <tr>
                    <td colSpan={5} className="p-8 text-center text-slate-500">
                      No hay aplicaciones en caché. Pulsa &quot;Refrescar Flota&quot; para recolectar el inventario de los equipos conectados.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* CATALOG */}
      {subTab === 'catalog' && (
        <div className="space-y-6">
          <div className="bg-emerald-950/30 border border-emerald-800/60 rounded-xl px-4 py-3 flex items-start gap-3">
            <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
            <div className="text-xs text-emerald-100/90 leading-relaxed">
              <span className="font-semibold text-emerald-300">Preautorización automática en Control de Apps:</span>{' '}
              Todo instalador subido al catálogo (SHA-256) y cualquier paquete desplegado desde aquí se autoriza automáticamente
              en las políticas de Control de Aplicaciones antes del despliegue, y los ejecutables recién instalados se legitimizan
              al finalizar para evitar bloqueos.
            </div>
          </div>

          {/* Quick templates */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="text-sm font-semibold text-white">Plantillas rápidas (1 clic al catálogo)</div>
            <div className="flex flex-wrap gap-2">
              {QUICK_TEMPLATES.map(tpl => (
                <button
                  key={tpl.package_id}
                  onClick={() => addNativePackage({ ...tpl, version: '', silent_args: '' })}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 flex items-center gap-1.5"
                >
                  <Plus className="w-3.5 h-3.5 text-emerald-400" />
                  {tpl.name} ({tpl.provider})
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            {/* Native package form */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
              <h3 className="font-semibold text-white">Añadir Paquete Nativo (winget / choco / apt / dnf / apk / snap)</h3>
              <div className="grid grid-cols-2 gap-2.5 text-xs">
                <input
                  placeholder="Nombre visible (ej: Google Chrome)"
                  value={newPkg.name}
                  onChange={e => setNewPkg(p => ({ ...p, name: e.target.value }))}
                  className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 col-span-2"
                />
                <input
                  placeholder="Package ID (ej: Google.Chrome)"
                  value={newPkg.package_id}
                  onChange={e => setNewPkg(p => ({ ...p, package_id: e.target.value }))}
                  className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
                />
                <input
                  placeholder="Versión (opcional)"
                  value={newPkg.version}
                  onChange={e => setNewPkg(p => ({ ...p, version: e.target.value }))}
                  className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
                />
                <select
                  value={newPkg.os}
                  onChange={e => setNewPkg(p => ({ ...p, os: e.target.value }))}
                  className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
                >
                  <option value="windows">Windows</option>
                  <option value="linux">Linux</option>
                </select>
                <select
                  value={newPkg.provider}
                  onChange={e => setNewPkg(p => ({ ...p, provider: e.target.value }))}
                  className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
                >
                  <option value="winget">winget</option>
                  <option value="choco">choco</option>
                  <option value="apt">apt</option>
                  <option value="dnf">dnf</option>
                  <option value="apk">apk</option>
                  <option value="snap">snap</option>
                </select>
              </div>
              <button
                onClick={() => addNativePackage(newPkg)}
                disabled={!newPkg.name || !newPkg.package_id || loading}
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-medium disabled:opacity-40"
              >
                Guardar en Catálogo
              </button>
            </div>

            {/* Custom installer upload */}
            <form onSubmit={uploadCustomInstaller} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
              <h3 className="font-semibold text-white flex items-center gap-2">
                <Upload className="w-4 h-4 text-blue-400" />
                Subir Instalador Propio (.msi, .exe, .deb, .rpm)
              </h3>
              <div className="grid grid-cols-2 gap-2.5 text-xs">
                <input
                  placeholder="Nombre (opcional, usa nombre de archivo)"
                  value={uploadMeta.name}
                  onChange={e => setUploadMeta(m => ({ ...m, name: e.target.value }))}
                  className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
                />
                <input
                  placeholder="Versión (ej: 2.4.0)"
                  value={uploadMeta.version}
                  onChange={e => setUploadMeta(m => ({ ...m, version: e.target.value }))}
                  className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
                />
                <input
                  placeholder="Flags silenciosos (ej: /S o /qn)"
                  value={uploadMeta.silent_args}
                  onChange={e => setUploadMeta(m => ({ ...m, silent_args: e.target.value }))}
                  className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
                />
                <select
                  value={uploadMeta.os}
                  onChange={e => setUploadMeta(m => ({ ...m, os: e.target.value }))}
                  className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
                >
                  <option value="windows">Windows</option>
                  <option value="linux">Linux</option>
                </select>
                <div className="col-span-2 bg-slate-950 border border-dashed border-slate-700 rounded-lg px-3 py-2.5 flex flex-wrap items-center gap-2">
                  <input
                    ref={uploadInputRef}
                    type="file"
                    accept=".msi,.exe,.deb,.rpm"
                    onChange={e => setUploadFile(e.target.files?.[0] || null)}
                    className="text-slate-300 file:mr-3 file:py-1 file:px-3 file:rounded-md file:border-0 file:text-xs file:font-medium file:bg-slate-800 file:text-slate-100 hover:file:bg-slate-700 file:cursor-pointer"
                  />
                  {uploadFile && (
                    <span className="text-[11px] text-emerald-400 font-mono truncate">
                      {uploadFile.name} ({(uploadFile.size / (1024 * 1024)).toFixed(2)} MB)
                    </span>
                  )}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="submit"
                  disabled={!uploadFile || uploading}
                  title={!uploadFile ? 'Selecciona primero un archivo .msi, .exe, .deb o .rpm' : undefined}
                  className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  {uploading ? 'Subiendo y calculando SHA-256...' : 'Subir y Calcular SHA-256'}
                </button>
                {!uploadFile && !uploading && (
                  <span className="text-xs text-slate-400">
                    Selecciona un archivo .msi, .exe, .deb o .rpm para habilitar la subida.
                  </span>
                )}
              </div>
            </form>
          </div>

          {/* Catalog table */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <table className="w-full text-sm">
              <thead className="bg-slate-950/70 text-slate-400 text-xs">
                <tr>
                  <th className="text-left p-3">Paquete</th>
                  <th className="text-left p-3">SO / Proveedor</th>
                  <th className="text-left p-3">ID / Archivo</th>
                  <th className="text-left p-3">SHA-256</th>
                  <th className="text-right p-3">Desplegar</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {packages.map(pkg => (
                  <tr key={pkg.id} className="hover:bg-slate-800/40">
                    <td className="p-3">
                      <div className="font-medium text-white">{pkg.name}</div>
                      {pkg.version && <div className="text-xs text-slate-400 font-mono">v{pkg.version}</div>}
                    </td>
                    <td className="p-3 text-xs">{pkg.os} • {pkg.provider}</td>
                    <td className="p-3 text-xs font-mono text-slate-300">{pkg.package_id || pkg.file_name || '-'}</td>
                    <td className="p-3 text-xs font-mono text-slate-400">
                      {pkg.sha256 ? (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span>{pkg.sha256.slice(0, 12)}...</span>
                          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-950/70 border border-emerald-700/60 text-emerald-300 font-sans text-[10px] font-medium">
                            <ShieldCheck className="w-3 h-3" />
                            Preautorizado
                          </span>
                        </div>
                      ) : '-'}
                    </td>
                    <td className="p-3 text-right space-x-1.5 whitespace-nowrap">
                      <button
                        onClick={() => setDeployModal({
                          open: true,
                          operation: 'install',
                          packageId: pkg.id,
                          packageName: pkg.name,
                          provider: pkg.provider,
                          pkgIdentifier: pkg.package_id || pkg.name,
                          version: pkg.version || '',
                          selectedGroups: [],
                          selectedHosts: [],
                        })}
                        className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white text-xs inline-flex items-center gap-1"
                      >
                        <Play className="w-3 h-3" /> Instalar
                      </button>
                      <button
                        onClick={() => setDeployModal({
                          open: true,
                          operation: 'update',
                          packageId: pkg.id,
                          packageName: pkg.name,
                          provider: pkg.provider,
                          pkgIdentifier: pkg.package_id || pkg.name,
                          version: pkg.version || '',
                          selectedGroups: [],
                          selectedHosts: [],
                        })}
                        className="px-2.5 py-1 rounded bg-blue-600 hover:bg-blue-700 text-white text-xs"
                      >
                        Actualizar
                      </button>
                      <button
                        onClick={() => deletePackage(pkg.id)}
                        className="p-1.5 rounded bg-slate-800 hover:bg-red-900/50 text-slate-400 hover:text-red-300"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
                {packages.length === 0 && (
                  <tr>
                    <td colSpan={5} className="p-8 text-center text-slate-500">
                      El catálogo está vacío. Añade una plantilla o sube un instalador.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* JOBS */}
      {subTab === 'jobs' && (
        <div className="space-y-3">
          {jobs.map(job => {
            const targetList = Object.values(job.targets || {});
            const completed = targetList.filter(t => t.status === 'completed').length;
            const failed = targetList.filter(t => t.status === 'failed').length;
            const pct = targetList.length > 0 ? Math.round((completed / targetList.length) * 100) : 0;
            const isOpen = expandedJob === job.id;
            return (
              <div key={job.id} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <button
                    onClick={() => setExpandedJob(isOpen ? null : job.id)}
                    className="flex items-center gap-2 text-left"
                  >
                    {isOpen ? <ChevronDown className="w-4 h-4 text-slate-400" /> : <ChevronRight className="w-4 h-4 text-slate-400" />}
                    <div>
                      <div className="font-semibold text-white">
                        {job.operation.toUpperCase()} • {job.package_name} {job.version ? `v${job.version}` : ''}
                      </div>
                      <div className="text-xs text-slate-400">
                        {new Date(job.created_at * 1000).toLocaleString()} • {completed}/{targetList.length} completados ({failed} fallidos)
                      </div>
                    </div>
                  </button>
                  <div className="flex items-center gap-2">
                    <span className={`px-2.5 py-0.5 rounded-full text-xs font-medium ${
                      job.status === 'completed' ? 'bg-emerald-500/20 text-emerald-300' :
                      job.status === 'failed' ? 'bg-red-500/20 text-red-300' :
                      'bg-amber-500/20 text-amber-300'
                    }`}>
                      {job.status}
                    </span>
                    {(failed > 0 || targetList.some(t => t.status === 'queued')) && (
                      <button
                        onClick={() => retryJob(job.id)}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs"
                      >
                        Reintentar
                      </button>
                    )}
                  </div>
                </div>
                <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
                  <div className="h-full bg-emerald-500 transition-all" style={{ width: `${pct}%` }} />
                </div>
                {isOpen && (
                  <div className="space-y-1.5 pt-2">
                    {targetList.map(t => (
                      <div key={t.host_id} className="bg-slate-950/70 border border-slate-800 rounded-lg p-2.5 text-xs flex items-start justify-between gap-3">
                        <div className="space-y-1 min-w-0">
                          <div className="font-mono text-white">{t.host_id}</div>
                          {t.output && <pre className="text-slate-400 whitespace-pre-wrap break-all font-mono text-[11px]">{t.output}</pre>}
                        </div>
                        <span className={`px-2 py-0.5 rounded text-[11px] flex items-center gap-1 flex-shrink-0 ${
                          t.status === 'completed' ? 'bg-emerald-500/20 text-emerald-300' :
                          t.status === 'failed' ? 'bg-red-500/20 text-red-300' :
                          'bg-slate-800 text-slate-300'
                        }`}>
                          {t.status === 'completed' ? <CheckCircle2 className="w-3 h-3" /> :
                           t.status === 'failed' ? <XCircle className="w-3 h-3" /> : <Clock className="w-3 h-3" />}
                          {t.status}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
          {jobs.length === 0 && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-slate-500">
              No hay trabajos de despliegue registrados todavía.
            </div>
          )}
        </div>
      )}

      {/* POLICIES & COMPLIANCE */}
      {subTab === 'policies' && (
        <div className="space-y-6">
          <form onSubmit={createPolicy} className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="font-semibold text-white">Nueva Política de Software</h3>
            <div className="grid grid-cols-1 md:grid-cols-5 gap-2.5 text-xs">
              <input
                required
                placeholder="Nombre (ej: Prohibir AnyDesk)"
                value={newPolicy.name}
                onChange={e => setNewPolicy(p => ({ ...p, name: e.target.value }))}
                className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
              />
              <select
                value={newPolicy.type}
                onChange={e => setNewPolicy(p => ({ ...p, type: e.target.value as 'prohibited' | 'min_version' }))}
                className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
              >
                <option value="prohibited">App Prohibida</option>
                <option value="min_version">Versión Mínima</option>
              </select>
              <input
                required
                placeholder="Patrón nombre (ej: anydesk o *torrent*)"
                value={newPolicy.match_pattern}
                onChange={e => setNewPolicy(p => ({ ...p, match_pattern: e.target.value }))}
                className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
              />
              {newPolicy.type === 'min_version' ? (
                <input
                  required
                  placeholder="Versión mínima (ej: 125.0.0)"
                  value={newPolicy.min_version}
                  onChange={e => setNewPolicy(p => ({ ...p, min_version: e.target.value }))}
                  className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
                />
              ) : (
                <select
                  value={newPolicy.severity}
                  onChange={e => setNewPolicy(p => ({ ...p, severity: e.target.value }))}
                  className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2"
                >
                  <option value="high">Severidad: Alta</option>
                  <option value="critical">Severidad: Crítica</option>
                  <option value="medium">Severidad: Media</option>
                </select>
              )}
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-medium"
              >
                Crear Política
              </button>
            </div>
          </form>

          {/* Active policies */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {policies.map(pol => (
              <div key={pol.id} className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 flex items-center justify-between gap-3">
                <div>
                  <div className="font-medium text-white text-sm">{pol.name}</div>
                  <div className="text-xs text-slate-400">
                    {pol.type === 'prohibited' ? 'Prohibida' : `Mín. v${pol.min_version}`} • Patrón: <span className="font-mono text-amber-300">{pol.match_pattern}</span>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={async () => {
                      await apiFetch(`/fleet/policies/${pol.id}`, { method: 'DELETE' });
                      await loadPoliciesAndCompliance();
                    }}
                    className="p-1.5 rounded bg-slate-800 hover:bg-red-900/50 text-slate-400 hover:text-red-300"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>

          {/* Violations */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-3.5 border-b border-slate-800 flex items-center justify-between">
              <div className="font-semibold text-white text-sm">
                Incumplimientos Detectados ({violations.length})
              </div>
              {violations.length > 0 && (
                <button
                  onClick={() => remediateAll()}
                  className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-700 text-white text-xs font-medium"
                >
                  Remediar Todos ({violations.length})
                </button>
              )}
            </div>
            <table className="w-full text-xs">
              <thead className="bg-slate-950/70 text-slate-400">
                <tr>
                  <th className="text-left p-2.5">Equipo</th>
                  <th className="text-left p-2.5">Política</th>
                  <th className="text-left p-2.5">Aplicación</th>
                  <th className="text-left p-2.5">Versión</th>
                  <th className="text-right p-2.5">Acción</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {violations.map((v, i) => (
                  <tr key={`${v.policy_id}-${v.host_id}-${i}`} className="hover:bg-slate-800/40">
                    <td className="p-2.5 font-medium text-white">{v.hostname}</td>
                    <td className="p-2.5 text-amber-300">{v.policy_name}</td>
                    <td className="p-2.5 text-slate-200">{v.package.name}</td>
                    <td className="p-2.5 font-mono text-slate-400">{v.package.version}</td>
                    <td className="p-2.5 text-right">
                      <button
                        onClick={() => singleHostOp(v.host_id, v.policy_type === 'min_version' ? 'update' : 'uninstall', v.package)}
                        className="px-2.5 py-1 rounded bg-red-600 hover:bg-red-700 text-white"
                      >
                        {v.policy_type === 'min_version' ? 'Actualizar' : 'Desinstalar'}
                      </button>
                    </td>
                  </tr>
                ))}
                {violations.length === 0 && (
                  <tr>
                    <td colSpan={5} className="p-6 text-center text-slate-500">
                      Sin incumplimientos detectados.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* DEPLOY MODAL */}
      {deployModal.open && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center z-50 p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-lg p-5 space-y-4">
            <h3 className="text-lg font-bold text-white">
              {deployModal.operation.toUpperCase()}: {deployModal.packageName}
            </h3>
            <div className="space-y-3 text-xs">
              <div>
                <div className="text-slate-400 mb-1.5 font-medium">Grupos objetivo:</div>
                <div className="flex flex-wrap gap-2">
                  {groups.map(g => {
                    const checked = deployModal.selectedGroups.includes(g.id);
                    return (
                      <label key={g.id} className={`px-2.5 py-1.5 rounded-lg border cursor-pointer flex items-center gap-1.5 ${
                        checked ? 'bg-emerald-600/20 border-emerald-500 text-emerald-300' : 'bg-slate-950 border-slate-800 text-slate-300'
                      }`}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => setDeployModal(m => ({
                            ...m,
                            selectedGroups: checked ? m.selectedGroups.filter(x => x !== g.id) : [...m.selectedGroups, g.id],
                          }))}
                        />
                        {g.name} ({g.host_ids.length})
                      </label>
                    );
                  })}
                  {groups.length === 0 && <span className="text-slate-500">No hay grupos creados</span>}
                </div>
              </div>
              <div>
                <div className="text-slate-400 mb-1.5 font-medium">Equipos individuales:</div>
                <div className="max-h-44 overflow-y-auto space-y-1 bg-slate-950 border border-slate-800 rounded-lg p-2">
                  {agents.map(a => {
                    const checked = deployModal.selectedHosts.includes(a.hostId);
                    return (
                      <label key={a.hostId} className="flex items-center justify-between px-2 py-1 hover:bg-slate-900 rounded cursor-pointer">
                        <span className="flex items-center gap-2">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => setDeployModal(m => ({
                              ...m,
                              selectedHosts: checked ? m.selectedHosts.filter(x => x !== a.hostId) : [...m.selectedHosts, a.hostId],
                            }))}
                          />
                          <span className="text-white">{a.hostname}</span>
                          <span className="text-slate-500 font-mono">({a.os})</span>
                        </span>
                        <span className={a.streamConnected ? 'text-emerald-400' : 'text-slate-500'}>
                          {a.streamConnected ? 'online' : 'offline (encolará)'}
                        </span>
                      </label>
                    );
                  })}
                </div>
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setDeployModal(m => ({ ...m, open: false }))}
                className="px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800"
              >
                Cancelar
              </button>
              <button
                onClick={submitDeployJob}
                disabled={loading}
                className="px-4 py-2 rounded-lg text-sm font-medium bg-emerald-600 hover:bg-emerald-700 text-white"
              >
                Confirmar y Desplegar
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
