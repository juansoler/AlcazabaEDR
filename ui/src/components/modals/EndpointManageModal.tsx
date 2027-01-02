import { useState, useEffect, useCallback, useRef } from 'react';
import {
  X, Cpu, Package, Wrench, ShieldCheck, Power, RefreshCw, Play, Square,
  RotateCw, Trash2, ArrowUpCircle, Download, AlertTriangle, CheckCircle2,
  Skull, Terminal, Database, Ban
} from 'lucide-react';
import {
  ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, CartesianGrid
} from 'recharts';
import type {
  Agent, AutoShieldResult, InstalledApp, LiveQueryResult, OSUpdatesReport,
  PackageVulnerability, PendingActionRequest, PostureReport, ResourceSample,
  ServiceInfo, SystemResources, VirtualPatchRule
} from '@/lib/types';
import { apiFetch, autoShieldHostCVEs, fetchVPatchRules } from '@/lib/api';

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
  const [vulns, setVulns] = useState<PackageVulnerability[]>([]);
  const [inventoryError, setInventoryError] = useState<string | null>(null);
  const [onlyVulnerable, setOnlyVulnerable] = useState(false);
  const [shieldingCVEs, setShieldingCVEs] = useState(false);
  const [shieldSummary, setShieldSummary] = useState<AutoShieldResult | null>(null);
  const [vpatchRules, setVPatchRules] = useState<VirtualPatchRule[]>([]);
  const [activeSwOp, setActiveSwOp] = useState<{ pkg: string; op: string } | null>(null);
  const [swOpLog, setSwOpLog] = useState<{
    status: 'running' | 'completed' | 'failed';
    title: string;
    message: string;
    output?: string;
  } | null>(null);
  const [adhocPkg, setAdhocPkg] = useState({ name: '', pkgId: '', provider: 'auto', version: '' });
  const [appCtlBusy, setAppCtlBusy] = useState(false);
  const [appCtlMsg, setAppCtlMsg] = useState<string | null>(null);
  const [approvedApps, setApprovedApps] = useState<Record<string, boolean>>({});
  const [blockedApps, setBlockedApps] = useState<Record<string, boolean>>({});

  const blockApp = async (req: {
    label: string;
    app_name?: string;
    process_name?: string;
    install_location?: string;
    pid?: number;
  }) => {
    if (!confirm(`¿Bloquear permanentemente el uso de "${req.label}" en la flota y terminarlo si está en ejecución?`)) return;
    setAppCtlBusy(true);
    setAppCtlMsg(null);
    try {
      const r = await apiFetch('/appcontrol/block-app', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          app_name: req.app_name || '',
          process_name: req.process_name || '',
          install_location: req.install_location || '',
          host_id: agent.hostId,
          pid: req.pid || 0,
          kill_running: true,
        }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        setBlockedApps(prev => ({ ...prev, [req.label]: true }));
        setApprovedApps(prev => {
          const next = { ...prev };
          delete next[req.label];
          return next;
        });
        const modeNote = d.mode === 'off' || d.mode === 'audit'
          ? ' (activa Bloquear No Autorizado o Lista Blanca Estricta para impedir ejecuciones futuras)'
          : '';
        const msg = `Bloqueada "${req.label}" (${d.added_rules ?? 0} regla(s) añadidas, sincronizado con ${d.synced_hosts ?? 0} equipo(s))${modeNote}.`;
        setAppCtlMsg(msg);
        onNotify(msg, 'success');
      } else {
        const msg = `Error bloqueando "${req.label}": ${d.error || 'rechazado'}`;
        setAppCtlMsg(msg);
        onNotify(msg, 'error');
      }
    } finally {
      setAppCtlBusy(false);
    }
  };

  const legitimizeHostApps = async () => {
    setAppCtlBusy(true);
    setAppCtlMsg(null);
    try {
      const r = await apiFetch(`/appcontrol/hosts/${encodeURIComponent(agent.hostId)}/baseline`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok) {
        const invCount = d.report?.inventory_apps_count ?? apps.length;
        setAppCtlMsg(`Línea base actualizada: ${invCount} apps del inventario analizadas, ${d.added_hashes ?? 0} hashes nuevos legitimados.`);
      } else {
        setAppCtlMsg(`Error: ${d.error || 'No se pudo legitimizar este equipo'}`);
      }
    } finally {
      setAppCtlBusy(false);
    }
  };

  const approveSingleApp = async (app: InstalledApp) => {
    const usePath = Boolean(app.install_location && app.install_location.trim().length > 3);
    const kind = usePath ? 'path' : 'publisher';
    const value = usePath ? app.install_location!.trim() : (app.publisher || '').trim();
    if (!value || value === '-') return;
    const r = await apiFetch('/appcontrol/approve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind, value }),
    });
    if (r.ok) {
      setApprovedApps(prev => ({ ...prev, [app.name]: true }));
      setBlockedApps(prev => {
        const next = { ...prev };
        delete next[app.name];
        return next;
      });
      setAppCtlMsg(`Autorizada "${app.name}" por ${kind === 'path' ? 'ruta' : 'editor'}: ${value}`);
    } else {
      const d = await r.json().catch(() => ({}));
      setAppCtlMsg(`Error autorizando "${app.name}": ${d.error || 'rechazado'}`);
    }
  };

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

  const loadVPatchRules = useCallback(async () => {
    try {
      const data = await fetchVPatchRules();
      if (Array.isArray(data.rules)) {
        setVPatchRules(data.rules);
      }
    } catch {
      // Non-fatal: keep apps tab usable even if vpatch rules fail to load.
    }
  }, []);

  const fetchInventory = useCallback(async (withCVEs = checkCVEs) => {
    setLoading(true);
    setInventoryError(null);
    try {
      const [r] = await Promise.all([
        apiFetch(`/agents/${agent.hostId}/inventory${withCVEs ? '?check_cves=true' : ''}`),
        loadVPatchRules(),
      ]);
      const d = await r.json().catch(() => ({}));
      if (r.ok && Array.isArray(d.packages)) {
        setApps(d.packages);
        setVulns(Array.isArray(d.vulnerabilities) ? d.vulnerabilities : []);
      } else {
        const msg = d.error || `No se pudo obtener el inventario (HTTP ${r.status})`;
        setInventoryError(msg);
        onNotify(msg, 'error');
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Error de red consultando el inventario';
      setInventoryError(msg);
      onNotify(msg, 'error');
    } finally {
      setLoading(false);
    }
  }, [agent.hostId, checkCVEs, onNotify, loadVPatchRules]);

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

  const mapSourceToProvider = (source?: string): string => {
    switch ((source || '').toLowerCase()) {
      case 'dpkg': return 'apt';
      case 'snap': return 'snap';
      case 'apk': return 'apk';
      case 'rpm': return 'dnf';
      default: return 'auto';
    }
  };

  const handleAutoShield = async (pkgNames?: string[]) => {
    const label = pkgNames && pkgNames.length === 1
      ? pkgNames[0]
      : `${vulns.length} paquete(s) vulnerable(s)`;
    setShieldingCVEs(true);
    try {
      const res: AutoShieldResult = await autoShieldHostCVEs(agent.hostId, {
        packages: pkgNames,
        mode: 'enforce',
        vulnerabilities: vulns,
      });
      setShieldSummary(res);
      await loadVPatchRules();
      onNotify(
        `Blindados ${res.shielded_packages} paquete(s) (${res.created_rules} escudo(s) creados, ${res.activated_builtins} integrado(s) activados) para ${label}`,
        'success'
      );
    } catch (e) {
      onNotify(e instanceof Error ? e.message : 'Error generando escudos CVE', 'error');
    } finally {
      setShieldingCVEs(false);
    }
  };

  const runSoftwareOp = async (op: 'install' | 'update' | 'uninstall', payload: Record<string, unknown>, label: string) => {
    const opVerb = op === 'update' ? 'ACTUALIZAR' : op === 'install' ? 'INSTALAR' : 'DESINSTALAR';
    const opIng = op === 'update' ? 'Actualizando' : op === 'install' ? 'Instalando' : 'Desinstalando';
    if (!confirm(`¿Confirmar ${opVerb} "${label}" en ${agent.hostname}?`)) return;
    setLoading(true);
    setActiveSwOp({ pkg: label, op });
    setSwOpLog({
      status: 'running',
      title: `${opIng} ${label}...`,
      message: `Enviando orden (${String(payload.provider || 'auto')}) al endpoint ${agent.hostname}...`,
    });
    try {
      const r = await apiFetch(`/agents/${agent.hostId}/software/${op}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...payload, operation: op, confirmed: true }),
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok || !d.job?.id) {
        const errMsg = d.error || d.message || `Error en ${op}`;
        setSwOpLog({ status: 'failed', title: `Error al ${opVerb.toLowerCase()} ${label}`, message: errMsg });
        onNotify(errMsg, 'error');
        return;
      }

      const jobId = d.job.id as string;
      const initialTarget = d.job.targets?.[agent.hostId];
      if (initialTarget?.status === 'queued') {
        setSwOpLog({
          status: 'running',
          title: `Trabajo en cola: ${label}`,
          message: 'El agente no tiene conexión stream activa; se ejecutará cuando reconecte.',
        });
        onNotify(`Trabajo de ${op} en cola para ${label}`, 'warning');
        return;
      }

      onNotify(`${opIng} ${label} en ${agent.hostname}...`, 'info');
      const deadline = Date.now() + 3 * 60 * 1000;
      while (mountedRef.current && Date.now() < deadline) {
        await new Promise(resolve => setTimeout(resolve, 2500));
        if (!mountedRef.current) return;
        const jobRes = await apiFetch(`/fleet/jobs/${encodeURIComponent(jobId)}`);
        if (!jobRes.ok) continue;
        const jobData = await jobRes.json().catch(() => ({}));
        const target = jobData.job?.targets?.[agent.hostId];
        if (!target) continue;
        if (target.status === 'completed' || target.status === 'failed') {
          let parsedOut = '';
          let summary = target.message || (target.status === 'completed' ? 'Completado' : 'Falló en el endpoint');
          try {
            const sr = JSON.parse(target.output || target.message || '{}');
            if (typeof sr === 'object' && sr !== null) {
              const exitInfo = sr.exit_code !== undefined ? `exit=${sr.exit_code}` : '';
              const durInfo = sr.duration_ms !== undefined ? `${(sr.duration_ms / 1000).toFixed(1)}s` : '';
              const provInfo = sr.provider ? `${sr.provider}` : '';
              summary = [provInfo, exitInfo, durInfo].filter(Boolean).join(' · ') || summary;
              parsedOut = sr.output || '';
            }
          } catch {
            parsedOut = target.output || '';
          }
          if (target.status === 'completed') {
            setSwOpLog({
              status: 'completed',
              title: `${label}: ${op === 'update' ? 'actualización completada' : op === 'install' ? 'instalación completada' : 'desinstalación completada'}`,
              message: summary,
              output: parsedOut,
            });
            onNotify(`${label}: ${op} completado`, 'success');
            await fetchInventory(checkCVEs);
          } else {
            setSwOpLog({
              status: 'failed',
              title: `${label}: error en ${op}`,
              message: summary,
              output: parsedOut,
            });
            onNotify(`${label}: error en ${op}`, 'error');
          }
          return;
        }
      }
      if (mountedRef.current) {
        setSwOpLog({
          status: 'failed',
          title: `${label}: tiempo de espera agotado`,
          message: 'El endpoint no respondió dentro de 3 minutos. Revisa el estado del trabajo en Gestión de Apps.',
        });
      }
    } finally {
      if (mountedRef.current) {
        setLoading(false);
        setActiveSwOp(null);
      }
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

  const vulnByPkg = new Map<string, PackageVulnerability>();
  let totalCVECount = 0;
  for (const v of vulns) {
    vulnByPkg.set(v.package.toLowerCase(), v);
    totalCVECount += v.vuln_ids?.length || 0;
  }

  const ruleAppliesToThisHost = (r: VirtualPatchRule): boolean => {
    if (!r.enabled) return false;
    if (!r.target_hosts || r.target_hosts.length === 0) return true;
    return r.target_hosts.some(h => h === '*' || h.toLowerCase() === agent.hostId.toLowerCase());
  };

  const getShieldRuleForPkg = (pkgName: string): VirtualPatchRule | undefined => {
    const pkgLower = pkgName.toLowerCase();
    // 1. Exact target_products match on active rule for this host
    for (const r of vpatchRules) {
      if (!ruleAppliesToThisHost(r)) continue;
      if (r.target_products?.some(p => p.toLowerCase() === pkgLower)) {
        return r;
      }
    }
    // 2. Built-in CVE match against this package's CVEs
    const pv = vulnByPkg.get(pkgLower);
    if (pv) {
      const cveSet = new Set(pv.vuln_ids.map(c => c.toUpperCase()));
      for (const r of vpatchRules) {
        if (!ruleAppliesToThisHost(r)) continue;
        if (r.cve_id && cveSet.has(r.cve_id.toUpperCase())) {
          return r;
        }
      }
    }
    // 3. Substring target_products match on active built-in rule for non-library services
    if (!pkgLower.startsWith('lib') && !pkgLower.startsWith('linux-image')) {
      for (const r of vpatchRules) {
        if (!r.built_in || !ruleAppliesToThisHost(r)) continue;
        if (r.target_products?.some(p => {
          const pl = p.toLowerCase();
          return pl.length > 0 && pkgLower.includes(pl);
        })) {
          return r;
        }
      }
    }
    return undefined;
  };

  let shieldedVulnCount = 0;
  for (const v of vulns) {
    if (getShieldRuleForPkg(v.package)) shieldedVulnCount++;
  }
  const unshieldedVulnCount = Math.max(0, vulns.length - shieldedVulnCount);

  const filteredApps = apps.filter(a => {
    if (onlyVulnerable && !vulnByPkg.has(a.name.toLowerCase())) return false;
    return (
      !appSearch.trim() ||
      a.name.toLowerCase().includes(appSearch.toLowerCase()) ||
      (a.publisher || '').toLowerCase().includes(appSearch.toLowerCase())
    );
  });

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
                          <td className="p-2.5 text-right space-x-1 whitespace-nowrap">
                            {blockedApps[p.name] ? (
                              <span className="px-2 py-1 rounded bg-red-500/15 text-red-300 border border-red-500/40 inline-flex items-center gap-1 text-[11px]">
                                <Ban className="w-3 h-3" /> Bloqueada
                              </span>
                            ) : (
                              <button
                                onClick={() => blockApp({ label: p.name, process_name: p.name, pid: p.pid })}
                                disabled={appCtlBusy}
                                title={`Bloquear permanentemente ${p.name} en Control de Apps y terminar su ejecución`}
                                className="px-2 py-1 rounded bg-amber-900/40 hover:bg-amber-800/70 text-amber-300 inline-flex items-center gap-1 disabled:opacity-50"
                              >
                                <Ban className="w-3 h-3" /> Bloquear
                              </button>
                            )}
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
                    onClick={legitimizeHostApps}
                    disabled={appCtlBusy || loading}
                    title="Hashea el inventario de Apps Instaladas y los procesos en ejecución para autorizarlos en Control de Apps"
                    className="px-3 py-2 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-500 text-white flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <ShieldCheck className={`w-3.5 h-3.5 ${appCtlBusy ? 'animate-spin' : ''}`} />
                    {appCtlBusy ? 'Legitimizando...' : 'Legitimizar Apps'}
                  </button>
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

              {appCtlMsg && (
                <div className="bg-sky-950/40 border border-sky-700/60 text-sky-200 rounded-xl p-3 text-xs flex items-center justify-between gap-2">
                  <span>{appCtlMsg}</span>
                  <button onClick={() => setAppCtlMsg(null)} className="opacity-70 hover:opacity-100">
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}

              {inventoryError && (
                <div className="bg-red-950/40 border border-red-700/60 text-red-200 rounded-xl p-3.5 text-xs flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
                  <span>{inventoryError}</span>
                </div>
              )}

              {vulns.length > 0 && (
                <div className={`border rounded-xl p-3.5 text-xs flex flex-wrap items-center justify-between gap-3 ${
                  unshieldedVulnCount === 0
                    ? 'bg-emerald-950/35 border-emerald-700/60 text-emerald-200'
                    : 'bg-red-950/40 border-red-700/60 text-red-200'
                }`}>
                  <div className="flex items-center gap-2">
                    {unshieldedVulnCount === 0 ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
                    )}
                    <span>
                      {unshieldedVulnCount === 0 ? (
                        <>
                          <strong>{shieldedVulnCount}/{vulns.length}</strong> paquete(s) con <strong>{totalCVECount}</strong> CVE(s) <strong>protegidos con Escudo Virtual</strong> en este equipo.
                        </>
                      ) : (
                        <>
                          Se detectaron <strong>{vulns.length}</strong> paquete(s) con <strong>{totalCVECount}</strong> vulnerabilidad(es) CVE conocidas ({shieldedVulnCount} blindados, <strong>{unshieldedVulnCount} expuestos</strong>).
                        </>
                      )}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      onClick={() => setOnlyVulnerable(v => !v)}
                      className={`px-2.5 py-1.5 rounded-lg border text-xs font-medium ${
                        onlyVulnerable
                          ? unshieldedVulnCount === 0
                            ? 'bg-emerald-600 text-white border-emerald-500'
                            : 'bg-red-600 text-white border-red-500'
                          : unshieldedVulnCount === 0
                          ? 'bg-slate-900/70 text-emerald-200 border-emerald-700/60 hover:bg-emerald-900/40'
                          : 'bg-slate-900/70 text-red-200 border-red-700/60 hover:bg-red-900/40'
                      }`}
                    >
                      {onlyVulnerable ? 'Mostrando vulnerables' : `Solo vulnerables (${vulns.length})`}
                    </button>
                    {unshieldedVulnCount === 0 ? (
                      <button
                        onClick={() => handleAutoShield()}
                        disabled={shieldingCVEs}
                        title="Re-sincronizar y actualizar los escudos virtuales de este equipo"
                        className="px-2.5 py-1.5 rounded-lg bg-emerald-700/40 hover:bg-emerald-700/60 border border-emerald-500/40 text-emerald-200 text-xs font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        {shieldingCVEs ? 'Actualizando...' : `Blindados (${shieldedVulnCount}/${vulns.length})`}
                      </button>
                    ) : (
                      <button
                        onClick={() => handleAutoShield()}
                        disabled={shieldingCVEs}
                        className="px-2.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                      >
                        <ShieldCheck className="w-3.5 h-3.5" />
                        {shieldingCVEs ? 'Blindando...' : `Blindar expuestos (${unshieldedVulnCount})`}
                      </button>
                    )}
                    <button
                      onClick={() => setTab('updates')}
                      className="px-2.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium inline-flex items-center gap-1.5"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Parchear vía SO
                    </button>
                  </div>
                </div>
              )}

              {shieldSummary && (
                <div className="bg-emerald-950/40 border border-emerald-700/60 rounded-xl p-3 text-xs text-emerald-200 flex items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="font-semibold flex items-center gap-1.5">
                      <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                      Escudo Virtual aplicado: {shieldSummary.shielded_packages} paquete(s) blindados ({shieldSummary.created_rules} regla(s) creadas, {shieldSummary.activated_builtins} integrada(s) activadas)
                    </div>
                    {shieldSummary.library_advisories > 0 && (
                      <div className="text-emerald-300/80">
                        {shieldSummary.library_advisories} librería(s)/componente(s) base protegidos con guardia compensatoria anti post-explotación. Se recomienda aplicar parches oficiales del SO cuando estén disponibles.
                      </div>
                    )}
                    {(shieldSummary.patch_required_packages ?? 0) > 0 && (
                      <div className="text-amber-300/90">
                        {shieldSummary.patch_required_packages} paquete(s) (shells/CLI o CVEs de solo DoS/divulgación) requieren parche oficial del SO y no se blindaron con bloqueo de procesos hijos para evitar falsos positivos.
                      </div>
                    )}
                  </div>
                  <button onClick={() => setShieldSummary(null)} className="text-emerald-400 hover:text-white shrink-0">
                    <X className="w-4 h-4" />
                  </button>
                </div>
              )}

              {swOpLog && (
                <div className={`rounded-xl p-3.5 border text-xs space-y-2 ${
                  swOpLog.status === 'running'
                    ? 'bg-blue-950/40 border-blue-700/60 text-blue-200'
                    : swOpLog.status === 'completed'
                    ? 'bg-emerald-950/40 border-emerald-700/60 text-emerald-200'
                    : 'bg-red-950/40 border-red-700/60 text-red-200'
                }`}>
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-semibold">
                      {swOpLog.status === 'running' && <RefreshCw className="w-4 h-4 animate-spin text-blue-400" />}
                      {swOpLog.status === 'completed' && <CheckCircle2 className="w-4 h-4 text-emerald-400" />}
                      {swOpLog.status === 'failed' && <AlertTriangle className="w-4 h-4 text-red-400" />}
                      <span>{swOpLog.title}</span>
                      <span className="font-normal opacity-80">— {swOpLog.message}</span>
                    </div>
                    {swOpLog.status !== 'running' && (
                      <button onClick={() => setSwOpLog(null)} className="opacity-70 hover:opacity-100">
                        <X className="w-4 h-4" />
                      </button>
                    )}
                  </div>
                  {swOpLog.output && (
                    <pre className="bg-slate-950/80 border border-slate-800 rounded-lg p-2.5 text-[11px] font-mono text-slate-300 max-h-40 overflow-y-auto whitespace-pre-wrap">
                      {swOpLog.output}
                    </pre>
                  )}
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
                    {filteredApps.slice(0, 200).map((app, idx) => {
                      const pkgVuln = vulnByPkg.get(app.name.toLowerCase());
                      const shieldRule = pkgVuln ? getShieldRuleForPkg(app.name) : undefined;
                      const isUpdating = activeSwOp?.pkg === app.name && activeSwOp?.op === 'update';
                      const provider = mapSourceToProvider(app.source);
                      return (
                      <tr key={`${app.name}-${app.version}-${idx}`} className={`hover:bg-slate-900/60 ${pkgVuln ? (shieldRule ? 'bg-emerald-950/10' : 'bg-red-950/10') : ''}`}>
                        <td className="p-2.5">
                          <div className="font-medium text-white">{app.name}</div>
                          {pkgVuln && (
                            <div className="flex flex-wrap gap-1 mt-1">
                              {pkgVuln.vuln_ids.slice(0, 3).map(id => (
                                <span key={id} className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-red-500/20 text-red-300 border border-red-500/30">
                                  {id}
                                </span>
                              ))}
                              {pkgVuln.vuln_ids.length > 3 && (
                                <span className="px-1.5 py-0.5 text-[10px] rounded bg-slate-800 text-slate-400">
                                  +{pkgVuln.vuln_ids.length - 3} más
                                </span>
                              )}
                            </div>
                          )}
                        </td>
                        <td className="p-2.5 font-mono text-slate-300">{app.version || '-'}</td>
                        <td className="p-2.5 text-slate-400 truncate max-w-[180px]">{app.publisher || '-'}</td>
                        <td className="p-2.5 text-slate-400">{app.source || app.ecosystem}</td>
                        <td className="p-2.5 text-right space-x-1.5 whitespace-nowrap">
                          {pkgVuln && shieldRule ? (
                            <span
                              title={`Protegida por: ${shieldRule.name} (modo: ${shieldRule.mode})`}
                              className={`px-2 py-1 rounded border inline-flex items-center gap-1 text-[11px] font-medium ${
                                shieldRule.mode === 'enforce'
                                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                                  : 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                              }`}
                            >
                              <CheckCircle2 className="w-3 h-3" />
                              {shieldRule.mode === 'enforce' ? 'Blindada' : 'Detectando'}
                            </span>
                          ) : pkgVuln ? (
                            <button
                              onClick={() => handleAutoShield([app.name])}
                              disabled={shieldingCVEs}
                              className="px-2 py-1 rounded bg-emerald-900/40 hover:bg-emerald-800/70 text-emerald-300 inline-flex items-center gap-1 disabled:opacity-50"
                            >
                              <ShieldCheck className="w-3 h-3" /> Blindar
                            </button>
                          ) : null}
                          {approvedApps[app.name] ? (
                            <span className="px-2 py-1 rounded bg-sky-500/15 text-sky-300 border border-sky-500/40 inline-flex items-center gap-1 text-[11px]">
                              <CheckCircle2 className="w-3 h-3" /> Autorizada
                            </span>
                          ) : (app.install_location || (app.publisher && app.publisher !== '-' && !app.publisher.startsWith('http'))) ? (
                            <button
                              onClick={() => approveSingleApp(app)}
                              title={app.install_location ? `Autorizar ruta: ${app.install_location}` : `Autorizar editor: ${app.publisher}`}
                              className="px-2 py-1 rounded bg-sky-900/40 hover:bg-sky-800/70 text-sky-300 inline-flex items-center gap-1"
                            >
                              <ShieldCheck className="w-3 h-3" /> Autorizar
                            </button>
                          ) : null}
                          {blockedApps[app.name] ? (
                            <span className="px-2 py-1 rounded bg-red-500/15 text-red-300 border border-red-500/40 inline-flex items-center gap-1 text-[11px]">
                              <Ban className="w-3 h-3" /> Bloqueada
                            </span>
                          ) : (
                            <button
                              onClick={() => blockApp({
                                label: app.name,
                                app_name: app.name,
                                install_location: app.install_location || '',
                              })}
                              disabled={appCtlBusy}
                              title={`Bloquear el uso de "${app.name}" en Control de Apps (sin desinstalar)`}
                              className="px-2 py-1 rounded bg-amber-900/40 hover:bg-amber-800/70 text-amber-300 inline-flex items-center gap-1 disabled:opacity-50"
                            >
                              <Ban className="w-3 h-3" /> Bloquear
                            </button>
                          )}
                          <button
                            onClick={() => runSoftwareOp('update', {
                              package_name: app.name,
                              pkg_identifier: app.package_id || app.name,
                              provider,
                            }, app.name)}
                            disabled={loading}
                            className="px-2 py-1 rounded bg-blue-900/40 hover:bg-blue-800/70 text-blue-300 inline-flex items-center gap-1 disabled:opacity-50"
                          >
                            {isUpdating ? <RefreshCw className="w-3 h-3 animate-spin" /> : <ArrowUpCircle className="w-3 h-3" />}
                            {isUpdating ? 'Actualizando...' : 'Actualizar'}
                          </button>
                          <button
                            onClick={() => runSoftwareOp('uninstall', {
                              package_name: app.name,
                              pkg_identifier: app.package_id || app.name,
                              product_code: app.product_code,
                              uninstall_string: app.quiet_uninstall_string || app.uninstall_string,
                              provider,
                            }, app.name)}
                            disabled={loading}
                            className="px-2 py-1 rounded bg-red-900/40 hover:bg-red-800/70 text-red-300 inline-flex items-center gap-1 disabled:opacity-50"
                          >
                            <Trash2 className="w-3 h-3" /> Desinstalar
                          </button>
                        </td>
                      </tr>
                      );
                    })}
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
