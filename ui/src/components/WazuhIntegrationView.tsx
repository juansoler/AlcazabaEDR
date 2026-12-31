import { useEffect, useState } from 'react';
import {
  Activity, AlertTriangle, CheckCircle2, Copy, GitMerge, KeyRound, Link2,
  Play, RefreshCw, Save, ShieldAlert, ShieldCheck, Trash2, XCircle
} from 'lucide-react';
import {
  deleteWazuhMapping, executeWazuhCoordinatedAction, fetchWazuhActionAudit,
  fetchWazuhAgents, fetchWazuhConfig, fetchWazuhIncidents, fetchWazuhStatus,
  revokeWazuhToken, rotateWazuhToken, saveWazuhMapping, syncWazuhNow,
  testWazuhConnection, updateWazuhConfig, validateWazuhCredentials
} from '@/lib/api';
import type {
  Agent, UserAccount, WazuhActionAudit, WazuhAgentMapping, WazuhConfigUpdate,
  WazuhConfigView, WazuhConnectivityReport, WazuhCorrelatedIncident, WazuhStatus
} from '@/lib/types';

type SubTab = 'overview' | 'config' | 'agents' | 'incidents';

export function WazuhIntegrationView({
  agents,
  currentUser,
  onNotify,
}: {
  agents: Agent[];
  currentUser: UserAccount | null;
  onNotify?: (msg: string, type?: 'success' | 'error' | 'warning' | 'info') => void;
}) {
  const isAdmin = currentUser?.role === 'admin';
  const [subTab, setSubTab] = useState<SubTab>('overview');
  const [status, setStatus] = useState<WazuhStatus | null>(null);
  const [config, setConfig] = useState<WazuhConfigView | null>(null);
  const [wAgents, setWAgents] = useState<WazuhAgentMapping[]>([]);
  const [incidents, setIncidents] = useState<WazuhCorrelatedIncident[]>([]);
  const [audit, setAudit] = useState<WazuhActionAudit[]>([]);
  const [connReport, setConnReport] = useState<WazuhConnectivityReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [revealedSecret, setRevealedSecret] = useState<{ kind: string; value: string } | null>(null);

  // Editable config state (never populated with raw secrets)
  const [enabled, setEnabled] = useState(false);
  const [generation, setGeneration] = useState('auto');
  const [managerEnabled, setManagerEnabled] = useState(false);
  const [managerURL, setManagerURL] = useState('');
  const [managerUser, setManagerUser] = useState('');
  const [managerPass, setManagerPass] = useState('');
  const [indexerEnabled, setIndexerEnabled] = useState(false);
  const [indexerURL, setIndexerURL] = useState('');
  const [indexerUser, setIndexerUser] = useState('');
  const [indexerPass, setIndexerPass] = useState('');
  const [alertsPattern, setAlertsPattern] = useState('wazuh-alerts-*');
  const [v5Pattern, setV5Pattern] = useState('wazuh-events-v5-*');
  const [vulnsPattern, setVulnsPattern] = useState('wazuh-states-vulnerabilities-*');
  const [caPEM, setCaPEM] = useState('');
  const [clientCertPEM, setClientCertPEM] = useState('');
  const [clientKeyPEM, setClientKeyPEM] = useState('');
  const [skipVerify, setSkipVerify] = useState(false);
  const [allowLoopback, setAllowLoopback] = useState(false);
  const [ingestEnabled, setIngestEnabled] = useState(true);
  const [exportEnabled, setExportEnabled] = useState(true);
  const [exportJSONL, setExportJSONL] = useState('data/wazuh/alcazaba-alerts.jsonl');
  const [exportWebhook, setExportWebhook] = useState('');
  const [exportMinSev, setExportMinSev] = useState('low');
  const [ingestMinLevel, setIngestMinLevel] = useState(3);
  const [corrEnabled, setCorrEnabled] = useState(true);
  const [enrichEnabled, setEnrichEnabled] = useState(true);
  const [activeRespEnabled, setActiveRespEnabled] = useState(false);
  const [apiPullEnabled, setApiPullEnabled] = useState(false);
  const [requireHMAC, setRequireHMAC] = useState(false);

  // Manual mapping form
  const [mapAgentID, setMapAgentID] = useState('');
  const [mapHostID, setMapHostID] = useState('');

  // Coordinated response form
  const [actHost, setActHost] = useState('');
  const [actPlatform, setActPlatform] = useState<'alcazaba' | 'wazuh' | 'both'>('alcazaba');
  const [actType, setActType] = useState('isolate');
  const [actTarget, setActTarget] = useState('');
  const [actReason, setActReason] = useState('');
  const [actConfirmed, setActConfirmed] = useState(false);

  const notify = (msg: string, type: 'success' | 'error' | 'warning' | 'info' = 'info') => {
    onNotify?.(msg, type);
  };

  const applyConfigToForm = (cfg: WazuhConfigView) => {
    setEnabled(cfg.enabled);
    setGeneration(cfg.generation || 'auto');
    setManagerEnabled(cfg.manager_enabled);
    setManagerURL(cfg.manager_url || '');
    setManagerUser(cfg.manager_username || '');
    setIndexerEnabled(cfg.indexer_enabled);
    setIndexerURL(cfg.indexer_url || '');
    setIndexerUser(cfg.indexer_username || '');
    setAlertsPattern(cfg.alerts_index_pattern || 'wazuh-alerts-*');
    setV5Pattern(cfg.events_v5_index_pattern || 'wazuh-events-v5-*');
    setVulnsPattern(cfg.vulns_index_pattern || 'wazuh-states-vulnerabilities-*');
    setSkipVerify(cfg.tls_insecure_skip_verify);
    setAllowLoopback(cfg.allow_loopback);
    setIngestEnabled(cfg.ingest_enabled);
    setExportEnabled(cfg.export_enabled);
    setExportJSONL(cfg.export_jsonl_path || 'data/wazuh/alcazaba-alerts.jsonl');
    setExportWebhook(cfg.export_webhook_url || '');
    setExportMinSev(cfg.export_min_severity || 'low');
    setIngestMinLevel(cfg.ingest_min_level ?? 3);
    setCorrEnabled(cfg.correlation_enabled);
    setEnrichEnabled(cfg.enrichment_enabled);
    setActiveRespEnabled(cfg.active_response_enabled);
    setApiPullEnabled(cfg.api_pull_enabled);
    setRequireHMAC(cfg.require_hmac);
  };

  const loadAll = async () => {
    try {
      setLoading(true);
      const [st, cfg, ag, inc, aud] = await Promise.all([
        fetchWazuhStatus(),
        fetchWazuhConfig(),
        fetchWazuhAgents().catch(() => ({ agents: [], count: 0 })),
        fetchWazuhIncidents().catch(() => ({ incidents: [], count: 0 })),
        fetchWazuhActionAudit().catch(() => ({ records: [], count: 0 })),
      ]);
      setStatus(st);
      setConfig(cfg);
      applyConfigToForm(cfg);
      setWAgents(ag.agents || []);
      setIncidents(inc.incidents || []);
      setAudit(aud.records || []);
      if (st.last_connectivity) setConnReport(st.last_connectivity);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Error cargando integración Wazuh', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleSaveConfig = async (extra?: WazuhConfigUpdate) => {
    setBusy('save');
    try {
      const payload: WazuhConfigUpdate = {
        enabled,
        generation,
        manager_enabled: managerEnabled,
        manager_url: managerURL,
        manager_username: managerUser,
        indexer_enabled: indexerEnabled,
        indexer_url: indexerURL,
        indexer_username: indexerUser,
        alerts_index_pattern: alertsPattern,
        events_v5_index_pattern: v5Pattern,
        vulns_index_pattern: vulnsPattern,
        tls_insecure_skip_verify: skipVerify,
        allow_loopback: allowLoopback,
        ingest_enabled: ingestEnabled,
        export_enabled: exportEnabled,
        export_jsonl_path: exportJSONL,
        export_webhook_url: exportWebhook,
        export_min_severity: exportMinSev,
        ingest_min_level: ingestMinLevel,
        correlation_enabled: corrEnabled,
        enrichment_enabled: enrichEnabled,
        active_response_enabled: activeRespEnabled,
        api_pull_enabled: apiPullEnabled,
        require_hmac: requireHMAC,
        ...extra,
      };
      if (managerPass.trim()) payload.manager_password = managerPass.trim();
      if (indexerPass.trim()) payload.indexer_password = indexerPass.trim();
      if (caPEM.trim()) payload.tls_ca_cert_pem = caPEM.trim();
      if (clientCertPEM.trim()) payload.tls_client_cert_pem = clientCertPEM.trim();
      if (clientKeyPEM.trim()) payload.tls_client_key_pem = clientKeyPEM.trim();

      const updated = await updateWazuhConfig(payload);
      setConfig(updated);
      applyConfigToForm(updated);
      setManagerPass('');
      setIndexerPass('');
      setCaPEM('');
      setClientCertPEM('');
      setClientKeyPEM('');
      notify('Configuración de Wazuh guardada y cifrada en backend.', 'success');
      const st = await fetchWazuhStatus();
      setStatus(st);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Error guardando configuración', 'error');
    } finally {
      setBusy(null);
    }
  };

  const handleTest = async () => {
    setBusy('test');
    try {
      const rep = await testWazuhConnection();
      setConnReport(rep);
      notify(`Prueba finalizada (generación detectada: ${rep.generation}).`, 'info');
      setStatus(await fetchWazuhStatus());
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Error probando conectividad', 'error');
    } finally {
      setBusy(null);
    }
  };

  const handleValidateCreds = async () => {
    setBusy('validate');
    try {
      const res = await validateWazuhCredentials();
      setConnReport({
        checked_at: res.checked_at,
        generation: res.generation,
        manager: res.manager,
        indexer: res.indexer,
      });
      notify(res.valid ? 'Credenciales válidas.' : 'Una o más credenciales fallaron.', res.valid ? 'success' : 'warning');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Error validando credenciales', 'error');
    } finally {
      setBusy(null);
    }
  };

  const handleSync = async () => {
    setBusy('sync');
    try {
      const res = await syncWazuhNow();
      notify(`Sincronización ${res.status}: ${res.agents_synced} agentes, ${res.vulns_synced} vulnerabilidades.`, res.status === 'ok' ? 'success' : 'warning');
      await loadAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Error sincronizando Wazuh', 'error');
    } finally {
      setBusy(null);
    }
  };

  const handleRotate = async (kind: 'ingest_token' | 'hmac') => {
    setBusy(`rotate-${kind}`);
    try {
      const res = await rotateWazuhToken(kind);
      setConfig(res.config);
      setRevealedSecret({ kind: kind === 'hmac' ? 'Secreto HMAC' : 'Token de Ingesta', value: res.secret });
      notify('Credencial rotada. Cópiala ahora: no volverá a mostrarse.', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Error rotando token', 'error');
    } finally {
      setBusy(null);
    }
  };

  const handleRevoke = async (kind: 'ingest_token' | 'hmac' | 'all') => {
    setBusy(`revoke-${kind}`);
    try {
      const res = await revokeWazuhToken(kind);
      setConfig(res.config);
      setRevealedSecret(null);
      notify(`Credencial revocada (${kind}).`, 'warning');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Error revocando token', 'error');
    } finally {
      setBusy(null);
    }
  };

  const handleSaveMapping = async () => {
    if (!mapAgentID.trim() || !mapHostID.trim()) return;
    setBusy('map');
    try {
      await saveWazuhMapping(mapAgentID.trim(), mapHostID.trim());
      setMapAgentID('');
      setMapHostID('');
      notify('Mapeo guardado.', 'success');
      const ag = await fetchWazuhAgents();
      setWAgents(ag.agents || []);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Error guardando mapeo', 'error');
    } finally {
      setBusy(null);
    }
  };

  const handleAction = async () => {
    if (!actHost.trim() || !actTarget.trim()) return;
    setBusy('action');
    try {
      const rec = await executeWazuhCoordinatedAction({
        host_id: actHost.trim(),
        target_platform: actPlatform,
        action: actType,
        target_id: actTarget.trim(),
        target_type: actType === 'block' ? 'network' : actType === 'quarantine' ? 'file' : 'host',
        reason: actReason.trim() || 'Acción coordinada desde dashboard Wazuh/Alcazaba',
        confirmed: actConfirmed,
      });
      notify(`Acción ${rec.status}: ${rec.message}`, rec.status === 'failed' ? 'error' : 'info');
      setActConfirmed(false);
      const aud = await fetchWazuhActionAudit();
      setAudit(aud.records || []);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Error en acción coordinada', 'error');
    } finally {
      setBusy(null);
    }
  };

  if (loading && !status) {
    return <div className="p-6 text-sm text-slate-400">Cargando integración bidireccional con Wazuh...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold flex items-center gap-2">
            <GitMerge className="w-6 h-6 text-cyan-400" />
            Integración Wazuh SIEM / XDR (4.x y 5.x)
          </h2>
          <p className="text-sm text-slate-400">
            Ingesta bidireccional, correlación cruzada con evidencia verificable, enriquecimiento en caché y respuesta coordinada.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className={`px-3 py-1 rounded-full text-xs font-semibold border ${
            status?.enabled ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40' : 'bg-slate-800 text-slate-400 border-slate-700'
          }`}>
            {status?.enabled ? 'ACTIVA' : 'DESACTIVADA'}
          </span>
          <button
            onClick={loadAll}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 hover:bg-slate-700 text-xs"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refrescar
          </button>
        </div>
      </div>

      {/* Sub-navigation */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-2">
        {([
          { id: 'overview', label: 'Resumen y Conectividad', icon: Activity },
          { id: 'config', label: 'Configuración y Seguridad', icon: KeyRound },
          { id: 'agents', label: `Agentes y Mapeo (${wAgents.length})`, icon: Link2 },
          { id: 'incidents', label: `Correlación y SOAR (${incidents.length})`, icon: ShieldCheck },
        ] as const).map(tab => {
          const Icon = tab.icon;
          return (
            <button
              key={tab.id}
              onClick={() => setSubTab(tab.id)}
              className={`flex items-center gap-2 px-3 py-2 rounded-lg text-sm transition-colors ${
                subTab === tab.id ? 'bg-cyan-600 text-white' : 'bg-slate-900 text-slate-400 hover:text-white border border-slate-800'
              }`}
            >
              <Icon className="w-4 h-4" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* OVERVIEW */}
      {subTab === 'overview' && status && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3">
            {[
              { label: 'Recibidas', val: status.received, cls: 'text-cyan-400' },
              { label: 'Aceptadas', val: status.accepted, cls: 'text-emerald-400' },
              { label: 'Duplicadas', val: status.deduplicated, cls: 'text-amber-400' },
              { label: 'Bucles evitados', val: status.loop_prevented, cls: 'text-purple-400' },
              { label: 'Exportadas', val: status.export_stats.exported, cls: 'text-blue-400' },
              { label: 'Incidentes XDR', val: status.correlated_incidents, cls: 'text-rose-400' },
            ].map(k => (
              <div key={k.label} className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                <div className="text-xs text-slate-400">{k.label}</div>
                <div className={`text-2xl font-bold font-mono mt-1 ${k.cls}`}>{k.val}</div>
              </div>
            ))}
          </div>

          <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="text-sm text-slate-300 space-y-1">
                <div>Generación configurada / detectada: <span className="font-mono text-white">{status.generation} / {status.detected_generation || 'unknown'}</span></div>
                <div className="text-xs text-slate-400">
                  Última ingesta: {status.last_ingest_at ? new Date(status.last_ingest_at).toLocaleString() : '—'} ·
                  Última exportación: {status.export_stats.last_export_at ? new Date(status.export_stats.last_export_at).toLocaleString() : '—'} ·
                  Última sync: {status.last_sync_at ? new Date(status.last_sync_at).toLocaleString() : '—'}
                </div>
              </div>
              {isAdmin && (
                <div className="flex flex-wrap gap-2">
                  <button onClick={handleTest} disabled={busy !== null} className="px-3 py-2 text-xs rounded-lg bg-slate-800 border border-slate-600 hover:bg-slate-700 disabled:opacity-50">
                    {busy === 'test' ? 'Probando...' : 'Probar conectividad'}
                  </button>
                  <button onClick={handleValidateCreds} disabled={busy !== null} className="px-3 py-2 text-xs rounded-lg bg-slate-800 border border-slate-600 hover:bg-slate-700 disabled:opacity-50">
                    {busy === 'validate' ? 'Validando...' : 'Validar credenciales'}
                  </button>
                  <button onClick={handleSync} disabled={busy !== null} className="px-3 py-2 text-xs rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white disabled:opacity-50">
                    {busy === 'sync' ? 'Sincronizando...' : 'Sincronizar ahora'}
                  </button>
                </div>
              )}
            </div>

            {connReport && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-800">
                {[
                  { title: 'Wazuh Manager API', data: connReport.manager },
                  { title: 'Wazuh Indexer API', data: connReport.indexer },
                ].map(item => (
                  <div key={item.title} className="bg-slate-950/60 border border-slate-800 rounded-lg p-4 text-xs space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-sm text-white">{item.title}</span>
                      {item.data.auth_ok ? (
                        <span className="flex items-center gap-1 text-emerald-400"><CheckCircle2 className="w-3.5 h-3.5" /> OK ({item.data.latency_ms} ms)</span>
                      ) : (
                        <span className="flex items-center gap-1 text-slate-400"><XCircle className="w-3.5 h-3.5" /> {item.data.enabled ? 'Error' : 'Desactivado'}</span>
                      )}
                    </div>
                    {item.data.version && <div className="text-slate-300">Versión: <span className="font-mono">{item.data.version}</span> ({item.data.generation})</div>}
                    {item.data.error && <div className="text-red-400 break-words">{item.data.error}</div>}
                    {item.data.indices && item.data.indices.length > 0 && (
                      <div className="space-y-1 pt-1">
                        {item.data.indices.map(idx => (
                          <div key={idx.pattern} className="flex justify-between font-mono text-[11px]">
                            <span className="text-slate-400">{idx.pattern}</span>
                            <span className={idx.exists ? 'text-emerald-400' : 'text-amber-400'}>
                              {idx.exists ? `${idx.matches?.length || 0} índice(s)` : idx.error ? 'error' : 'no existe'}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <h3 className="text-sm font-semibold mb-3">Últimos intercambios</h3>
              <div className="space-y-1.5 max-h-60 overflow-y-auto text-xs font-mono">
                {(status.recent_exchanges || []).map((ex, i) => (
                  <div key={i} className="flex items-center justify-between gap-2 bg-slate-950/60 px-2.5 py-1.5 rounded">
                    <span className="text-slate-400 shrink-0">{new Date(ex.timestamp).toLocaleTimeString()}</span>
                    <span className="text-cyan-300 shrink-0">[{ex.direction}]</span>
                    <span className="text-slate-200 truncate flex-1">{ex.summary}</span>
                    <span className={ex.status === 'ok' ? 'text-emerald-400' : 'text-red-400'}>{ex.status}</span>
                  </div>
                ))}
                {(!status.recent_exchanges || status.recent_exchanges.length === 0) && (
                  <div className="text-slate-500 py-4 text-center">Sin intercambios registrados todavía.</div>
                )}
              </div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <h3 className="text-sm font-semibold mb-3 flex items-center gap-1.5"><AlertTriangle className="w-4 h-4 text-amber-400" /> Errores recientes</h3>
              <div className="space-y-1.5 max-h-60 overflow-y-auto text-xs font-mono">
                {(status.recent_errors || []).map((err, i) => (
                  <div key={i} className="text-red-300 bg-red-950/30 border border-red-900/40 px-2.5 py-1.5 rounded break-words">{err}</div>
                ))}
                {(!status.recent_errors || status.recent_errors.length === 0) && (
                  <div className="text-slate-500 py-4 text-center">Sin errores registrados.</div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* CONFIG */}
      {subTab === 'config' && config && (
        <div className="space-y-5">
          {revealedSecret && (
            <div className="bg-amber-950/40 border border-amber-500/50 rounded-xl p-4 text-xs space-y-2">
              <div className="font-semibold text-amber-200">Nuevo {revealedSecret.kind} (copiar ahora, no volverá a mostrarse):</div>
              <div className="flex items-center gap-2">
                <code className="flex-1 bg-slate-950 px-3 py-2 rounded font-mono text-amber-100 break-all">{revealedSecret.value}</code>
                <button
                  onClick={() => {
                    navigator.clipboard?.writeText(revealedSecret.value);
                    notify('Copiado al portapapeles', 'success');
                  }}
                  className="p-2 rounded bg-amber-600 hover:bg-amber-500 text-white"
                >
                  <Copy className="w-4 h-4" />
                </button>
              </div>
            </div>
          )}

          <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-base font-semibold">Credenciales dedicadas de Ingesta (Wazuh → Alcazaba)</h3>
              <span className="text-xs px-2.5 py-1 rounded bg-slate-950 border border-slate-800 text-slate-300">
                Almacenamiento cifrado: {config.storage_mode === 'postgres' ? 'PostgreSQL (AES-256-GCM)' : 'Archivo local (AES-256-GCM)'}
              </span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3 space-y-2">
                <div className="flex justify-between">
                  <span className="font-semibold text-white">Token de Ingesta (`X-Wazuh-Token`)</span>
                  <span className="font-mono text-emerald-400">{config.ingest_token_set ? config.ingest_token_mask : 'Sin configurar'}</span>
                </div>
                {isAdmin && (
                  <div className="flex gap-2">
                    <button onClick={() => handleRotate('ingest_token')} disabled={busy !== null} className="px-2.5 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white">Rotar / Generar</button>
                    <button onClick={() => handleRevoke('ingest_token')} disabled={busy !== null || !config.ingest_token_set} className="px-2.5 py-1.5 rounded bg-slate-800 border border-slate-700 text-red-300 disabled:opacity-40">Revocar</button>
                  </div>
                )}
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3 space-y-2">
                <div className="flex justify-between">
                  <span className="font-semibold text-white">Secreto HMAC (`X-Wazuh-Signature`)</span>
                  <span className="font-mono text-emerald-400">{config.ingest_hmac_secret_set ? config.ingest_hmac_secret_mask : 'Sin configurar'}</span>
                </div>
                {isAdmin && (
                  <div className="flex gap-2">
                    <button onClick={() => handleRotate('hmac')} disabled={busy !== null} className="px-2.5 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white">Rotar / Generar</button>
                    <button onClick={() => handleRevoke('hmac')} disabled={busy !== null || !config.ingest_hmac_secret_set} className="px-2.5 py-1.5 rounded bg-slate-800 border border-slate-700 text-red-300 disabled:opacity-40">Revocar</button>
                  </div>
                )}
              </div>
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 space-y-4 text-xs">
            <div className="flex flex-wrap gap-4 items-center">
              <label className="flex items-center gap-2 font-semibold text-sm text-white">
                <input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} />
                Habilitar integración Wazuh
              </label>
              <label className="flex items-center gap-2">
                Generación:
                <select value={generation} onChange={e => setGeneration(e.target.value)} className="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white">
                  <option value="auto">Automática (4.x / 5.x)</option>
                  <option value="4.x">Wazuh 4.x</option>
                  <option value="5.x">Wazuh 5.x</option>
                </select>
              </label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={ingestEnabled} onChange={e => setIngestEnabled(e.target.checked)} /> Ingesta</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={exportEnabled} onChange={e => setExportEnabled(e.target.checked)} /> Exportación</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={corrEnabled} onChange={e => setCorrEnabled(e.target.checked)} /> Correlación</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={enrichEnabled} onChange={e => setEnrichEnabled(e.target.checked)} /> Enriquecimiento</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={requireHMAC} onChange={e => setRequireHMAC(e.target.checked)} /> Exigir HMAC</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={apiPullEnabled} onChange={e => setApiPullEnabled(e.target.checked)} /> API Pull periódico</label>
              <label className="flex items-center gap-2 text-amber-300"><input type="checkbox" checked={activeRespEnabled} onChange={e => setActiveRespEnabled(e.target.checked)} /> Active Response (Wazuh)</label>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-800">
              <div className="space-y-2">
                <label className="flex items-center gap-2 font-semibold text-white"><input type="checkbox" checked={managerEnabled} onChange={e => setManagerEnabled(e.target.checked)} /> Manager API</label>
                <input value={managerURL} onChange={e => setManagerURL(e.target.value)} placeholder="https://wazuh-manager:55000" className="w-full px-3 py-2 rounded bg-slate-950 border border-slate-700 font-mono" />
                <input value={managerUser} onChange={e => setManagerUser(e.target.value)} placeholder="Usuario API (ej. wazuh-wui)" className="w-full px-3 py-2 rounded bg-slate-950 border border-slate-700" />
                <input type="password" value={managerPass} onChange={e => setManagerPass(e.target.value)} placeholder={config.manager_password_set ? `Configurada (${config.manager_password_mask}) — dejar vacío para mantener` : 'Contraseña Manager API'} className="w-full px-3 py-2 rounded bg-slate-950 border border-slate-700 font-mono" />
              </div>

              <div className="space-y-2">
                <label className="flex items-center gap-2 font-semibold text-white"><input type="checkbox" checked={indexerEnabled} onChange={e => setIndexerEnabled(e.target.checked)} /> Indexer API (OpenSearch)</label>
                <input value={indexerURL} onChange={e => setIndexerURL(e.target.value)} placeholder="https://wazuh-indexer:9200" className="w-full px-3 py-2 rounded bg-slate-950 border border-slate-700 font-mono" />
                <input value={indexerUser} onChange={e => setIndexerUser(e.target.value)} placeholder="Usuario Indexer" className="w-full px-3 py-2 rounded bg-slate-950 border border-slate-700" />
                <input type="password" value={indexerPass} onChange={e => setIndexerPass(e.target.value)} placeholder={config.indexer_password_set ? `Configurada (${config.indexer_password_mask}) — dejar vacío para mantener` : 'Contraseña Indexer API'} className="w-full px-3 py-2 rounded bg-slate-950 border border-slate-700 font-mono" />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-2 border-t border-slate-800">
              <div><label className="text-slate-400">Índice 4.x alertas</label><input value={alertsPattern} onChange={e => setAlertsPattern(e.target.value)} className="w-full mt-1 px-3 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono" /></div>
              <div><label className="text-slate-400">Índice 5.x eventos/findings</label><input value={v5Pattern} onChange={e => setV5Pattern(e.target.value)} className="w-full mt-1 px-3 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono" /></div>
              <div><label className="text-slate-400">Índice vulnerabilidades</label><input value={vulnsPattern} onChange={e => setVulnsPattern(e.target.value)} className="w-full mt-1 px-3 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono" /></div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-2 border-t border-slate-800">
              <div><label className="text-slate-400">JSONL Exportación</label><input value={exportJSONL} onChange={e => setExportJSONL(e.target.value)} className="w-full mt-1 px-3 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono" /></div>
              <div><label className="text-slate-400">Webhook opcional</label><input value={exportWebhook} onChange={e => setExportWebhook(e.target.value)} placeholder="https://..." className="w-full mt-1 px-3 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono" /></div>
              <div className="flex gap-2">
                <div className="flex-1"><label className="text-slate-400">Nivel mín. ingesta</label><input type="number" min={0} max={16} value={ingestMinLevel} onChange={e => setIngestMinLevel(Number(e.target.value))} className="w-full mt-1 px-3 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono" /></div>
                <div className="flex-1">
                  <label className="text-slate-400">Sev. mín. export</label>
                  <select value={exportMinSev} onChange={e => setExportMinSev(e.target.value)} className="w-full mt-1 px-2 py-1.5 rounded bg-slate-950 border border-slate-700">
                    <option value="low">low</option><option value="medium">medium</option><option value="high">high</option><option value="critical">critical</option>
                  </select>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-2 border-t border-slate-800">
              <div><label className="text-slate-400">CA PEM ({config.tls_ca_cert_set ? 'configurado' : 'opcional'})</label><textarea value={caPEM} onChange={e => setCaPEM(e.target.value)} rows={2} placeholder="-----BEGIN CERTIFICATE-----" className="w-full mt-1 px-2 py-1 rounded bg-slate-950 border border-slate-700 font-mono text-[10px]" /></div>
              <div><label className="text-slate-400">Client Cert mTLS ({config.tls_client_cert_set ? 'configurado' : 'opcional'})</label><textarea value={clientCertPEM} onChange={e => setClientCertPEM(e.target.value)} rows={2} placeholder="-----BEGIN CERTIFICATE-----" className="w-full mt-1 px-2 py-1 rounded bg-slate-950 border border-slate-700 font-mono text-[10px]" /></div>
              <div><label className="text-slate-400">Client Key mTLS ({config.tls_client_key_set ? 'configurada' : 'opcional'})</label><textarea value={clientKeyPEM} onChange={e => setClientKeyPEM(e.target.value)} rows={2} placeholder="-----BEGIN PRIVATE KEY-----" className="w-full mt-1 px-2 py-1 rounded bg-slate-950 border border-slate-700 font-mono text-[10px]" /></div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800">
              <div className="flex gap-4">
                <label className="flex items-center gap-2 text-amber-300"><input type="checkbox" checked={skipVerify} onChange={e => setSkipVerify(e.target.checked)} /> Omitir verificación TLS (solo lab)</label>
                <label className="flex items-center gap-2 text-amber-300"><input type="checkbox" checked={allowLoopback} onChange={e => setAllowLoopback(e.target.checked)} /> Permitir loopback (solo lab)</label>
              </div>
              {isAdmin && (
                <button onClick={() => handleSaveConfig()} disabled={busy !== null} className="flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-medium disabled:opacity-50">
                  <Save className="w-4 h-4" /> {busy === 'save' ? 'Guardando...' : 'Guardar configuración'}
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* AGENTS & MAPPING */}
      {subTab === 'agents' && (
        <div className="space-y-4">
          {isAdmin && (
            <div className="bg-slate-900 border border-slate-700 rounded-xl p-4 flex flex-wrap gap-3 items-end text-xs">
              <div><label className="text-slate-400 block mb-1">ID Agente Wazuh</label><input value={mapAgentID} onChange={e => setMapAgentID(e.target.value)} placeholder="001" className="px-3 py-2 rounded bg-slate-950 border border-slate-700 font-mono" /></div>
              <div className="flex-1 min-w-[200px]">
                <label className="text-slate-400 block mb-1">Endpoint AlcazabaEDR</label>
                <select value={mapHostID} onChange={e => setMapHostID(e.target.value)} className="w-full px-3 py-2 rounded bg-slate-950 border border-slate-700">
                  <option value="">Selecciona un host...</option>
                  {agents.map(a => <option key={a.hostId} value={a.hostId}>{a.hostname} ({a.hostId})</option>)}
                </select>
              </div>
              <button onClick={handleSaveMapping} disabled={busy !== null || !mapAgentID || !mapHostID} className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white disabled:opacity-50">Vincular</button>
            </div>
          )}

          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-950/60 text-slate-400 uppercase text-[11px]">
                <tr>
                  <th className="p-3">Wazuh ID</th><th className="p-3">Nombre</th><th className="p-3">IP</th>
                  <th className="p-3">Estado</th><th className="p-3">Host Alcazaba</th><th className="p-3">Método</th><th className="p-3"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {wAgents.map(a => (
                  <tr key={`${a.wazuh_agent_id}-${a.wazuh_agent_name}`} className="hover:bg-slate-800/40">
                    <td className="p-3 font-mono text-cyan-300">{a.wazuh_agent_id || '—'}</td>
                    <td className="p-3 text-white">{a.wazuh_agent_name}</td>
                    <td className="p-3 font-mono text-slate-300">{a.wazuh_agent_ip || '—'}</td>
                    <td className="p-3">{a.wazuh_status || 'observado'}</td>
                    <td className="p-3 font-mono text-emerald-300">{a.alcazaba_host_id}</td>
                    <td className="p-3"><span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300">{a.match_method}</span></td>
                    <td className="p-3 text-right">
                      {isAdmin && a.match_method === 'manual' && (
                        <button onClick={async () => { await deleteWazuhMapping(a.wazuh_agent_id); loadAll(); }} className="text-red-400 hover:text-red-300"><Trash2 className="w-3.5 h-3.5" /></button>
                      )}
                    </td>
                  </tr>
                ))}
                {wAgents.length === 0 && (
                  <tr><td colSpan={7} className="p-6 text-center text-slate-500">Sin agentes Wazuh observados aún. Ejecuta una sincronización o envía alertas.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* INCIDENTS & SOAR */}
      {subTab === 'incidents' && (
        <div className="space-y-5">
          <div className="space-y-3">
            {incidents.map(inc => (
              <div key={inc.incident_id} className="bg-slate-900 border border-slate-700 rounded-xl p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-rose-500/20 text-rose-300 border border-rose-500/40">{inc.severity}</span>
                    <span className="font-semibold text-white text-sm">{inc.title}</span>
                  </div>
                  <div className="text-xs font-mono text-slate-400">{inc.host_id} · {inc.correlation_rule}</div>
                </div>
                <p className="text-xs text-slate-300">{inc.explanation}</p>
                {inc.shared_entities && inc.shared_entities.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {inc.shared_entities.map(ent => (
                      <span key={ent} className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-cyan-300">{ent}</span>
                    ))}
                  </div>
                )}
                <div className="space-y-1.5 pt-2 border-t border-slate-800">
                  {inc.timeline.map(ev => (
                    <div key={ev.id} className="flex items-center gap-2 text-xs">
                      <span className="font-mono text-slate-500 shrink-0">{new Date(ev.timestamp).toLocaleTimeString()}</span>
                      <span className={`px-1.5 py-0.5 rounded text-[10px] uppercase font-semibold shrink-0 ${
                        ev.platform === 'wazuh' ? 'bg-cyan-500/20 text-cyan-300' : 'bg-emerald-500/20 text-emerald-300'
                      }`}>{ev.platform}</span>
                      <span className="text-slate-200 truncate">{ev.title}</span>
                    </div>
                  ))}
                </div>
              </div>
            ))}
            {incidents.length === 0 && (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 text-center text-sm text-slate-500">
                No hay incidentes correlacionados Alcazaba + Wazuh todavía.
              </div>
            )}
          </div>

          {/* Coordinated Response Panel */}
          <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 space-y-3 text-xs">
            <h3 className="text-sm font-semibold flex items-center gap-2"><ShieldAlert className="w-4 h-4 text-amber-400" /> Respuesta Coordinada (simulación por defecto)</h3>
            <div className="grid grid-cols-1 md:grid-cols-5 gap-2">
              <select value={actHost} onChange={e => setActHost(e.target.value)} className="px-2 py-2 rounded bg-slate-950 border border-slate-700">
                <option value="">Host...</option>
                {agents.map(a => <option key={a.hostId} value={a.hostId}>{a.hostname}</option>)}
              </select>
              <select value={actPlatform} onChange={e => setActPlatform(e.target.value as 'alcazaba' | 'wazuh' | 'both')} className="px-2 py-2 rounded bg-slate-950 border border-slate-700">
                <option value="alcazaba">AlcazabaEDR</option>
                <option value="wazuh">Wazuh Active Response</option>
                <option value="both">Ambas plataformas</option>
              </select>
              <select value={actType} onChange={e => setActType(e.target.value)} className="px-2 py-2 rounded bg-slate-950 border border-slate-700">
                <option value="isolate">isolate</option>
                <option value="unisolate">unisolate</option>
                <option value="terminate">terminate</option>
                <option value="quarantine">quarantine</option>
                <option value="block">block</option>
              </select>
              <input value={actTarget} onChange={e => setActTarget(e.target.value)} placeholder="Target (host/PID/IP/ruta)" className="px-2 py-2 rounded bg-slate-950 border border-slate-700 font-mono" />
              <input value={actReason} onChange={e => setActReason(e.target.value)} placeholder="Justificación" className="px-2 py-2 rounded bg-slate-950 border border-slate-700" />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-2 text-amber-300">
                <input type="checkbox" checked={actConfirmed} onChange={e => setActConfirmed(e.target.checked)} />
                Confirmar ejecución real (desmarcado = dry-run)
              </label>
              <button onClick={handleAction} disabled={busy !== null || !actHost || !actTarget || currentUser?.role === 'viewer'} className="flex items-center gap-1.5 px-4 py-2 rounded bg-amber-600 hover:bg-amber-500 text-white disabled:opacity-50">
                <Play className="w-3.5 h-3.5" /> {actConfirmed ? 'Ejecutar acción' : 'Simular (dry-run)'}
              </button>
            </div>
            {audit.length > 0 && (
              <div className="pt-2 border-t border-slate-800 max-h-40 overflow-y-auto space-y-1 font-mono text-[11px]">
                {audit.map(r => (
                  <div key={r.audit_id} className="flex justify-between gap-2 bg-slate-950/60 px-2 py-1 rounded">
                    <span className="text-slate-400">{new Date(r.created_at).toLocaleTimeString()}</span>
                    <span className="text-white">{r.action} → {r.target_platform}</span>
                    <span className={r.status === 'completed' ? 'text-emerald-400' : r.status === 'dry_run' ? 'text-amber-300' : 'text-red-400'}>{r.status}</span>
                    <span className="text-slate-300 truncate flex-1">{r.message}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
