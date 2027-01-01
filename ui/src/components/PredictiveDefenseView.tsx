"use client";

import React, { useEffect, useState } from 'react';
import {
  Radar, ShieldAlert, GitBranch, Bot, Eye, Activity, RefreshCw,
  CheckCircle2, AlertTriangle, Play, Save, RotateCcw, ShieldCheck, FlaskConical, Globe, Trash2
} from 'lucide-react';
import { apiFetch } from '@/lib/api';
import type { Agent } from '@/lib/types';

type Section = 'posture' | 'exposures' | 'paths' | 'adversary' | 'deception' | 'aisoc' | 'drills' | 'geoblock';

interface PostureSummary {
  vulnerabilities?: Record<string, number>;
  attack_paths?: number;
  surface_hosts?: number;
  surface_drifts?: number;
  adversary?: number;
  decoys_active?: number;
  decoy_hits?: number;
  aisoc?: {
    llm_enabled?: boolean;
    llm_model?: string;
    llm_endpoint?: string;
    deterministic_plane?: string;
    agent_count?: number;
    owasp_guardrails?: string;
  };
}

interface DrillScenario {
  id: string;
  title: string;
  category: string;
  mitre: string;
  description: string;
  target_os: string;
}

interface DrillResult {
  scenario_id: string;
  title: string;
  category: string;
  mitre: string;
  events_sent: number;
  alerts_triggered: number;
  rule_ids?: string[];
  predictive_hits?: string[];
  passed: boolean;
  duration_ms: number;
}

async function parseJsonSafe(res: Response): Promise<Record<string, unknown>> {
  const txt = await res.text();
  if (!txt) return {};
  try {
    return JSON.parse(txt) as Record<string, unknown>;
  } catch {
    return { error: `HTTP ${res.status}: ${txt.slice(0, 160)}` };
  }
}

export function PredictiveDefenseView({ agents = [], onOpenDrills }: { agents?: Agent[]; onOpenDrills?: () => void }) {
  const [section, setSection] = useState<Section>('posture');
  const [loading, setLoading] = useState(false);
  const [posture, setPosture] = useState<PostureSummary | null>(null);
  const [exposures, setExposures] = useState<Array<Record<string, unknown>>>([]);
  const [drifts, setDrifts] = useState<Array<Record<string, unknown>>>([]);
  const [radarRecs, setRadarRecs] = useState<Array<Record<string, unknown>>>([]);
  const [mitigations, setMitigations] = useState<Array<Record<string, unknown>>>([]);
  const [paths, setPaths] = useState<Array<Record<string, unknown>>>([]);
  const [advFindings, setAdvFindings] = useState<Array<Record<string, unknown>>>([]);
  const [decoys, setDecoys] = useState<Array<Record<string, unknown>>>([]);
  const [interactions, setInteractions] = useState<Array<Record<string, unknown>>>([]);
  const [aisocStatus, setAisocStatus] = useState<Record<string, unknown> | null>(null);
  const [investigations, setInvestigations] = useState<Array<Record<string, unknown>>>([]);

  // LLM Config State
  const [llmEnabled, setLlmEnabled] = useState(false);
  const [llmEndpoint, setLlmEndpoint] = useState('http://host.docker.internal:11434/v1');
  const [llmModel, setLlmModel] = useState('llama3.1:8b');
  const [llmApiKey, setLlmApiKey] = useState('');
  const [llmApiKeySet, setLlmApiKeySet] = useState(false);
  const [llmMsg, setLlmMsg] = useState<string | null>(null);
  const [savingLLM, setSavingLLM] = useState(false);

  // Drill State
  const [scenarios, setScenarios] = useState<DrillScenario[]>([]);
  const [drillResults, setDrillResults] = useState<DrillResult[]>([]);
  const [runningDrill, setRunningDrill] = useState<string | null>(null);
  const [drillSummary, setDrillSummary] = useState<string | null>(null);

  // Geo-Blocking & SSH Alerts State
  const [sshAlertsEnabled, setSshAlertsEnabled] = useState(true);
  const [geoCountries, setGeoCountries] = useState<Array<{ code: string; name: string }>>([]);
  const [geoPolicies, setGeoPolicies] = useState<Array<Record<string, unknown>>>([]);
  const [geoHost, setGeoHost] = useState('*');
  const [geoSelected, setGeoSelected] = useState<string[]>(['RU']);
  const [geoDir, setGeoDir] = useState<'in' | 'out' | 'both'>('both');
  const [geoPort, setGeoPort] = useState(0);
  const [geoProto, setGeoProto] = useState<'any' | 'tcp' | 'udp'>('any');
  const [geoMsg, setGeoMsg] = useState<string | null>(null);
  const [savingGeo, setSavingGeo] = useState(false);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [p, ex, dr, rd, mit, ap, ad, dc, ai, aicfg, aiinv, dsc, gc, gp, ssh] = await Promise.all([
        apiFetch('/predictive/posture').then(r => r.ok ? r.json() : null),
        apiFetch('/predictive/exposures').then(r => r.ok ? r.json() : null),
        apiFetch('/predictive/surface/drift').then(r => r.ok ? r.json() : null),
        apiFetch('/predictive/radar').then(r => r.ok ? r.json() : null),
        apiFetch('/predictive/mitigations').then(r => r.ok ? r.json() : null),
        apiFetch('/predictive/attack-paths').then(r => r.ok ? r.json() : null),
        apiFetch('/predictive/adversary').then(r => r.ok ? r.json() : null),
        apiFetch('/predictive/deception').then(r => r.ok ? r.json() : null),
        apiFetch('/aisoc/status').then(r => r.ok ? r.json() : null),
        apiFetch('/aisoc/config').then(r => r.ok ? r.json() : null),
        apiFetch('/aisoc/investigations').then(r => r.ok ? r.json() : null),
        apiFetch('/predictive/drill/scenarios').then(r => r.ok ? r.json() : null),
        apiFetch('/geoblock/countries').then(r => r.ok ? r.json() : null),
        apiFetch('/geoblock/policies').then(r => r.ok ? r.json() : null),
        apiFetch('/settings/ssh-alerts').then(r => r.ok ? r.json() : null),
      ]);
      if (p) setPosture(p);
      setExposures(ex?.exposures || []);
      setDrifts(dr?.drifts || []);
      setRadarRecs(rd?.recommendations || []);
      setMitigations(mit?.mitigations || []);
      setPaths(ap?.paths || []);
      setAdvFindings(ad?.findings || []);
      setDecoys(dc?.decoys || []);
      setInteractions(dc?.interactions || []);
      if (ai) setAisocStatus(ai);
      if (aicfg) {
        setLlmEnabled(Boolean(aicfg.enabled));
        if (aicfg.endpoint_url) setLlmEndpoint(String(aicfg.endpoint_url));
        if (aicfg.model) setLlmModel(String(aicfg.model));
        setLlmApiKeySet(Boolean(aicfg.api_key_set));
      }
      setInvestigations(aiinv?.investigations || []);
      setScenarios(dsc?.scenarios || []);
      setGeoCountries(gc?.countries || []);
      setGeoPolicies(gp?.policies || []);
      if (ssh && typeof ssh.enabled === 'boolean') setSshAlertsEnabled(ssh.enabled);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleSaveLLM = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingLLM(true);
    setLlmMsg(null);
    try {
      const res = await apiFetch('/aisoc/config', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled: llmEnabled,
          endpoint_url: llmEndpoint,
          model: llmModel,
          api_key: llmApiKey,
          timeout_sec: 15,
        }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) {
        setLlmMsg(`Error: ${String(data?.error || res.statusText)}`);
      } else {
        setLlmApiKey('');
        const cfg = (data?.config || {}) as Record<string, unknown>;
        setLlmApiKeySet(Boolean(cfg.api_key_set));
        setAisocStatus((data?.aisoc || null) as Record<string, unknown> | null);
        setLlmMsg('Configuración LLM guardada y aplicada.');
        await loadAll();
      }
    } catch (err) {
      setLlmMsg(`Error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSavingLLM(false);
    }
  };

  const handleRunDrill = async (scenario: string) => {
    setRunningDrill(scenario);
    setDrillSummary(null);
    try {
      const res = await apiFetch('/predictive/drill/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) {
        setDrillSummary(`Error: ${String(data?.error || res.statusText)}`);
      } else {
        setDrillResults((data.results || []) as DrillResult[]);
        setDrillSummary(`Resultado: ${String(data.passed)}/${String(data.total_scenarios)} PASS • ${String(data.total_alerts)} alerta(s) reales disparadas`);
        await loadAll();
      }
    } finally {
      setRunningDrill(null);
    }
  };

  const handleMitigationAction = async (id: string, action: 'approve' | 'rollback') => {
    await apiFetch(`/predictive/mitigations/${encodeURIComponent(id)}/${action}`, { method: 'POST' });
    await loadAll();
  };

  const handleToggleSSHAlerts = async (enabled: boolean) => {
    const res = await apiFetch('/settings/ssh-alerts', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    });
    if (res.ok) {
      setSshAlertsEnabled(enabled);
      setGeoMsg(enabled ? 'Avisos SSH entrantes y salientes ACTIVADOS.' : 'Avisos SSH desactivados.');
    }
  };

  const toggleGeoCountry = (code: string) => {
    setGeoSelected(prev => prev.includes(code) ? prev.filter(c => c !== code) : [...prev, code]);
  };

  const handleCreateGeoPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (geoSelected.length === 0) {
      setGeoMsg('Selecciona al menos un país.');
      return;
    }
    setSavingGeo(true);
    setGeoMsg(null);
    try {
      const res = await apiFetch('/geoblock/policies', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          host_id: geoHost,
          country_codes: geoSelected,
          direction: geoDir,
          port: Number(geoPort) || 0,
          protocol: geoProto,
        }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) {
        setGeoMsg(`Error: ${String(data?.error || res.statusText)}`);
      } else {
        const pol = (data.policy || {}) as Record<string, unknown>;
        setGeoMsg(`Política aplicada (${String(pol.cidr_count || 0)} bloques CIDR, ${String(data.hosts_synced || 0)} equipo(s) sincronizados).`);
        await loadAll();
      }
    } catch (err) {
      setGeoMsg(`Error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSavingGeo(false);
    }
  };

  const handleDeleteGeoPolicy = async (id: string) => {
    const res = await apiFetch(`/geoblock/policies/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (res.ok) {
      setGeoMsg('Política eliminada y reglas de firewall actualizadas.');
      await loadAll();
    }
  };

  const tabs: { id: Section; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { id: 'posture', label: 'Threat Radar', icon: Radar },
    { id: 'exposures', label: 'Exposures & Drift', icon: ShieldAlert },
    { id: 'paths', label: 'Attack Paths', icon: GitBranch },
    { id: 'adversary', label: 'AI Adversary', icon: Activity },
    { id: 'deception', label: 'Deception Center', icon: Eye },
    { id: 'aisoc', label: 'AI SOC & LLM', icon: Bot },
    { id: 'geoblock', label: 'Geo-Bloqueo & SSH', icon: Globe },
    { id: 'drills', label: 'Simulacros', icon: FlaskConical },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-2">
            <Radar className="w-6 h-6 text-cyan-400" />
            Defensa Predictiva &amp; XDR
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Exposición contextual (CES), rutas de ataque, detección de reconocimiento automatizado, engaño, AI SOC y batería de simulacros.
          </p>
        </div>
        <button
          onClick={loadAll}
          disabled={loading}
          className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm text-slate-200 flex items-center gap-2 border border-slate-700"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          Actualizar
        </button>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
        {[
          { label: 'Exposiciones', val: posture?.vulnerabilities?.total_exposures ?? 0, color: 'text-amber-400' },
          { label: 'Rutas abiertas', val: posture?.attack_paths ?? 0, color: 'text-red-400' },
          { label: 'Drift superficie', val: posture?.surface_drifts ?? 0, color: 'text-cyan-400' },
          { label: 'AI Adversary', val: posture?.adversary ?? 0, color: 'text-orange-400' },
          { label: 'Señuelos activos', val: posture?.decoys_active ?? 0, color: 'text-purple-400' },
          { label: 'Agentes AI SOC', val: posture?.aisoc?.agent_count ?? 9, color: 'text-emerald-400' },
        ].map(k => (
          <div key={k.label} className="bg-slate-900/70 border border-slate-800 rounded-xl p-3">
            <div className="text-xs text-slate-400">{k.label}</div>
            <div className={`text-2xl font-bold mt-1 ${k.color}`}>{k.val}</div>
          </div>
        ))}
      </div>

      {/* Sub-navigation */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {tabs.map(t => {
          const Icon = t.icon;
          const active = section === t.id;
          return (
            <button
              key={t.id}
              onClick={() => setSection(t.id)}
              className={`px-3 py-1.5 rounded-lg text-sm flex items-center gap-1.5 transition-colors ${
                active ? 'bg-cyan-600 text-white' : 'bg-slate-900 text-slate-400 hover:text-white border border-slate-800'
              }`}
            >
              <Icon className="w-4 h-4" />
              {t.label}
            </button>
          );
        })}
      </div>

      {section === 'posture' && (
        <div className="space-y-4">
          <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="font-semibold text-white">Recomendaciones priorizadas del Threat Radar</h3>
            {radarRecs.length === 0 ? (
              <div className="text-sm text-slate-400 flex items-center gap-2 py-4">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                Sin convergencias críticas activas. Prueba la pestaña <b>Simulacros</b> para validar el ecosistema completo.
              </div>
            ) : (
              radarRecs.map((rec, i) => (
                <div key={String(rec.id || i)} className="bg-slate-950/60 border border-slate-800 rounded-lg p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-white">{String(rec.title)}</span>
                    <span className="text-xs px-2 py-0.5 rounded bg-red-900/40 text-red-300 uppercase">{String(rec.priority)}</span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1">{String(rec.corrective_action)}</p>
                </div>
              ))
            )}
          </div>

          <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="font-semibold text-white">Mitigaciones Preventivas Reversibles</h3>
            {mitigations.length === 0 ? (
              <p className="text-sm text-slate-400">Sin mitigaciones propuestas.</p>
            ) : (
              mitigations.map((m, i) => (
                <div key={String(m.id || i)} className="bg-slate-950/60 border border-slate-800 rounded-lg p-3 flex flex-wrap items-center justify-between gap-3">
                  <div className="text-xs">
                    <div className="font-medium text-white">{String(m.host_id)} — {String(m.action_kind)}</div>
                    <div className="text-slate-400 mt-0.5">{String(m.reason)} • Estado: <span className="text-cyan-300">{String(m.status)}</span></div>
                  </div>
                  <div className="flex gap-2">
                    {m.status === 'proposed' && (
                      <button
                        onClick={() => handleMitigationAction(String(m.id), 'approve')}
                        className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-xs text-white flex items-center gap-1"
                      >
                        <ShieldCheck className="w-3.5 h-3.5" /> Aprobar
                      </button>
                    )}
                    {m.status === 'active' && (
                      <button
                        onClick={() => handleMitigationAction(String(m.id), 'rollback')}
                        className="px-2.5 py-1 rounded bg-amber-600 hover:bg-amber-700 text-xs text-white flex items-center gap-1"
                      >
                        <RotateCcw className="w-3.5 h-3.5" /> Revertir
                      </button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {section === 'exposures' && (
        <div className="space-y-4">
          <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-semibold text-white">Exposición Contextual de Vulnerabilidades (CES 0–100)</h3>
            {exposures.length === 0 ? (
              <p className="text-sm text-slate-400 py-2">Sin exposiciones activas correlacionadas aún.</p>
            ) : (
              exposures.map((e, i) => {
                const adv = (e.advisory || {}) as Record<string, unknown>;
                const ctx = (e.context || {}) as Record<string, unknown>;
                const ces = (e.ces || {}) as Record<string, unknown>;
                return (
                  <div key={String(e.id || i)} className="text-xs bg-slate-950/60 border border-slate-800 rounded p-3 flex flex-wrap justify-between gap-2">
                    <div>
                      <span className="font-semibold text-white">{String(adv.cve_id || '')}</span>
                      <span className="text-slate-400"> • {String(ctx.host_id || '')} • {String(ctx.package_name || '')} {String(ctx.package_version || '')}</span>
                    </div>
                    <span className="text-amber-300 font-semibold">CES {String(ces.score ?? 0)} ({String(ces.severity || '')})</span>
                  </div>
                );
              })
            )}
          </div>

          <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-semibold text-white">Drift de Superficie, Secretos (solo metadatos) y Servidores MCP</h3>
            {drifts.length === 0 ? (
              <p className="text-sm text-slate-400 py-2">Sin cambios recientes en la superficie de ataque.</p>
            ) : (
              drifts.map((d, i) => (
                <div key={String(d.id || i)} className="text-xs bg-slate-950/60 border border-slate-800 rounded p-3 flex justify-between gap-2">
                  <span className="text-slate-200">[{String(d.host_id)}] {String(d.summary)}</span>
                  <span className="text-cyan-300 uppercase">{String(d.drift_type)}</span>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {section === 'paths' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-2">
          <h3 className="font-semibold text-white">Grafo de Rutas de Ataque</h3>
          {paths.length === 0 ? (
            <p className="text-sm text-slate-400 py-4">No hay rutas abiertas desde puntos de entrada hacia activos críticos.</p>
          ) : (
            paths.map((p, i) => (
              <div key={String(p.id || i)} className="text-xs bg-slate-950/60 border border-slate-800 rounded p-3">
                <div className="font-mono text-cyan-300">{String(p.explanation)}</div>
                <div className="text-slate-400 mt-1">Riesgo: {String(p.risk_score)} | Chokepoint: {String(p.chokepoint || 'n/a')}</div>
              </div>
            ))
          )}
        </div>
      )}

      {section === 'adversary' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-2">
          <h3 className="font-semibold text-white">Reconocimiento Distribuido &amp; Ataques Automatizados</h3>
          {advFindings.length === 0 ? (
            <p className="text-sm text-slate-400 py-4">Sin patrones de reconocimiento adaptativo o kill-chain multi-fase detectados.</p>
          ) : (
            advFindings.map((f, i) => (
              <div key={String(f.id || i)} className="text-xs bg-slate-950/60 border border-slate-800 rounded p-3 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-orange-400 shrink-0" />
                <span>{String(f.target_host_id)} — Fase: {String(f.current_phase)} (Riesgo: {String(f.risk_score)} | Fuentes: {String(f.distinct_sources)})</span>
              </div>
            ))
          )}
        </div>
      )}

      {section === 'deception' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-3">
          <h3 className="font-semibold text-white">Deception Center (Señuelos &amp; Honeytokens sintéticos)</h3>
          {decoys.length === 0 ? (
            <p className="text-sm text-slate-400 py-2">Sin señuelos registrados. Los señuelos nunca contienen credenciales reales.</p>
          ) : (
            decoys.map((d, i) => (
              <div key={String(d.id || i)} className="text-xs bg-slate-950/60 border border-slate-800 rounded p-3 flex justify-between">
                <span>{String(d.host_id)} — {String(d.kind)} ({String(d.path)})</span>
                <span className="text-purple-300 uppercase">{String(d.status)}</span>
              </div>
            ))
          )}
          {interactions.length > 0 && (
            <div className="pt-2 space-y-2">
              <div className="text-xs font-semibold text-red-300 uppercase">Interacciones detectadas</div>
              {interactions.map((it, i) => (
                <div key={String(it.id || i)} className="text-xs bg-red-950/30 border border-red-900/50 rounded p-2.5 text-red-200">
                  {String(it.rationale)}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {section === 'aisoc' && (
        <div className="space-y-4">
          <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="font-semibold text-white">AI SOC Multiagente (RBAC + OWASP ASI01–ASI10)</h3>
            <div className="text-sm text-slate-300 grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-3">
                <div className="text-xs text-slate-400">Plano determinista</div>
                <div className="font-semibold text-emerald-400">{String(aisocStatus?.deterministic_plane || 'always_on')}</div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-3">
                <div className="text-xs text-slate-400">LLM local / externo</div>
                <div className="font-semibold text-cyan-300">
                  {aisocStatus?.llm_enabled ? `Habilitado (${String(aisocStatus?.llm_model || 'modelo')})` : 'Deshabilitado (modo offline seguro)'}
                </div>
              </div>
            </div>
          </div>

          <form onSubmit={handleSaveLLM} className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-white">Configurar LLM local o externo (compatible con OpenAI / Ollama / vLLM)</h3>
              <label className="flex items-center gap-2 text-sm text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={llmEnabled}
                  onChange={e => setLlmEnabled(e.target.checked)}
                  className="rounded border-slate-700"
                />
                Habilitar LLM
              </label>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-sm">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Endpoint URL (base /v1)</label>
                <input
                  type="text"
                  value={llmEndpoint}
                  onChange={e => setLlmEndpoint(e.target.value)}
                  placeholder="http://host.docker.internal:11434/v1"
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Modelo</label>
                <input
                  type="text"
                  value={llmModel}
                  onChange={e => setLlmModel(e.target.value)}
                  placeholder="llama3.1:8b"
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">API Key (opcional{llmApiKeySet ? ' • guardada' : ''})</label>
                <input
                  type="password"
                  value={llmApiKey}
                  onChange={e => setLlmApiKey(e.target.value)}
                  placeholder={llmApiKeySet ? '•••••••• (dejar vacío para mantener)' : 'No necesaria para Ollama local'}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white text-xs"
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="submit"
                disabled={savingLLM}
                className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-700 text-sm text-white flex items-center gap-2 disabled:opacity-50"
              >
                <Save className="w-4 h-4" />
                Guardar configuración
              </button>
              {llmMsg && <span className="text-xs text-slate-300">{llmMsg}</span>}
            </div>
            <p className="text-[11px] text-slate-500">
              También configurable vía variables de entorno en docker-compose: <code>AI_SOC_ENABLED</code>, <code>AI_SOC_LLM_URL</code>, <code>AI_SOC_LLM_MODEL</code>, <code>AI_SOC_LLM_API_KEY</code>. Las evidencias se sanitizan y redactan antes de enviarse.
            </p>
          </form>

          {investigations.length > 0 && (
            <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-2">
              <h3 className="font-semibold text-white">Últimas investigaciones AI SOC</h3>
              {investigations.slice(0, 5).map((inv, i) => (
                <div key={String(inv.id || i)} className="text-xs bg-slate-950/60 border border-slate-800 rounded p-3">
                  <div className="flex justify-between text-cyan-300 font-medium">
                    <span>{String(inv.subject_id)}</span>
                    <span>{String(inv.mode)}</span>
                  </div>
                  <p className="text-slate-300 mt-1">{String(inv.summary)}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {section === 'geoblock' && (
        <div className="space-y-4">
          <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="font-semibold text-white">Avisos en tiempo real de conexiones SSH (Entrantes y Salientes)</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Lanza alerta y notificación sonora en el panel de administrador cada vez que un equipo abre o recibe una conexión SSH (puerto 22). No corta sesiones SSH automáticamente.
              </p>
            </div>
            <label className="flex items-center gap-2 text-sm text-white cursor-pointer">
              <input
                type="checkbox"
                checked={sshAlertsEnabled}
                onChange={e => handleToggleSSHAlerts(e.target.checked)}
                className="rounded border-slate-700"
              />
              {sshAlertsEnabled ? 'Activado' : 'Desactivado'}
            </label>
          </div>

          <form onSubmit={handleCreateGeoPolicy} className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-4">
            <div>
              <h3 className="font-semibold text-white">Bloquear rangos IP por país (Firewall nativo: nftables / Windows Firewall)</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Bloquea tráfico de países concretos por equipo o en toda la flota. La IP del servidor Sentinel y las redes privadas nunca se bloquean.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Equipo objetivo</label>
                <select
                  value={geoHost}
                  onChange={e => setGeoHost(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white"
                >
                  <option value="*">Toda la flota (*)</option>
                  {agents.map(a => (
                    <option key={a.hostId} value={a.hostId}>{a.hostname || a.hostId} ({a.os})</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Dirección</label>
                <select
                  value={geoDir}
                  onChange={e => setGeoDir(e.target.value as 'in' | 'out' | 'both')}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white"
                >
                  <option value="both">Entrante y Saliente</option>
                  <option value="in">Solo Entrante</option>
                  <option value="out">Solo Saliente</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Puerto (0 = todos)</label>
                <input
                  type="number"
                  min={0}
                  max={65535}
                  value={geoPort}
                  onChange={e => setGeoPort(Number(e.target.value))}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Protocolo</label>
                <select
                  value={geoProto}
                  onChange={e => setGeoProto(e.target.value as 'any' | 'tcp' | 'udp')}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-white"
                >
                  <option value="any">Todos (any)</option>
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </div>
            </div>

            <div>
              <div className="text-xs text-slate-400 mb-1.5">Países a bloquear ({geoSelected.length} seleccionados):</div>
              <div className="flex flex-wrap gap-1.5 max-h-40 overflow-y-auto bg-slate-950/50 p-2 rounded-lg border border-slate-800">
                {(geoCountries.length > 0 ? geoCountries : [
                  { code: 'RU', name: 'Rusia' }, { code: 'CN', name: 'China' },
                  { code: 'KP', name: 'Corea del Norte' }, { code: 'IR', name: 'Irán' }, { code: 'BY', name: 'Bielorrusia' },
                ]).map(c => {
                  const sel = geoSelected.includes(c.code);
                  return (
                    <button
                      key={c.code}
                      type="button"
                      onClick={() => toggleGeoCountry(c.code)}
                      className={`px-2 py-1 rounded text-[11px] border transition-colors ${
                        sel ? 'bg-red-600/80 border-red-500 text-white' : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-slate-500'
                      }`}
                    >
                      {c.name} ({c.code})
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="submit"
                disabled={savingGeo}
                className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-700 text-sm text-white flex items-center gap-2 disabled:opacity-50"
              >
                <Globe className="w-4 h-4" />
                {savingGeo ? 'Descargando zonas IP...' : 'Aplicar bloqueo por país'}
              </button>
              {geoMsg && <span className="text-xs text-cyan-300">{geoMsg}</span>}
            </div>
          </form>

          <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-semibold text-white">Políticas de Geo-Bloqueo Activas</h3>
            {geoPolicies.length === 0 ? (
              <p className="text-sm text-slate-400">Sin políticas de bloqueo por país activas.</p>
            ) : (
              geoPolicies.map((pol, i) => (
                <div key={String(pol.id || i)} className="bg-slate-950/60 border border-slate-800 rounded-lg p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div>
                    <span className="font-semibold text-white">{String(pol.host_id === '*' ? 'Toda la flota (*)' : pol.host_id)}</span>
                    <span className="text-red-300"> • {(pol.country_codes as string[] | undefined)?.join(', ')}</span>
                    <span className="text-slate-400"> • {String(pol.direction)} • puerto {String(pol.port || 'todos')} ({String(pol.protocol)}) • {String(pol.cidr_count)} CIDRs</span>
                  </div>
                  <button
                    onClick={() => handleDeleteGeoPolicy(String(pol.id))}
                    className="px-2.5 py-1 rounded bg-slate-800 hover:bg-red-900/60 text-red-300 flex items-center gap-1 border border-slate-700"
                  >
                    <Trash2 className="w-3.5 h-3.5" /> Revertir
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {section === 'drills' && (
        <div className="space-y-4">
          <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="font-semibold text-white">Batería Completa de Simulacros (hosts aislados <code>SIM-*</code>)</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Ejecuta pruebas benignas a través del pipeline real de ingesta, Sigma, correlación, engaño, CES, rutas de ataque y AI SOC.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {onOpenDrills && (
                <button
                  onClick={onOpenDrills}
                  className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-sm text-white flex items-center gap-2"
                >
                  <FlaskConical className="w-4 h-4" />
                  Abrir Centro Interactivo (Tiempo Real)
                </button>
              )}
              <button
                onClick={() => handleRunDrill('all')}
                disabled={runningDrill !== null}
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-sm text-white flex items-center gap-2 disabled:opacity-50"
              >
                <Play className="w-4 h-4" />
                {runningDrill === 'all' ? 'Ejecutando batería...' : `Ejecutar batería completa (${scenarios.length || 24} amenazas)`}
              </button>
            </div>
          </div>

          {drillSummary && (
            <div className="bg-emerald-950/30 border border-emerald-800/60 rounded-lg px-4 py-2.5 text-sm text-emerald-300">
              {drillSummary}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {scenarios.map(sc => {
              const res = drillResults.find(r => r.scenario_id === sc.id);
              return (
                <div key={sc.id} className="bg-slate-900/70 border border-slate-800 rounded-xl p-3.5 flex flex-col justify-between gap-3">
                  <div>
                    <div className="flex items-start justify-between gap-2">
                      <div className="font-semibold text-sm text-white">{sc.title}</div>
                      {res && (
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${res.passed ? 'bg-emerald-900/60 text-emerald-300' : 'bg-red-900/60 text-red-300'}`}>
                          {res.passed ? 'PASS' : 'FAIL'}
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] text-cyan-400 mt-0.5">{sc.mitre} • {sc.target_os}</div>
                    <p className="text-xs text-slate-400 mt-1.5">{sc.description}</p>
                    {res && (
                      <div className="mt-2 text-[11px] text-slate-300 bg-slate-950/60 rounded p-2 border border-slate-800">
                        Alertas: <b>{res.alerts_triggered}</b> • Predictivo: <b>{res.predictive_hits?.length || 0}</b> • {res.duration_ms}ms
                      </div>
                    )}
                  </div>
                  <button
                    onClick={() => handleRunDrill(sc.id)}
                    disabled={runningDrill !== null}
                    className="w-full py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-white flex items-center justify-center gap-1.5 border border-slate-700 disabled:opacity-50"
                  >
                    <Play className="w-3.5 h-3.5" />
                    {runningDrill === sc.id ? 'Ejecutando...' : 'Lanzar simulacro'}
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
