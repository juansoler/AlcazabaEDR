"use client";

import React, { useEffect, useState } from 'react';
import {
  Radar, ShieldAlert, GitBranch, Bot, Eye, Activity, RefreshCw, CheckCircle2, AlertTriangle
} from 'lucide-react';
import { apiFetch } from '@/lib/api';

type Section = 'posture' | 'exposures' | 'paths' | 'adversary' | 'deception' | 'aisoc';

interface PostureSummary {
  vulnerabilities?: Record<string, number>;
  attack_paths?: number;
  surface_hosts?: number;
  surface_drifts?: number;
  adversary?: number;
  decoys_active?: number;
  decoy_hits?: number;
  aisoc?: { llm_enabled?: boolean; deterministic_plane?: string; agent_count?: number; owasp_guardrails?: string };
}

export function PredictiveDefenseView() {
  const [section, setSection] = useState<Section>('posture');
  const [loading, setLoading] = useState(false);
  const [posture, setPosture] = useState<PostureSummary | null>(null);
  const [exposures, setExposures] = useState<Array<Record<string, unknown>>>([]);
  const [radarRecs, setRadarRecs] = useState<Array<Record<string, unknown>>>([]);
  const [paths, setPaths] = useState<Array<Record<string, unknown>>>([]);
  const [advFindings, setAdvFindings] = useState<Array<Record<string, unknown>>>([]);
  const [decoys, setDecoys] = useState<Array<Record<string, unknown>>>([]);
  const [aisocStatus, setAisocStatus] = useState<Record<string, unknown> | null>(null);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [p, ex, rd, ap, ad, dc, ai] = await Promise.all([
        apiFetch('/api/v1/predictive/posture').then(r => r.ok ? r.json() : null),
        apiFetch('/api/v1/predictive/exposures').then(r => r.ok ? r.json() : null),
        apiFetch('/api/v1/predictive/radar').then(r => r.ok ? r.json() : null),
        apiFetch('/api/v1/predictive/attack-paths').then(r => r.ok ? r.json() : null),
        apiFetch('/api/v1/predictive/adversary').then(r => r.ok ? r.json() : null),
        apiFetch('/api/v1/predictive/deception').then(r => r.ok ? r.json() : null),
        apiFetch('/api/v1/aisoc/status').then(r => r.ok ? r.json() : null),
      ]);
      if (p) setPosture(p);
      setExposures(ex?.exposures || []);
      setRadarRecs(rd?.recommendations || []);
      setPaths(ap?.paths || []);
      setAdvFindings(ad?.findings || []);
      setDecoys(dc?.decoys || []);
      if (ai) setAisocStatus(ai);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const tabs: { id: Section; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { id: 'posture', label: 'Threat Radar', icon: Radar },
    { id: 'exposures', label: 'Exposures (CES)', icon: ShieldAlert },
    { id: 'paths', label: 'Attack Paths', icon: GitBranch },
    { id: 'adversary', label: 'AI Adversary', icon: Activity },
    { id: 'deception', label: 'Deception Center', icon: Eye },
    { id: 'aisoc', label: 'AI SOC', icon: Bot },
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
            Exposición contextual (CES), rutas de ataque, detección de reconocimiento automatizado, engaño y AI SOC (OWASP ASI01–ASI10).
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
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-3">
          <h3 className="font-semibold text-white">Recomendaciones priorizadas del Threat Radar</h3>
          {radarRecs.length === 0 ? (
            <div className="text-sm text-slate-400 flex items-center gap-2 py-4">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              Sin convergencias críticas de exposición y reconocimiento activo en este momento.
            </div>
          ) : (
            radarRecs.map((rec, i) => (
              <div key={String(rec.id || i)} className="bg-slate-950/60 border border-slate-800 rounded-lg p-3">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-white">{String(rec.title)}</span>
                  <span className="text-xs px-2 py-0.5 rounded bg-red-900/40 text-red-300 uppercase">{String(rec.priority)}</span>
                </div>
                <p className="text-xs text-slate-400 mt-1">{String(rec.corrective_action)}</p>
              </div>
            ))
          )}
        </div>
      )}

      {section === 'exposures' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-2">
          <h3 className="font-semibold text-white">Exposición Contextual de Vulnerabilidades (CES 0–100)</h3>
          {exposures.length === 0 ? (
            <p className="text-sm text-slate-400 py-4">Sin exposiciones activas correlacionadas aún.</p>
          ) : (
            exposures.map((e, i) => (
              <div key={String(e.id || i)} className="text-xs bg-slate-950/60 border border-slate-800 rounded p-3 flex justify-between">
                <span>{JSON.stringify(e.advisory)}</span>
                <span className="text-amber-300 font-semibold">{String((e.ces as Record<string, unknown>)?.score ?? 0)}</span>
              </div>
            ))
          )}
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
                <span>{String(f.target_host_id)} — Fase: {String(f.current_phase)} (Riesgo: {String(f.risk_score)})</span>
              </div>
            ))
          )}
        </div>
      )}

      {section === 'deception' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-2">
          <h3 className="font-semibold text-white">Deception Center (Señuelos &amp; Honeytokens sintéticos)</h3>
          {decoys.length === 0 ? (
            <p className="text-sm text-slate-400 py-4">Sin señuelos registrados. Los señuelos nunca contienen credenciales reales.</p>
          ) : (
            decoys.map((d, i) => (
              <div key={String(d.id || i)} className="text-xs bg-slate-950/60 border border-slate-800 rounded p-3 flex justify-between">
                <span>{String(d.host_id)} — {String(d.kind)} ({String(d.path)})</span>
                <span className="text-purple-300">{String(d.status)}</span>
              </div>
            ))
          )}
        </div>
      )}

      {section === 'aisoc' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-2">
          <h3 className="font-semibold text-white">AI SOC Multiagente (RBAC + OWASP ASI01–ASI10)</h3>
          <div className="text-sm text-slate-300 grid grid-cols-1 md:grid-cols-2 gap-3 pt-2">
            <div className="bg-slate-950/60 border border-slate-800 rounded p-3">
              <div className="text-xs text-slate-400">Plano determinista</div>
              <div className="font-semibold text-emerald-400">{String(aisocStatus?.deterministic_plane || 'always_on')}</div>
            </div>
            <div className="bg-slate-950/60 border border-slate-800 rounded p-3">
              <div className="text-xs text-slate-400">LLM local / externo</div>
              <div className="font-semibold text-cyan-300">{aisocStatus?.llm_enabled ? 'Habilitado' : 'Deshabilitado (modo offline seguro)'}</div>
            </div>
            <div className="bg-slate-950/60 border border-slate-800 rounded p-3">
              <div className="text-xs text-slate-400">Agentes especializados</div>
              <div className="font-semibold text-white">{String(aisocStatus?.agent_count ?? 9)}</div>
            </div>
            <div className="bg-slate-950/60 border border-slate-800 rounded p-3">
              <div className="text-xs text-slate-400">Protecciones anti-prompt-injection</div>
              <div className="font-semibold text-emerald-400">{String(aisocStatus?.owasp_guardrails || 'ASI01-ASI10_enabled')}</div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
