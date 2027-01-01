"use client";

import React, { useEffect, useState } from 'react';
import {
  ShieldCheck, Terminal, Play, RefreshCw, Activity, Lock, Cloud, Users, CheckCircle2, AlertTriangle, Layers
} from 'lucide-react';
import { apiFetch } from '@/lib/api';

interface SIEMResult {
  source: string;
  sql: string;
  count: number;
  rows: Record<string, unknown>[];
}

interface Playbook {
  id: string;
  name: string;
  description?: string;
  enabled: boolean;
}

interface Storyline {
  storyline_id: string;
  title: string;
  severity: string;
  risk_score: number;
  domains: string[];
  narrative: string;
  alert_ids: string[];
}

interface BenchmarkScorecard {
  grade: string;
  tpr: number;
  fpr: number;
  attack_detected: number;
  attack_total: number;
  false_positives: number;
  benign_total: number;
  tactics_covered: number;
  avg_latency_ms: number;
}

interface FrameworkScore {
  framework: string;
  score: number;
  passed: number;
  total: number;
}

export function ApexCommandView() {
  const [subTab, setSubTab] = useState<'siem' | 'soar' | 'xdr' | 'governance'>('siem');
  const [query, setQuery] = useState('alerts | where severity in ("high", "critical") | limit 25');
  const [siemResult, setSiemResult] = useState<SIEMResult | null>(null);
  const [siemError, setSiemError] = useState<string | null>(null);
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [storylines, setStorylines] = useState<Storyline[]>([]);
  const [identityProfiles, setIdentityProfiles] = useState<Array<{ user: string; risk_score: number; alerts_count: number }>>([]);
  const [cloudFindings, setCloudFindings] = useState<Array<{ id: string; provider: string; title: string; severity: string }>>([]);
  const [scorecard, setScorecard] = useState<BenchmarkScorecard | null>(null);
  const [frameworks, setFrameworks] = useState<FrameworkScore[]>([]);
  const [auditIntact, setAuditIntact] = useState<boolean | null>(null);
  const [loading, setLoading] = useState(false);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [pbRes, stRes, idRes, cldRes, bmRes, cmpRes, audRes] = await Promise.all([
        apiFetch('/soar/playbooks').then(r => r.ok ? r.json() : { playbooks: [] }).catch(() => ({ playbooks: [] })),
        apiFetch('/storylines').then(r => r.ok ? r.json() : { storylines: [] }).catch(() => ({ storylines: [] })),
        apiFetch('/xdr/identity/profiles').then(r => r.ok ? r.json() : { profiles: [] }).catch(() => ({ profiles: [] })),
        apiFetch('/xdr/cloud/findings').then(r => r.ok ? r.json() : { findings: [] }).catch(() => ({ findings: [] })),
        apiFetch('/benchmark/scorecard').then(r => r.ok ? r.json() : null).catch(() => null),
        apiFetch('/enterprise/compliance').then(r => r.ok ? r.json() : { frameworks: [] }).catch(() => ({ frameworks: [] })),
        apiFetch('/enterprise/audit/verify').then(r => r.ok ? r.json() : null).catch(() => null),
      ]);
      setPlaybooks(pbRes.playbooks || []);
      setStorylines(stRes.storylines || []);
      setIdentityProfiles(idRes.profiles || []);
      setCloudFindings(cldRes.findings || []);
      setScorecard(bmRes);
      setFrameworks(cmpRes.frameworks || []);
      if (audRes) setAuditIntact(Boolean(audRes.intact));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const runSIEMQuery = async () => {
    setSiemError(null);
    try {
      const res = await apiFetch('/siem/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query }),
      });
      const data = await res.json();
      if (!res.ok) {
        setSiemError(data.error || 'Error al ejecutar S-KQL');
        setSiemResult(null);
        return;
      }
      setSiemResult(data);
    } catch (e) {
      setSiemError(e instanceof Error ? e.message : 'Error de red');
    }
  };

  const runBenchmark = async () => {
    setLoading(true);
    try {
      const res = await apiFetch('/benchmark/run', { method: 'POST' });
      const data = await res.json();
      if (res.ok) setScorecard(data);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 bg-slate-900/70 border border-slate-800 rounded-xl p-5">
        <div>
          <h2 className="text-xl font-semibold text-white flex items-center gap-2">
            <ShieldCheck className="w-6 h-6 text-emerald-400" />
            Centro Apex v2.0 — SIEM · Storyline · SOAR · XDR · Benchmark
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Hunting S-KQL, correlación multi-dominio, respuesta SOAR con cuatro ojos, ITDR, Cloud/K8s XDR y gobernanza Enterprise.
          </p>
        </div>
        <button
          onClick={loadAll}
          className="px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-sm flex items-center gap-2"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          Actualizar
        </button>
      </div>

      <div className="flex flex-wrap gap-2">
        {[
          { id: 'siem', label: 'S-KQL SIEM', icon: Terminal },
          { id: 'soar', label: 'Storylines & SOAR', icon: Layers },
          { id: 'xdr', label: 'XDR (ITDR & Cloud/K8s)', icon: Cloud },
          { id: 'governance', label: 'Gobernanza & Benchmark', icon: Lock },
        ].map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            onClick={() => setSubTab(id as typeof subTab)}
            className={`px-4 py-2 rounded-lg text-sm font-medium flex items-center gap-2 border transition ${
              subTab === id
                ? 'bg-emerald-500/20 border-emerald-500/50 text-emerald-300'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-white'
            }`}
          >
            <Icon className="w-4 h-4" />
            {label}
          </button>
        ))}
      </div>

      {subTab === 'siem' && (
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex gap-2">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 font-mono text-sm text-emerald-300"
              placeholder='alerts | where severity == "critical" | limit 25'
            />
            <button
              onClick={runSIEMQuery}
              className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-sm font-medium flex items-center gap-2"
            >
              <Play className="w-4 h-4" />
              Ejecutar S-KQL
            </button>
          </div>
          {siemError && (
            <div className="text-sm text-rose-400 bg-rose-950/40 border border-rose-900 rounded-lg p-3">{siemError}</div>
          )}
          {siemResult && (
            <div className="space-y-3">
              <div className="text-xs font-mono text-slate-400 bg-slate-950 border border-slate-800 rounded p-2">
                SQL seguro compilado: <span className="text-sky-300">{siemResult.sql}</span>
              </div>
              <div className="text-sm text-slate-300">{siemResult.count} resultados</div>
              <pre className="text-xs text-slate-300 bg-slate-950 border border-slate-800 rounded p-3 overflow-x-auto max-h-64">
                {JSON.stringify(siemResult.rows || [], null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}

      {subTab === 'soar' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-3">
            <h3 className="text-white font-semibold flex items-center gap-2">
              <Activity className="w-4 h-4 text-amber-400" />
              Storylines Activas ({storylines.length})
            </h3>
            {storylines.length === 0 ? (
              <p className="text-sm text-slate-400">Sin storylines correlacionadas en la ventana actual.</p>
            ) : (
              storylines.slice(0, 6).map((st) => (
                <div key={st.storyline_id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                  <div className="flex justify-between text-sm">
                    <span className="text-white font-medium">{st.title}</span>
                    <span className="text-amber-300 font-mono">Risk {st.risk_score}</span>
                  </div>
                  <p className="text-xs text-slate-400">{st.narrative}</p>
                </div>
              ))
            )}
          </div>
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-3">
            <h3 className="text-white font-semibold flex items-center gap-2">
              <Layers className="w-4 h-4 text-emerald-400" />
              Playbooks SOAR ({playbooks.length})
            </h3>
            {playbooks.map((pb) => (
              <div key={pb.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div className="flex justify-between items-center">
                  <span className="text-sm font-medium text-white">{pb.name}</span>
                  <span className="text-xs px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300">
                    {pb.enabled ? 'activo' : 'pausado'}
                  </span>
                </div>
                <p className="text-xs text-slate-400 mt-1">{pb.description}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {subTab === 'xdr' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-3">
            <h3 className="text-white font-semibold flex items-center gap-2">
              <Users className="w-4 h-4 text-sky-400" />
              Riesgo de Identidad ITDR ({identityProfiles.length})
            </h3>
            {identityProfiles.length === 0 ? (
              <p className="text-sm text-slate-400">Sin perfiles de riesgo ITDR registrados todavía.</p>
            ) : (
              identityProfiles.map((p) => (
                <div key={p.user} className="flex justify-between items-center p-2.5 rounded bg-slate-950 border border-slate-800 text-sm">
                  <span className="text-white">{p.user}</span>
                  <span className="text-rose-300 font-mono">Score {p.risk_score} · {p.alerts_count} alertas</span>
                </div>
              ))
            )}
          </div>
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-3">
            <h3 className="text-white font-semibold flex items-center gap-2">
              <Cloud className="w-4 h-4 text-indigo-400" />
              Hallazgos Cloud / Kubernetes ({cloudFindings.length})
            </h3>
            {cloudFindings.length === 0 ? (
              <p className="text-sm text-slate-400">Sin alertas CloudTrail / Azure / GCP / K8s todavía.</p>
            ) : (
              cloudFindings.slice(0, 8).map((f) => (
                <div key={f.id} className="flex justify-between items-center p-2.5 rounded bg-slate-950 border border-slate-800 text-sm">
                  <span className="text-white">{f.title}</span>
                  <span className="text-xs uppercase text-amber-300">{f.provider} · {f.severity}</span>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {subTab === 'governance' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
              <div className="text-xs text-slate-400 uppercase">Benchmark MITRE & FPR</div>
              <div className="text-3xl font-bold text-emerald-400 mt-1">{scorecard ? scorecard.grade : '—'}</div>
              {scorecard && (
                <div className="text-xs text-slate-300 mt-2 space-y-1">
                  <div>TPR: {(scorecard.tpr * 100).toFixed(1)}% ({scorecard.attack_detected}/{scorecard.attack_total})</div>
                  <div>FPR: {(scorecard.fpr * 100).toFixed(2)}% ({scorecard.false_positives}/{scorecard.benign_total})</div>
                  <div>Técnicas MITRE: {scorecard.tactics_covered} · {scorecard.avg_latency_ms.toFixed(3)}ms/caso</div>
                </div>
              )}
              <button
                onClick={runBenchmark}
                className="mt-3 px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-xs font-medium"
              >
                Re-ejecutar Benchmark
              </button>
            </div>
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
              <div className="text-xs text-slate-400 uppercase">Cadena de Auditoría SHA-256</div>
              <div className="mt-2 flex items-center gap-2 text-lg font-semibold">
                {auditIntact ? (
                  <><CheckCircle2 className="w-5 h-5 text-emerald-400" /><span className="text-emerald-300">Íntegra</span></>
                ) : (
                  <><AlertTriangle className="w-5 h-5 text-amber-400" /><span className="text-amber-300">Pendiente</span></>
                )}
              </div>
              <p className="text-xs text-slate-400 mt-2">Cada acción crítica se encadena criptográficamente para impedir alteraciones retroactivas.</p>
            </div>
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
              <div className="text-xs text-slate-400 uppercase">Cumplimiento Automático</div>
              <div className="mt-2 space-y-1.5">
                {frameworks.map((fw) => (
                  <div key={fw.framework} className="flex justify-between text-xs">
                    <span className="text-slate-300">{fw.framework}</span>
                    <span className="font-mono text-emerald-300">{fw.score}% ({fw.passed}/{fw.total})</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
