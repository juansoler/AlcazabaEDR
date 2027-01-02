"use client";

import React, { useEffect, useRef, useState } from 'react';
import {
  ShieldBan, Save, RefreshCw, CheckCircle2, Ban, ShieldCheck,
  Download, Upload, Sparkles, Fingerprint
} from 'lucide-react';
import { apiFetch } from '@/lib/api';
import type { Agent } from '@/lib/types';

interface AppControlPolicy {
  mode: 'off' | 'audit' | 'block_untrusted' | 'strict_allowlist';
  block_installers: boolean;
  block_portable_user_paths: boolean;
  block_removable_drives: boolean;
  block_unauthorized_scripts: boolean;
  block_container_workloads: boolean;
  allow_signed_trusted_publishers: boolean;
  auto_update_baseline_hashes: boolean;
  auto_quarantine_blocked: boolean;
  notify_user: boolean;
  trusted_publishers: string[];
  allowed_paths: string[];
  allowed_hashes: string[];
  allowed_names: string[];
  blocked_hashes: string[];
  blocked_names: string[];
  baseline_entries?: Array<{ path: string; name: string; sha256: string; signer?: string }>;
  version: number;
}

interface AppControlEvent {
  event_id: string;
  host_id: string;
  action: string;
  category: string;
  reason: string;
  process_name: string;
  file_path?: string;
  sha256?: string;
  old_sha256?: string;
  signer?: string;
  timestamp: number;
}

const MODE_OPTIONS = [
  { id: 'off', title: 'Desactivado', desc: 'Sin restricciones de ejecución ni instalación.' },
  { id: 'audit', title: 'Solo Auditoría', desc: 'Registra y alerta intentos sin detener procesos.' },
  { id: 'block_untrusted', title: 'Bloquear No Autorizado', desc: 'Bloquea portables, USB e instaladores no aprobados.' },
  { id: 'strict_allowlist', title: 'Lista Blanca Estricta', desc: 'Solo permite editores firmados, línea base y hashes aprobados.' },
] as const;

const DEFAULT_POLICY: AppControlPolicy = {
  mode: 'off',
  block_installers: true,
  block_portable_user_paths: true,
  block_removable_drives: true,
  block_unauthorized_scripts: false,
  block_container_workloads: false,
  allow_signed_trusted_publishers: true,
  auto_update_baseline_hashes: true,
  auto_quarantine_blocked: false,
  notify_user: true,
  trusted_publishers: [
    'Microsoft Corporation',
    'Microsoft Windows',
    'Google LLC',
    'Mozilla Corporation',
    'Apple Inc.',
    'Sentinel',
    'AlcazabaEDR',
  ],
  allowed_paths: [],
  allowed_hashes: [],
  allowed_names: [],
  blocked_hashes: [],
  blocked_names: [],
  baseline_entries: [],
  version: 1,
};

export function AppControlView({ agents = [] }: { agents?: Agent[] }) {
  const [policy, setPolicy] = useState<AppControlPolicy>(DEFAULT_POLICY);
  const [events, setEvents] = useState<AppControlEvent[]>([]);
  const [publishersText, setPublishersText] = useState(DEFAULT_POLICY.trusted_publishers.join('\n'));
  const [pathsText, setPathsText] = useState('');
  const [hashesText, setHashesText] = useState('');
  const [blockedNamesText, setBlockedNamesText] = useState('');
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [auditHours, setAuditHours] = useState(24);
  const [selectedHost, setSelectedHost] = useState('all');
  const fileInputRef = useRef<HTMLInputElement>(null);

  const load = async () => {
    setLoading(true);
    try {
      const [pResp, eResp] = await Promise.all([
        apiFetch('/appcontrol/policy'),
        apiFetch('/appcontrol/events?limit=150'),
      ]);
      if (pResp.ok) {
        const pRes = await pResp.json();
        if (pRes && pRes.mode) {
          setPolicy({ ...DEFAULT_POLICY, ...pRes });
          setPublishersText((pRes.trusted_publishers || []).join('\n'));
          setPathsText((pRes.allowed_paths || []).join('\n'));
          setHashesText((pRes.allowed_hashes || []).join('\n'));
          setBlockedNamesText((pRes.blocked_names || []).join('\n'));
        }
      } else {
        setStatusMsg(`Error al cargar política (HTTP ${pResp.status}). Verifica que el servidor esté en v2.0.0+.`);
      }
      if (eResp.ok) {
        const eRes = await eResp.json();
        setEvents(eRes.events || []);
      }
    } catch (e) {
      setStatusMsg(`Error de conexión con el servidor: ${e instanceof Error ? e.message : 'desconocido'}`);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const toList = (txt: string) => txt.split('\n').map(s => s.trim()).filter(Boolean);

  const saveAndSync = async () => {
    setLoading(true);
    setStatusMsg(null);
    try {
      const body: AppControlPolicy = {
        ...policy,
        trusted_publishers: toList(publishersText),
        allowed_paths: toList(pathsText),
        allowed_hashes: toList(hashesText),
        blocked_names: toList(blockedNamesText),
      };
      const res = await apiFetch('/appcontrol/policy', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (res.ok) {
        setPolicy({ ...DEFAULT_POLICY, ...data.policy });
        setStatusMsg(`Política v${data.policy.version} guardada y sincronizada en ${data.synced_hosts} equipo(s).`);
      } else {
        setStatusMsg(`Error: ${data.error || 'No se pudo guardar'}`);
      }
    } finally {
      setLoading(false);
    }
  };

  const approve = async (kind: 'sha256' | 'publisher', value: string) => {
    if (!value) return;
    const res = await apiFetch('/appcontrol/approve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind, value }),
    });
    if (res.ok) {
      setStatusMsg(`Aprobado ${kind}: ${value}`);
      await load();
    }
  };

  const exportAuditJSON = async () => {
    setLoading(true);
    setStatusMsg(null);
    try {
      const hostParam = selectedHost !== 'all' ? `&host_id=${encodeURIComponent(selectedHost)}` : '';
      const res = await apiFetch(`/appcontrol/audit/export?hours=${auditHours}${hostParam}`);
      if (!res.ok) {
        setStatusMsg(`Error al exportar auditoría (HTTP ${res.status})`);
        return;
      }
      const data = await res.json();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `appcontrol-audit-${auditHours}h.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setStatusMsg(`Exportados ${data.total_events} evento(s) y ${data.unique_apps} app(s) única(s) de las últimas ${auditHours}h.`);
    } finally {
      setLoading(false);
    }
  };

  const learnFromAudit = async () => {
    setLoading(true);
    setStatusMsg(null);
    try {
      const res = await apiFetch('/appcontrol/audit/learn', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          hours: auditHours,
          host_id: selectedHost !== 'all' ? selectedHost : '',
          approve_hashes: true,
          approve_publishers: true,
          approve_paths: false,
        }),
      });
      const data = await res.json();
      if (res.ok) {
        setStatusMsg(`Aprendizaje completado: ${data.added_rules} regla(s) nueva(s) añadidas de ${data.unique_apps} app(s) y sincronizadas en ${data.synced_hosts} equipo(s).`);
        await load();
      } else {
        setStatusMsg(`Error: ${data.error || 'No se pudo aprender de la auditoría'}`);
      }
    } finally {
      setLoading(false);
    }
  };

  const importAuditFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setLoading(true);
    setStatusMsg(null);
    try {
      const text = await file.text();
      const bundle = JSON.parse(text);
      const res = await apiFetch('/appcontrol/audit/learn', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          import_bundle: bundle,
          approve_hashes: true,
          approve_publishers: true,
          approve_paths: false,
        }),
      });
      const data = await res.json();
      if (res.ok) {
        setStatusMsg(`JSON importado: ${data.added_rules} regla(s) nueva(s) aplicadas y sincronizadas en ${data.synced_hosts} equipo(s).`);
        await load();
      } else {
        setStatusMsg(`Error al importar JSON: ${data.error || 'formato inválido'}`);
      }
    } catch (err) {
      setStatusMsg(`Error leyendo JSON: ${err instanceof Error ? err.message : 'inválido'}`);
    } finally {
      setLoading(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const captureBaseline = async () => {
    setLoading(true);
    setStatusMsg(null);
    try {
      const endpoint = selectedHost !== 'all'
        ? `/appcontrol/hosts/${encodeURIComponent(selectedHost)}/baseline`
        : '/appcontrol/baseline';
      const res = await apiFetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      if (res.ok) {
        setStatusMsg(`Línea base capturada ("legitimizado"): ${data.added_hashes} hash(es) nuevos añadidos y sincronizados en ${data.synced_hosts} equipo(s).`);
        await load();
      } else {
        setStatusMsg(`Error capturando línea base: ${data.error || 'sin respuesta del agente'}`);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 bg-slate-900/70 border border-slate-800 rounded-xl p-5">
        <div>
          <h2 className="text-xl font-semibold text-white flex items-center gap-2">
            <ShieldBan className="w-6 h-6 text-rose-400" />
            Control de Aplicaciones — Bloqueo de Portables e Instaladores
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Impide instalar software o ejecutar aplicaciones portables no autorizadas en Windows, Linux y macOS. Los despliegues de Sentinel siempre están autorizados.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={load}
            className="px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-sm flex items-center gap-2"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            Actualizar
          </button>
          <button
            onClick={saveAndSync}
            disabled={loading}
            className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-sm font-medium flex items-center gap-2"
          >
            <Save className="w-4 h-4" />
            Guardar y Sincronizar Flota
          </button>
        </div>
      </div>

      {statusMsg && (
        <div className="text-sm text-emerald-300 bg-emerald-950/40 border border-emerald-800 rounded-lg px-4 py-2.5">
          {statusMsg}
        </div>
      )}

      {/* Línea Base ("Legitimizar") & Aprendizaje 24h */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-white font-semibold flex items-center gap-2">
              <Fingerprint className="w-5 h-5 text-sky-400" />
              Línea Base (&quot;Legitimizar&quot;) y Aprendizaje de Auditoría
            </h3>
            <p className="text-xs text-slate-400 mt-1">
              Combina automáticamente el inventario de <strong>Apps Instaladas</strong> (HKLM + apps por usuario HKU, dpkg/rpm/snap, /Applications), los procesos en ejecución y <code>Program Files</code>. Cuando una app legitimizada se actualice legítimamente, su hash se refresca solo.
            </p>
          </div>
          <span className="text-xs px-2.5 py-1 rounded-full bg-sky-500/20 text-sky-300 border border-sky-500/30 font-mono">
            {(policy.baseline_entries || []).length} apps en línea base · {(policy.allowed_hashes || []).length} hashes
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={selectedHost}
            onChange={e => setSelectedHost(e.target.value)}
            className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-200"
          >
            <option value="all">Toda la flota conectada</option>
            {agents.map(ag => (
              <option key={ag.hostId} value={ag.hostId}>{ag.hostname || ag.hostId} ({ag.os})</option>
            ))}
          </select>

          <button
            onClick={captureBaseline}
            disabled={loading}
            className="px-3.5 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-sm font-medium flex items-center gap-2"
          >
            <Fingerprint className="w-4 h-4" />
            Legitimizar Software Instalado y en Ejecución
          </button>

          <select
            value={auditHours}
            onChange={e => setAuditHours(Number(e.target.value))}
            className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-200"
          >
            <option value={24}>Últimas 24h</option>
            <option value={72}>Últimas 72h</option>
            <option value={168}>Últimos 7 días</option>
          </select>

          <button
            onClick={exportAuditJSON}
            disabled={loading}
            className="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-100 rounded-lg text-sm flex items-center gap-2 border border-slate-700"
          >
            <Download className="w-4 h-4" />
            Exportar Auditoría JSON
          </button>

          <button
            onClick={learnFromAudit}
            disabled={loading}
            className="px-3.5 py-2 bg-indigo-600 hover:bg-indigo-500 text-white rounded-lg text-sm font-medium flex items-center gap-2"
          >
            <Sparkles className="w-4 h-4" />
            Aprender de Auditoría
          </button>

          <button
            onClick={() => fileInputRef.current?.click()}
            disabled={loading}
            className="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-100 rounded-lg text-sm flex items-center gap-2 border border-slate-700"
          >
            <Upload className="w-4 h-4" />
            Importar JSON
          </button>
          <input ref={fileInputRef} type="file" accept="application/json,.json" onChange={importAuditFile} className="hidden" />
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
        {MODE_OPTIONS.map(opt => (
          <button
            key={opt.id}
            onClick={() => setPolicy({ ...policy, mode: opt.id })}
            className={`text-left p-4 rounded-xl border transition ${
              policy.mode === opt.id
                ? 'bg-emerald-500/15 border-emerald-500 text-white'
                : 'bg-slate-900/70 border-slate-800 text-slate-400 hover:text-white'
            }`}
          >
            <div className="font-semibold text-sm flex items-center gap-2">
              <ShieldCheck className="w-4 h-4" />
              {opt.title}
            </div>
            <p className="text-xs mt-1 opacity-80">{opt.desc}</p>
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 bg-slate-900/70 border border-slate-800 rounded-xl p-5">
        {([
          ['block_installers', 'Bloquear instaladores (MSI, Setup, winget, apt, brew)'],
          ['block_portable_user_paths', 'Bloquear portables en Downloads/Desktop/Temp'],
          ['block_removable_drives', 'Bloquear ejecución desde USB / red'],
          ['block_unauthorized_scripts', 'Bloquear scripts desde carpetas de usuario'],
          ['block_container_workloads', 'Bloquear también procesos dentro de contenedores Docker/LXC (avanzado)'],
          ['allow_signed_trusted_publishers', 'Permitir apps firmadas por editores de confianza'],
          ['auto_update_baseline_hashes', 'Auto-actualizar hash al actualizar app legitimizada (mismo editor firmado o vía Sentinel)'],
          ['auto_quarantine_blocked', 'Enviar a cuarentena automáticamente'],
          ['notify_user', 'Mostrar aviso al usuario al bloquear'],
        ] as const).map(([key, label]) => (
          <label key={key} className="flex items-center gap-2.5 text-sm text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={Boolean(policy[key])}
              onChange={e => setPolicy({ ...policy, [key]: e.target.checked })}
              className="rounded border-slate-600 bg-slate-950 text-emerald-500"
            />
            {label}
          </label>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-2">
          <div className="text-sm font-medium text-white">Editores firmados de confianza (uno por línea)</div>
          <textarea value={publishersText} onChange={e => setPublishersText(e.target.value)} rows={4}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2.5 text-xs font-mono text-slate-200" />
          <div className="text-sm font-medium text-white pt-2">Rutas autorizadas (prefijos, una por línea)</div>
          <textarea value={pathsText} onChange={e => setPathsText(e.target.value)} rows={3}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2.5 text-xs font-mono text-slate-200" />
        </div>
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-2">
          <div className="text-sm font-medium text-white">Hashes SHA-256 autorizados (uno por línea)</div>
          <textarea value={hashesText} onChange={e => setHashesText(e.target.value)} rows={4}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2.5 text-xs font-mono text-slate-200" />
          <div className="text-sm font-medium text-white pt-2">Aplicaciones prohibidas explícitamente (ej: anydesk.exe)</div>
          <textarea value={blockedNamesText} onChange={e => setBlockedNamesText(e.target.value)} rows={3}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2.5 text-xs font-mono text-rose-200" />
        </div>
      </div>

      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-3">
        <h3 className="text-white font-semibold flex items-center gap-2">
          <Ban className="w-4 h-4 text-rose-400" />
          Eventos de Control de Aplicaciones ({events.length})
        </h3>
        {events.length === 0 ? (
          <p className="text-sm text-slate-400">Sin intentos registrados todavía.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3">Host</th>
                  <th className="py-2 pr-3">Acción</th>
                  <th className="py-2 pr-3">Categoría</th>
                  <th className="py-2 pr-3">Proceso / Ruta</th>
                  <th className="py-2 pr-3">Motivo</th>
                  <th className="py-2">Aprobación rápida</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {events.map(ev => (
                  <tr key={ev.event_id}>
                    <td className="py-2 pr-3 font-mono">{ev.host_id}</td>
                    <td className="py-2 pr-3">
                      <span className={`px-2 py-0.5 rounded ${
                        ev.action === 'hash_updated'
                          ? 'bg-emerald-500/20 text-emerald-300'
                          : ev.action === 'audited'
                            ? 'bg-amber-500/20 text-amber-300'
                            : 'bg-rose-500/20 text-rose-300'
                      }`}>
                        {ev.action}
                      </span>
                    </td>
                    <td className="py-2 pr-3">{ev.category}</td>
                    <td className="py-2 pr-3 font-mono max-w-xs truncate" title={ev.file_path}>{ev.process_name}</td>
                    <td className="py-2 pr-3 text-slate-400">{ev.reason}</td>
                    <td className="py-2 flex gap-1.5">
                      {ev.sha256 && ev.action !== 'hash_updated' && (
                        <button onClick={() => approve('sha256', ev.sha256!)}
                          className="px-2 py-1 rounded bg-emerald-600/20 hover:bg-emerald-600/40 text-emerald-300 flex items-center gap-1">
                          <CheckCircle2 className="w-3 h-3" /> Hash
                        </button>
                      )}
                      {ev.signer && ev.action !== 'hash_updated' && (
                        <button onClick={() => approve('publisher', ev.signer!)}
                          className="px-2 py-1 rounded bg-sky-600/20 hover:bg-sky-600/40 text-sky-300 flex items-center gap-1">
                          <CheckCircle2 className="w-3 h-3" /> Editor
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
