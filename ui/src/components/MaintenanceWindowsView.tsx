"use client";

import React, { useState, useEffect, useCallback } from 'react';
import { CalendarClock, Plus, Trash2, RefreshCw, Activity, ShieldCheck, Cpu } from 'lucide-react';
import type { Agent, HostUEBAProfile, MaintenanceWindow } from '@/lib/types';
import {
  createMaintenanceWindow,
  fetchHostUEBAProfile,
  fetchMaintenanceWindows,
  revokeMaintenanceWindow,
} from '@/lib/api';

export function MaintenanceWindowsView({ agents }: { agents: Agent[] }) {
  const [subTab, setSubTab] = useState<'preavisos' | 'ueba'>('preavisos');

  // Preavisos state
  const [windows, setWindows] = useState<MaintenanceWindow[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Create form state
  const [hostId, setHostId] = useState('*');
  const [name, setName] = useState('');
  const [processPath, setProcessPath] = useState('');
  const [expectedSha, setExpectedSha] = useState('');
  const [expectedSigner, setExpectedSigner] = useState('');
  const [userAccount, setUserAccount] = useState('');
  const [scheduleMode, setScheduleMode] = useState<'oneshot' | 'cron'>('oneshot');
  const [durationHours, setDurationHours] = useState(2);
  const [cronExpr, setCronExpr] = useState('0 2 * * *');
  const [cronDurationMin, setCronDurationMin] = useState(90);
  const [maxCpu, setMaxCpu] = useState(95);
  const [maxDisk, setMaxDisk] = useState(500);
  const [creating, setCreating] = useState(false);

  // UEBA state
  const [selectedHost, setSelectedHost] = useState<string>(agents[0]?.hostId ?? '');
  const [uebaProfile, setUebaProfile] = useState<HostUEBAProfile | null>(null);
  const [uebaLoading, setUebaLoading] = useState(false);

  const loadWindows = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchMaintenanceWindows();
      setWindows(Array.isArray(data.windows) ? data.windows : []);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Error cargando preavisos');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadWindows();
  }, [loadWindows]);

  useEffect(() => {
    if (!selectedHost && agents.length > 0) {
      setSelectedHost(agents[0].hostId);
    }
  }, [agents, selectedHost]);

  const loadUEBA = useCallback(async (hId: string) => {
    if (!hId) return;
    setUebaLoading(true);
    try {
      const prof = await fetchHostUEBAProfile(hId);
      setUebaProfile(prof);
    } catch {
      setUebaProfile(null);
    } finally {
      setUebaLoading(false);
    }
  }, []);

  useEffect(() => {
    if (subTab === 'ueba' && selectedHost) {
      loadUEBA(selectedHost);
    }
  }, [subTab, selectedHost, loadUEBA]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    setError(null);
    try {
      const nowSec = Math.floor(Date.now() / 1000);
      const payload: Record<string, unknown> = {
        host_id: hostId || '*',
        name,
        process_path: processPath,
        expected_sha256: expectedSha,
        expected_signer: expectedSigner,
        user_account: userAccount,
        max_cpu_percent: Number(maxCpu) || 95,
        max_disk_mbps: Number(maxDisk) || 500,
      };
      if (scheduleMode === 'cron') {
        payload.cron_expr = cronExpr;
        payload.duration_minutes = Number(cronDurationMin) || 60;
      } else {
        payload.starts_at = nowSec;
        payload.ends_at = nowSec + Math.max(1, Number(durationHours)) * 3600;
      }
      await createMaintenanceWindow(payload);
      setName('');
      setProcessPath('');
      setExpectedSha('');
      setExpectedSigner('');
      setUserAccount('');
      await loadWindows();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error creando preaviso');
    } finally {
      setCreating(false);
    }
  };

  const handleRevoke = async (id: string) => {
    try {
      await revokeMaintenanceWindow(id);
      await loadWindows();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error revocando preaviso');
    }
  };

  const nowUnix = Math.floor(Date.now() / 1000);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-2">
            <CalendarClock className="w-6 h-6 text-emerald-400" />
            Preavisos y Comportamiento Normal (UEBA)
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Declara tareas programadas intensivas (backups, ETLs, indexación) con uso elevado de CPU, lectura o escritura de disco con identidad verificada y consulta el perfil horario aprendido por cada equipo.
          </p>
        </div>
        <div className="flex items-center gap-2 bg-slate-900 p-1 rounded-lg border border-slate-800">
          <button
            onClick={() => setSubTab('preavisos')}
            className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
              subTab === 'preavisos' ? 'bg-emerald-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Preavisos ({windows.filter(w => w.enabled && !w.revoked_at).length})
          </button>
          <button
            onClick={() => setSubTab('ueba')}
            className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
              subTab === 'ueba' ? 'bg-emerald-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Comportamiento Normal (UEBA)
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-950/50 border border-red-700/50 text-red-300 text-sm">
          {error}
        </div>
      )}

      {subTab === 'preavisos' ? (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Create Form */}
          <form onSubmit={handleCreate} className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <h3 className="text-base font-semibold text-white flex items-center gap-2">
              <Plus className="w-4 h-4 text-emerald-400" />
              Nuevo Preaviso
            </h3>

            <div>
              <label className="block text-xs text-slate-400 mb-1">Host / Ámbito</label>
              <select
                value={hostId}
                onChange={(e) => setHostId(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
              >
                <option value="*">Todos los equipos (*)</option>
                {agents.map((a) => (
                  <option key={a.hostId} value={a.hostId}>
                    {a.hostname} ({a.hostId})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1">Nombre de la tarea</label>
              <input
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Ej. Backup nocturno 02:00h"
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1">Ruta exacta del ejecutable</label>
              <input
                required
                value={processPath}
                onChange={(e) => setProcessPath(e.target.value)}
                placeholder="C:\Program Files\Backup\agent.exe"
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm font-mono text-white"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">SHA-256 (opcional)</label>
                <input
                  value={expectedSha}
                  onChange={(e) => setExpectedSha(e.target.value)}
                  placeholder="hex..."
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-white"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Firmante (opcional)</label>
                <input
                  value={expectedSigner}
                  onChange={(e) => setExpectedSigner(e.target.value)}
                  placeholder="Veeam / Microsoft"
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1">Cuenta de usuario (opcional)</label>
              <input
                value={userAccount}
                onChange={(e) => setUserAccount(e.target.value)}
                placeholder="SYSTEM / backup"
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-white"
              />
            </div>

            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setScheduleMode('oneshot')}
                className={`py-1.5 rounded text-xs font-medium border ${
                  scheduleMode === 'oneshot'
                    ? 'bg-emerald-600/20 border-emerald-500 text-emerald-300'
                    : 'bg-slate-950 border-slate-800 text-slate-400'
                }`}
              >
                Ventana Puntual
              </button>
              <button
                type="button"
                onClick={() => setScheduleMode('cron')}
                className={`py-1.5 rounded text-xs font-medium border ${
                  scheduleMode === 'cron'
                    ? 'bg-emerald-600/20 border-emerald-500 text-emerald-300'
                    : 'bg-slate-950 border-slate-800 text-slate-400'
                }`}
              >
                Recurrente (Cron)
              </button>
            </div>

            {scheduleMode === 'oneshot' ? (
              <div>
                <label className="block text-xs text-slate-400 mb-1">Duración desde ahora (horas)</label>
                <input
                  type="number"
                  min={1}
                  max={168}
                  value={durationHours}
                  onChange={(e) => setDurationHours(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm text-white"
                />
              </div>
            ) : (
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Cron (5 campos)</label>
                  <input
                    value={cronExpr}
                    onChange={(e) => setCronExpr(e.target.value)}
                    placeholder="0 2 * * *"
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Duración (min)</label>
                  <input
                    type="number"
                    min={5}
                    max={1440}
                    value={cronDurationMin}
                    onChange={(e) => setCronDurationMin(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white"
                  />
                </div>
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Tope CPU (%)</label>
                <input
                  type="number"
                  min={10}
                  max={100}
                  value={maxCpu}
                  onChange={(e) => setMaxCpu(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Tope Disco I/O (L/E MB/s)</label>
                <input
                  type="number"
                  min={10}
                  max={5000}
                  value={maxDisk}
                  onChange={(e) => setMaxDisk(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={creating}
              className="w-full py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-sm font-medium disabled:opacity-50"
            >
              {creating ? 'Guardando y sincronizando...' : 'Crear y Sincronizar Preaviso'}
            </button>
          </form>

          {/* List of Windows */}
          <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-base font-semibold text-white">Preavisos Configurados</h3>
              <button
                onClick={loadWindows}
                className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300"
              >
                <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
              </button>
            </div>

            {windows.length === 0 ? (
              <div className="text-center py-12 text-slate-500 text-sm">
                No hay preavisos registrados todavía.
              </div>
            ) : (
              <div className="space-y-3">
                {windows.map((w) => {
                  const isRevoked = Boolean(w.revoked_at) || !w.enabled;
                  const isExpired = !w.cron_expr && w.ends_at > 0 && w.ends_at < nowUnix;
                  return (
                    <div key={w.id} className="bg-slate-950/70 border border-slate-800 rounded-lg p-3.5 flex items-start justify-between gap-4">
                      <div className="min-w-0 space-y-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="font-semibold text-white text-sm">{w.name}</span>
                          <span className="px-2 py-0.5 rounded text-xs bg-slate-800 text-slate-300 font-mono">
                            {w.host_id}
                          </span>
                          {isRevoked ? (
                            <span className="px-2 py-0.5 rounded text-xs bg-red-500/15 text-red-400">Revocado</span>
                          ) : isExpired ? (
                            <span className="px-2 py-0.5 rounded text-xs bg-slate-700 text-slate-400">Expirado</span>
                          ) : (
                            <span className="px-2 py-0.5 rounded text-xs bg-emerald-500/15 text-emerald-400 flex items-center gap-1">
                              <ShieldCheck className="w-3 h-3" /> Activo
                            </span>
                          )}
                        </div>
                        <div className="text-xs font-mono text-slate-400 truncate">{w.process_path}</div>
                        <div className="text-xs text-slate-500 flex flex-wrap gap-3">
                          {w.cron_expr ? (
                            <span>Cron: <code className="text-slate-300">{w.cron_expr}</code> ({w.duration_minutes} min)</span>
                          ) : (
                            <span>Hasta: {new Date(w.ends_at * 1000).toLocaleString()}</span>
                          )}
                          <span>Tope CPU: {w.max_cpu_percent || 100}%</span>
                          <span>Tope Disco I/O: {w.max_disk_mbps || '-'} MB/s</span>
                        </div>
                      </div>
                      {!isRevoked && (
                        <button
                          onClick={() => handleRevoke(w.id)}
                          className="p-2 rounded-lg text-red-400 hover:bg-red-500/15 transition-colors shrink-0"
                          title="Revocar preaviso"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      ) : (
        /* UEBA Sub-tab */
        <div className="space-y-6">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <Cpu className="w-5 h-5 text-sky-400" />
              <select
                value={selectedHost}
                onChange={(e) => setSelectedHost(e.target.value)}
                className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white"
              >
                {agents.map((a) => (
                  <option key={a.hostId} value={a.hostId}>
                    {a.hostname} ({a.hostId})
                  </option>
                ))}
              </select>
              {uebaProfile && (
                <span className={`px-2.5 py-1 rounded text-xs font-medium ${
                  uebaProfile.learning
                    ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                    : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                }`}>
                  {uebaProfile.learning ? 'En aprendizaje' : 'Baseline Activo'}
                </span>
              )}
            </div>
            {uebaProfile && (
              <div className="flex items-center gap-4 text-xs text-slate-400">
                <span>Franjas listas: <strong className="text-white">{uebaProfile.ready_buckets}/{uebaProfile.total_buckets}</strong></span>
                <span>Binarios conocidos: <strong className="text-white">{uebaProfile.known_binaries}</strong></span>
                <span>Procesos analizados: <strong className="text-white">{uebaProfile.process_samples}</strong></span>
              </div>
            )}
          </div>

          {uebaLoading ? (
            <div className="text-center py-10 text-slate-400 text-sm">Cargando perfil UEBA...</div>
          ) : !uebaProfile ? (
            <div className="text-center py-10 text-slate-500 text-sm">Selecciona un agente con telemetría para ver su baseline horario.</div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                <h3 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
                  <Activity className="w-4 h-4 text-emerald-400" />
                  Perfil Horario Aprendido (CPU / Disco / Red)
                </h3>
                {uebaProfile.buckets.length === 0 ? (
                  <p className="text-xs text-slate-500">Sin muestras de recursos aún.</p>
                ) : (
                  <div className="max-h-96 overflow-y-auto space-y-1.5">
                    {uebaProfile.buckets.map((b, i) => (
                      <div key={i} className="flex items-center justify-between text-xs bg-slate-950/70 px-3 py-2 rounded border border-slate-800/80">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-slate-300">{String(b.hour_of_day).padStart(2, '0')}:00h</span>
                          <span className="text-slate-500">{b.is_weekend ? 'Finde' : 'Laboral'}</span>
                          <span className="px-1.5 py-0.5 rounded bg-slate-800 text-sky-300 font-mono">{b.metric_name}</span>
                        </div>
                        <div className="text-slate-300 font-mono">
                          μ={b.ewma_mean.toFixed(1)} | p95={b.p95_estimate.toFixed(1)} (n={b.sample_count})
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                <h3 className="text-sm font-semibold text-white mb-3">Linajes Padre → Hijo Habituales</h3>
                {(!uebaProfile.top_lineages || uebaProfile.top_lineages.length === 0) ? (
                  <p className="text-xs text-slate-500">Sin linajes registrados todavía.</p>
                ) : (
                  <div className="max-h-96 overflow-y-auto space-y-1.5">
                    {uebaProfile.top_lineages.map((l, i) => (
                      <div key={i} className="flex items-center justify-between text-xs bg-slate-950/70 px-3 py-2 rounded border border-slate-800/80">
                        <span className="font-mono text-slate-200 truncate">
                          {l.parent_image} → <span className="text-emerald-300">{l.child_image}</span>
                        </span>
                        <span className="text-slate-400 shrink-0 ml-2">{l.seen_count}×</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
