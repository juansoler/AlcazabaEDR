"use client";

import React, { useState } from 'react';
import {
  Shield, ShieldCheck, ShieldAlert, Eye, EyeOff, ArrowRight, ArrowLeft,
  CheckCircle2, Database, KeyRound, Lock, UserCheck, AlertCircle, Loader2
} from 'lucide-react';
import { completeInitialSetup } from '@/lib/api';
import type { AuthSession, PreventionMode, SetupStatus } from '@/lib/types';

function passwordStrength(pw: string): { label: string; score: number; color: string } {
  let score = 0;
  if (pw.length >= 8) score += 1;
  if (pw.length >= 12) score += 1;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score += 1;
  if (/\d/.test(pw)) score += 1;
  if (/[^A-Za-z0-9]/.test(pw)) score += 1;
  if (score <= 1) return { label: 'Débil', score: 20, color: 'bg-red-500' };
  if (score === 2) return { label: 'Básica', score: 45, color: 'bg-amber-500' };
  if (score === 3) return { label: 'Buena', score: 70, color: 'bg-blue-500' };
  return { label: 'Fuerte', score: 100, color: 'bg-emerald-500' };
}

export function SetupWizard({
  status,
  onComplete,
}: {
  status: SetupStatus;
  onComplete: (session: AuthSession) => void;
}) {
  const [step, setStep] = useState(1);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Paso 1: Sistema
  const [orgName, setOrgName] = useState(status.organization_name || 'Sentinel EDR');
  const [preventionMode, setPreventionMode] = useState<PreventionMode>(
    status.prevention_mode || 'smart_quarantine'
  );

  // Paso 2: Administrador
  const [username, setUsername] = useState('admin');
  const [displayName, setDisplayName] = useState('Administrador');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPw, setShowPw] = useState(false);

  // Paso 3: Seguridad opcional
  const [endpointPassword, setEndpointPassword] = useState('');
  const [endpointMaxPause, setEndpointMaxPause] = useState(60);
  const [vtKey, setVtKey] = useState('');
  const [abuseIPDBKey, setAbuseIPDBKey] = useState('');
  const [abuseCHKey, setAbuseCHKey] = useState('');

  const strength = passwordStrength(password);

  const validateStep = (s: number): string | null => {
    if (s === 1) {
      if (!orgName.trim()) return 'Introduce un nombre para la organización o instancia.';
    }
    if (s === 2) {
      const u = username.trim();
      if (!/^[a-zA-Z0-9._-]{3,64}$/.test(u)) {
        return 'El usuario debe tener entre 3 y 64 caracteres (letras, números, ., _ o -).';
      }
      if (password.trim().length < 8) {
        return 'La contraseña de administrador debe tener al menos 8 caracteres.';
      }
      if (password !== confirmPassword) {
        return 'Las contraseñas no coinciden.';
      }
    }
    if (s === 3) {
      if (endpointPassword.trim().length > 0 && endpointPassword.trim().length < 6) {
        return 'Si configuras la contraseña de escritorio, debe tener al menos 6 caracteres.';
      }
    }
    return null;
  };

  const nextStep = () => {
    const err = validateStep(step);
    if (err) {
      setError(err);
      return;
    }
    setError(null);
    setStep((prev) => Math.min(4, prev + 1));
  };

  const prevStep = () => {
    setError(null);
    setStep((prev) => Math.max(1, prev - 1));
  };

  const handleSubmit = async () => {
    setError(null);
    for (const s of [1, 2, 3]) {
      const err = validateStep(s);
      if (err) {
        setStep(s);
        setError(err);
        return;
      }
    }

    const hasThreatIntel = Boolean(vtKey.trim() || abuseIPDBKey.trim() || abuseCHKey.trim());
    try {
      setSubmitting(true);
      const session = await completeInitialSetup({
        username: username.trim().toLowerCase(),
        display_name: displayName.trim() || 'Administrador',
        email: email.trim(),
        password: password.trim(),
        organization_name: orgName.trim() || 'Sentinel EDR',
        prevention_mode: preventionMode,
        endpoint_password: endpointPassword.trim() || undefined,
        endpoint_max_pause_minutes: endpointPassword.trim() ? endpointMaxPause : undefined,
        threat_intel: hasThreatIntel
          ? {
              virustotal_api_key: vtKey.trim() || undefined,
              abuseipdb_api_key: abuseIPDBKey.trim() || undefined,
              abuseipdb_enabled: abuseIPDBKey.trim() ? true : undefined,
              abusech_auth_key: abuseCHKey.trim() || undefined,
            }
          : undefined,
      });
      onComplete(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo completar la configuración inicial.');
    } finally {
      setSubmitting(false);
    }
  };

  const preventionLabel =
    preventionMode === 'smart_quarantine'
      ? 'Auto-Cuarentena Inteligente'
      : preventionMode === 'strict_containment'
      ? 'Contención Estricta'
      : 'Solo Detectar';

  const steps = [
    { num: 1, title: 'Sistema' },
    { num: 2, title: 'Administrador' },
    { num: 3, title: 'Seguridad' },
    { num: 4, title: 'Resumen' },
  ];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-4">
      <div className="w-full max-w-3xl bg-slate-900 border border-slate-700 rounded-2xl shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="bg-slate-950/60 border-b border-slate-800 px-8 py-6 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-emerald-500/15 border border-emerald-500/30">
              <Shield className="w-7 h-7 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-white">Asistente de Configuración Inicial</h1>
              <p className="text-xs text-slate-400">
                Configura tu instancia de Sentinel EDR antes de comenzar
              </p>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded-full text-xs font-mono bg-slate-800 border border-slate-700 text-slate-300">
            v{status.version || 'dev'}
          </span>
        </div>

        {/* Stepper */}
        <div className="px-8 py-4 border-b border-slate-800 bg-slate-900/80">
          <div className="grid grid-cols-4 gap-2">
            {steps.map((s) => {
              const active = step === s.num;
              const done = step > s.num;
              return (
                <div key={s.num} className="flex items-center gap-2">
                  <div
                    className={`w-7 h-7 rounded-full flex items-center justify-center text-xs font-bold shrink-0 border transition-colors ${
                      done
                        ? 'bg-emerald-600 border-emerald-500 text-white'
                        : active
                        ? 'bg-emerald-500/20 border-emerald-400 text-emerald-300'
                        : 'bg-slate-800 border-slate-700 text-slate-500'
                    }`}
                  >
                    {done ? <CheckCircle2 className="w-4 h-4" /> : s.num}
                  </div>
                  <span
                    className={`text-xs font-medium truncate ${
                      active ? 'text-white' : done ? 'text-emerald-400' : 'text-slate-500'
                    }`}
                  >
                    {s.title}
                  </span>
                </div>
              );
            })}
          </div>
        </div>

        {/* Content */}
        <div className="p-8 space-y-6">
          {error && (
            <div className="flex items-start gap-2.5 p-3 rounded-lg bg-red-950/50 border border-red-700/70 text-red-200 text-sm">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
              <span>{error}</span>
            </div>
          )}

          {/* STEP 1: System */}
          {step === 1 && (
            <div className="space-y-5">
              <div>
                <h2 className="text-lg font-semibold text-white">Bienvenido a Sentinel EDR</h2>
                <p className="text-sm text-slate-400 mt-1">
                  Verifica el estado de los servicios y define el nombre y modo de protección inicial del sistema.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800 flex items-center gap-2.5">
                  <Database className="w-4 h-4 text-emerald-400 shrink-0" />
                  <div className="min-w-0">
                    <div className="text-[11px] text-slate-400">ClickHouse</div>
                    <div className={`text-xs font-semibold ${status.databases.clickhouse === 'connected' ? 'text-emerald-400' : 'text-amber-400'}`}>
                      {status.databases.clickhouse === 'connected' ? 'Conectado' : status.databases.clickhouse}
                    </div>
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800 flex items-center gap-2.5">
                  <Database className="w-4 h-4 text-blue-400 shrink-0" />
                  <div className="min-w-0">
                    <div className="text-[11px] text-slate-400">PostgreSQL</div>
                    <div className={`text-xs font-semibold ${status.databases.postgres === 'connected' ? 'text-emerald-400' : 'text-amber-400'}`}>
                      {status.databases.postgres === 'connected' ? 'Conectado' : status.databases.postgres === 'disabled' ? 'Modo local (archivo)' : status.databases.postgres}
                    </div>
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800 flex items-center gap-2.5">
                  <Lock className="w-4 h-4 text-purple-400 shrink-0" />
                  <div className="min-w-0">
                    <div className="text-[11px] text-slate-400">mTLS gRPC</div>
                    <div className={`text-xs font-semibold ${status.tls_enabled ? 'text-emerald-400' : 'text-amber-400'}`}>
                      {status.tls_enabled ? 'Activo' : 'Modo desarrollo'}
                    </div>
                  </div>
                </div>
              </div>

              <div>
                <label className="block text-sm font-medium text-slate-200 mb-1.5">
                  Nombre de la organización o instancia
                </label>
                <input
                  type="text"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="Ej: Mi Empresa SOC"
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div>
                <label className="block text-sm font-medium text-slate-200 mb-2">
                  Modo de prevención inicial
                </label>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  {([
                    {
                      id: 'detect_only' as PreventionMode,
                      title: 'Solo Detectar',
                      icon: Eye,
                      desc: 'Alertas y notificaciones manuales sin cuarentena automática.',
                    },
                    {
                      id: 'smart_quarantine' as PreventionMode,
                      title: 'Auto-Cuarentena',
                      icon: ShieldCheck,
                      desc: 'Recomendado. Aísla archivos maliciosos confirmados automáticamente.',
                    },
                    {
                      id: 'strict_containment' as PreventionMode,
                      title: 'Contención Estricta',
                      icon: ShieldAlert,
                      desc: 'Cuarentena automática y cierre de procesos críticos no protegidos.',
                    },
                  ]).map((opt) => {
                    const Icon = opt.icon;
                    const active = preventionMode === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => setPreventionMode(opt.id)}
                        className={`text-left p-3.5 rounded-xl border transition-all ${
                          active
                            ? 'bg-emerald-950/30 border-emerald-500/70'
                            : 'bg-slate-950/40 border-slate-800 hover:border-slate-600'
                        }`}
                      >
                        <div className="flex items-center gap-2 mb-1">
                          <Icon className={`w-4 h-4 ${active ? 'text-emerald-400' : 'text-slate-400'}`} />
                          <span className="text-sm font-semibold text-white">{opt.title}</span>
                        </div>
                        <p className="text-xs text-slate-400 leading-relaxed">{opt.desc}</p>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          )}

          {/* STEP 2: Admin Account */}
          {step === 2 && (
            <div className="space-y-4">
              <div>
                <h2 className="text-lg font-semibold text-white flex items-center gap-2">
                  <UserCheck className="w-5 h-5 text-emerald-400" />
                  Crear Cuenta de Administrador
                </h2>
                <p className="text-sm text-slate-400 mt-1">
                  Esta cuenta tendrá acceso completo al sistema, incluyendo la creación y gestión de otros usuarios y roles.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium text-slate-200 mb-1.5">
                    Usuario <span className="text-red-400">*</span>
                  </label>
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    autoComplete="username"
                    placeholder="admin"
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-emerald-500"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-slate-200 mb-1.5">
                    Nombre completo
                  </label>
                  <input
                    type="text"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Administrador del sistema"
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-emerald-500"
                  />
                </div>
              </div>

              <div>
                <label className="block text-sm font-medium text-slate-200 mb-1.5">
                  Correo electrónico (opcional)
                </label>
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@empresa.com"
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium text-slate-200 mb-1.5">
                    Contraseña <span className="text-red-400">*</span>
                  </label>
                  <div className="relative">
                    <input
                      type={showPw ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      autoComplete="new-password"
                      placeholder="Mínimo 8 caracteres"
                      className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 pr-10 text-sm text-white focus:outline-none focus:border-emerald-500"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPw(!showPw)}
                      className="absolute right-2.5 top-2.5 text-slate-400 hover:text-white"
                      tabIndex={-1}
                    >
                      {showPw ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                  {password.length > 0 && (
                    <div className="mt-2 space-y-1">
                      <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                        <div
                          className={`h-full transition-all ${strength.color}`}
                          style={{ width: `${strength.score}%` }}
                        />
                      </div>
                      <div className="text-[11px] text-slate-400">
                        Seguridad: <span className="text-slate-200 font-medium">{strength.label}</span>
                      </div>
                    </div>
                  )}
                </div>
                <div>
                  <label className="block text-sm font-medium text-slate-200 mb-1.5">
                    Confirmar contraseña <span className="text-red-400">*</span>
                  </label>
                  <input
                    type={showPw ? 'text' : 'password'}
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    autoComplete="new-password"
                    placeholder="Repite la contraseña"
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-emerald-500"
                  />
                </div>
              </div>
            </div>
          )}

          {/* STEP 3: Optional Security */}
          {step === 3 && (
            <div className="space-y-5">
              <div>
                <h2 className="text-lg font-semibold text-white flex items-center gap-2">
                  <KeyRound className="w-5 h-5 text-emerald-400" />
                  Configuración de Seguridad Opcional
                </h2>
                <p className="text-sm text-slate-400 mt-1">
                  Puedes dejar estos campos vacíos y configurarlos más adelante en la sección Configuración.
                </p>
              </div>

              <div className="p-4 rounded-xl bg-slate-950/50 border border-slate-800 space-y-3">
                <h3 className="text-sm font-semibold text-slate-200">
                  Contraseña de desbloqueo en escritorio (Agentes Windows / Linux)
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="sm:col-span-2">
                    <input
                      type="password"
                      value={endpointPassword}
                      onChange={(e) => setEndpointPassword(e.target.value)}
                      placeholder="Opcional (mínimo 6 caracteres)"
                      className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                  <div>
                    <select
                      value={endpointMaxPause}
                      onChange={(e) => setEndpointMaxPause(Number(e.target.value))}
                      className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-emerald-500"
                    >
                      <option value={15}>Pausa máx. 15 min</option>
                      <option value={30}>Pausa máx. 30 min</option>
                      <option value={60}>Pausa máx. 60 min</option>
                      <option value={240}>Pausa máx. 4 h</option>
                    </select>
                  </div>
                </div>
              </div>

              <div className="p-4 rounded-xl bg-slate-950/50 border border-slate-800 space-y-3">
                <h3 className="text-sm font-semibold text-slate-200">
                  API Keys de Threat Intelligence (opcional)
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">VirusTotal</label>
                    <input
                      type="password"
                      value={vtKey}
                      onChange={(e) => setVtKey(e.target.value)}
                      placeholder="Opcional"
                      className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">AbuseIPDB</label>
                    <input
                      type="password"
                      value={abuseIPDBKey}
                      onChange={(e) => setAbuseIPDBKey(e.target.value)}
                      placeholder="Opcional"
                      className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Abuse.ch Auth-Key</label>
                    <input
                      type="password"
                      value={abuseCHKey}
                      onChange={(e) => setAbuseCHKey(e.target.value)}
                      placeholder="Opcional"
                      className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* STEP 4: Summary */}
          {step === 4 && (
            <div className="space-y-5">
              <div>
                <h2 className="text-lg font-semibold text-white">Todo listo para comenzar</h2>
                <p className="text-sm text-slate-400 mt-1">
                  Revisa la configuración antes de finalizar el asistente e iniciar sesión automáticamente.
                </p>
              </div>

              <div className="rounded-xl bg-slate-950/60 border border-slate-800 divide-y divide-slate-800 text-sm">
                <div className="px-4 py-3 flex justify-between gap-4">
                  <span className="text-slate-400">Organización</span>
                  <span className="text-white font-medium">{orgName.trim() || 'Sentinel EDR'}</span>
                </div>
                <div className="px-4 py-3 flex justify-between gap-4">
                  <span className="text-slate-400">Modo de prevención</span>
                  <span className="text-emerald-400 font-medium">{preventionLabel}</span>
                </div>
                <div className="px-4 py-3 flex justify-between gap-4">
                  <span className="text-slate-400">Usuario administrador</span>
                  <span className="text-white font-mono">{username.trim().toLowerCase()}</span>
                </div>
                <div className="px-4 py-3 flex justify-between gap-4">
                  <span className="text-slate-400">Nombre / Correo</span>
                  <span className="text-slate-200">
                    {displayName.trim() || 'Administrador'}
                    {email.trim() ? ` (${email.trim()})` : ''}
                  </span>
                </div>
                <div className="px-4 py-3 flex justify-between gap-4">
                  <span className="text-slate-400">Contraseña de escritorio</span>
                  <span className="text-slate-200">
                    {endpointPassword.trim() ? `Configurada (pausa máx. ${endpointMaxPause} min)` : 'No configurada (omitida)'}
                  </span>
                </div>
                <div className="px-4 py-3 flex justify-between gap-4">
                  <span className="text-slate-400">API Keys Threat Intel</span>
                  <span className="text-slate-200">
                    {[
                      vtKey.trim() && 'VirusTotal',
                      abuseIPDBKey.trim() && 'AbuseIPDB',
                      abuseCHKey.trim() && 'Abuse.ch',
                    ]
                      .filter(Boolean)
                      .join(', ') || 'Ninguna (se puede añadir después)'}
                  </span>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Footer actions */}
        <div className="px-8 py-4 bg-slate-950/60 border-t border-slate-800 flex items-center justify-between gap-3">
          {step > 1 ? (
            <button
              type="button"
              onClick={prevStep}
              disabled={submitting}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm text-slate-200 transition-colors disabled:opacity-50"
            >
              <ArrowLeft className="w-4 h-4" />
              Anterior
            </button>
          ) : (
            <div />
          )}

          {step < 4 ? (
            <button
              type="button"
              onClick={nextStep}
              className="flex items-center gap-2 px-5 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-sm font-semibold text-white transition-colors"
            >
              Siguiente
              <ArrowRight className="w-4 h-4" />
            </button>
          ) : (
            <button
              type="button"
              onClick={handleSubmit}
              disabled={submitting}
              className="flex items-center gap-2 px-6 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-sm font-semibold text-white transition-colors disabled:opacity-60"
            >
              {submitting ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Configurando...
                </>
              ) : (
                <>
                  <CheckCircle2 className="w-4 h-4" />
                  Finalizar y entrar
                </>
              )}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
