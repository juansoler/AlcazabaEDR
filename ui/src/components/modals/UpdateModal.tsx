"use client";

import React, { useState } from 'react';
import {
  X, Download, RefreshCw, ShieldCheck, ExternalLink, Copy, Check, Terminal, AlertCircle, Sparkles
} from 'lucide-react';
import type { SystemUpdateStatus } from '@/lib/types';

interface UpdateModalProps {
  status: SystemUpdateStatus;
  onClose: () => void;
  onCheckNow: () => Promise<void>;
  onUpdateServer: () => Promise<{ status: string; message?: string; manual_command?: string }>;
  onUpdateSignatures: () => Promise<{ status: string; message?: string }>;
}

export function UpdateModal({
  status,
  onClose,
  onCheckNow,
  onUpdateServer,
  onUpdateSignatures,
}: UpdateModalProps) {
  const [checking, setChecking] = useState(false);
  const [updatingServer, setUpdatingServer] = useState(false);
  const [reloadingSigs, setReloadingSigs] = useState(false);
  const [copied, setCopied] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'info' | 'success' | 'error'; text: string } | null>(null);
  const [showManualCmd, setShowManualCmd] = useState(!status.server_auto_update_configured);

  const handleCheck = async () => {
    setChecking(true);
    setFeedback(null);
    try {
      await onCheckNow();
      setFeedback({ type: 'info', text: 'Comprobación completada.' });
    } catch {
      setFeedback({ type: 'error', text: 'No se pudo comprobar actualizaciones.' });
    } finally {
      setChecking(false);
    }
  };

  const handleServerUpdate = async () => {
    setUpdatingServer(true);
    setFeedback(null);
    try {
      const res = await onUpdateServer();
      if (res.status === 'manual') {
        setShowManualCmd(true);
        setFeedback({ type: 'info', text: res.message || 'Ejecuta el comando en el host para actualizar el servidor.' });
      } else if (res.status === 'updating') {
        setFeedback({ type: 'success', text: res.message || 'Actualización del servidor iniciada.' });
      } else {
        setFeedback({ type: 'info', text: res.message || 'Estado actualizado.' });
      }
    } catch {
      setFeedback({ type: 'error', text: 'Error al iniciar la actualización del servidor.' });
    } finally {
      setUpdatingServer(false);
    }
  };

  const handleSignaturesUpdate = async () => {
    setReloadingSigs(true);
    setFeedback(null);
    try {
      const res = await onUpdateSignatures();
      if (res.status === 'ok') {
        setFeedback({ type: 'success', text: res.message || 'Firmas recargadas correctamente.' });
      } else {
        setFeedback({ type: 'error', text: res.message || 'Error al actualizar firmas.' });
      }
    } catch {
      setFeedback({ type: 'error', text: 'Error al actualizar las firmas.' });
    } finally {
      setReloadingSigs(false);
    }
  };

  const copyCommand = async () => {
    try {
      await navigator.clipboard.writeText(status.manual_command);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
      <div className="bg-slate-800 border border-slate-700 rounded-xl w-full max-w-2xl shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-700 bg-slate-900/60">
          <div className="flex items-center gap-2.5">
            <Sparkles className="w-5 h-5 text-emerald-400" />
            <div>
              <h2 className="text-base font-semibold text-white">Actualizaciones y Firmas</h2>
              <p className="text-xs text-slate-400">
                Repositorio: {status.repo}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={handleCheck}
              disabled={checking}
              className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-700 hover:bg-slate-600 text-xs text-slate-200 disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${checking ? 'animate-spin' : ''}`} />
              Comprobar
            </button>
            <button
              onClick={onClose}
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-700"
              aria-label="Cerrar"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="p-5 space-y-4 max-h-[75vh] overflow-y-auto">
          {feedback && (
            <div
              className={`px-3 py-2.5 rounded-lg text-xs flex items-start gap-2 border ${
                feedback.type === 'success'
                  ? 'bg-emerald-900/30 border-emerald-700/60 text-emerald-300'
                  : feedback.type === 'error'
                  ? 'bg-red-900/30 border-red-700/60 text-red-300'
                  : 'bg-blue-900/30 border-blue-700/60 text-blue-200'
              }`}
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{feedback.text}</span>
            </div>
          )}

          {/* Server Version Section */}
          <div className="bg-slate-900/50 border border-slate-700 rounded-lg p-4 space-y-3">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-white">Versión del servidor</h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Actual: <span className="font-mono text-slate-200">{status.current_version || 'dev'}</span>
                  {status.latest_version && (
                    <>
                      {' · '}Última disponible:{' '}
                      <span className={`font-mono ${status.update_available ? 'text-emerald-400 font-semibold' : 'text-slate-200'}`}>
                        {status.latest_version}
                      </span>
                    </>
                  )}
                </p>
              </div>
              {status.release_url && (
                <a
                  href={status.release_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex items-center gap-1 text-xs text-emerald-400 hover:text-emerald-300 shrink-0"
                >
                  Ver release
                  <ExternalLink className="w-3 h-3" />
                </a>
              )}
            </div>

            {status.update_available && status.release_notes && (
              <pre className="text-xs text-slate-300 bg-slate-950/60 border border-slate-700/70 rounded-lg p-3 whitespace-pre-wrap max-h-40 overflow-y-auto font-sans">
                {status.release_notes}
              </pre>
            )}

            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={handleServerUpdate}
                disabled={updatingServer || status.updating}
                className="flex items-center gap-2 px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5" />
                {updatingServer || status.updating
                  ? 'Actualizando servidor...'
                  : status.server_auto_update_configured
                  ? 'Actualizar servidor ahora'
                  : 'Cómo actualizar servidor'}
              </button>
              <span className="text-[11px] text-slate-400">
                Una vez actualizado el servidor, los agentes se auto-actualizan solos.
              </span>
            </div>

            {showManualCmd && status.manual_command && (
              <div className="bg-slate-950 border border-slate-700 rounded-lg p-3 space-y-1.5">
                <div className="flex items-center justify-between text-[11px] text-slate-400">
                  <span className="flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5" />
                    Ejecutar en el host del servidor:
                  </span>
                  <button
                    onClick={copyCommand}
                    className="flex items-center gap-1 text-emerald-400 hover:text-emerald-300"
                  >
                    {copied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    {copied ? 'Copiado' : 'Copiar'}
                  </button>
                </div>
                <code className="block text-xs text-emerald-300 font-mono break-all">
                  {status.manual_command}
                </code>
              </div>
            )}
          </div>

          {/* Signatures / Rules Section */}
          <div className="bg-slate-900/50 border border-slate-700 rounded-lg p-4 space-y-3">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-white flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-emerald-400" />
                  Firmas y reglas (Sigma / YARA / Feeds)
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  {status.signatures_update_available
                    ? `Hay nuevas firmas en el repositorio (${status.latest_rules_sha}).`
                    : 'Firmas al día con el último estado comprobado.'}
                </p>
                {status.latest_rules_message && (
                  <p className="text-xs text-slate-300 mt-1">
                    Último cambio: <span className="italic">{status.latest_rules_message}</span>
                  </p>
                )}
              </div>
              {status.latest_rules_url && (
                <a
                  href={status.latest_rules_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex items-center gap-1 text-xs text-emerald-400 hover:text-emerald-300 shrink-0"
                >
                  Ver commit
                  <ExternalLink className="w-3 h-3" />
                </a>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={handleSignaturesUpdate}
                disabled={reloadingSigs || status.reloading_signatures}
                className="flex items-center gap-2 px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${(reloadingSigs || status.reloading_signatures) ? 'animate-spin' : ''}`} />
                {reloadingSigs || status.reloading_signatures
                  ? 'Actualizando firmas...'
                  : 'Actualizar y recargar firmas'}
              </button>
              {status.last_signatures_reload_at && (
                <span className="text-[11px] text-slate-400">
                  Última recarga: {new Date(status.last_signatures_reload_at).toLocaleString()}
                </span>
              )}
            </div>
          </div>

          {(status.update_error || status.check_error) && (
            <div className="text-[11px] text-amber-300 bg-amber-900/20 border border-amber-700/50 rounded-lg p-2.5">
              {status.update_error && <div>Error de actualización: {status.update_error}</div>}
              {status.check_error && <div>Aviso de comprobación: {status.check_error}</div>}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
