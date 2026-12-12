"use client";

import React, { useEffect, useState } from 'react';
import {
  Globe, Mail, ShieldAlert, ShieldCheck, RefreshCw, Ban, Trash2, Upload,
  Search, AlertTriangle, FileWarning, Link2, CheckCircle2, Lock
} from 'lucide-react';
import {
  addURLAllowlistEntry, addURLBlockEntry, deleteEmailQuarantine, evaluateURL,
  fetchActiveURLBlocks, fetchEmailQuarantine, fetchProtectionStatus, fetchURLAllowlist,
  fetchURLBlocklist, inspectEmail, refreshURLFeeds, removeURLAllowlistEntry,
  removeURLBlockEntry, unblockURLTarget
} from '@/lib/api';
import type {
  ActiveURLBlockEntry, EmailInspectionResult, QuarantinedEmailRecord,
  URLAllowlistEntry, URLBlockEntry, URLEvaluationResult, URLFeedStatus
} from '@/lib/types';

export function WebEmailProtectionView({
  onNotify,
}: {
  onNotify?: (msg: string, type: 'success' | 'error' | 'warning' | 'info') => void;
}) {
  const [urlFeeds, setUrlFeeds] = useState<URLFeedStatus | null>(null);
  const [blockedEmailsCount, setBlockedEmailsCount] = useState(0);
  const [smtpProxyAddr, setSmtpProxyAddr] = useState('');
  const [blocklist, setBlocklist] = useState<URLBlockEntry[]>([]);
  const [activeBlocks, setActiveBlocks] = useState<ActiveURLBlockEntry[]>([]);
  const [urlAllowlist, setUrlAllowlist] = useState<URLAllowlistEntry[]>([]);
  const [quarantinedEmails, setQuarantinedEmails] = useState<QuarantinedEmailRecord[]>([]);
  const [loading, setLoading] = useState(false);

  const [urlInput, setUrlInput] = useState('');
  const [processContextInput, setProcessContextInput] = useState('');
  const [includeOnline, setIncludeOnline] = useState(true);
  const [urlEval, setUrlEval] = useState<URLEvaluationResult | null>(null);
  const [blockReason, setBlockReason] = useState('');
  const [quickUnblockTarget, setQuickUnblockTarget] = useState('');
  const [allowInput, setAllowInput] = useState('');
  const [allowReason, setAllowReason] = useState('');

  const [rawEML, setRawEML] = useState('');
  const [emailResult, setEmailResult] = useState<EmailInspectionResult | null>(null);

  const loadAll = async () => {
    try {
      const [st, bl, ab, al, eq] = await Promise.all([
        fetchProtectionStatus(),
        fetchURLBlocklist(),
        fetchActiveURLBlocks(),
        fetchURLAllowlist(),
        fetchEmailQuarantine(),
      ]);
      setUrlFeeds(st.url_feeds || null);
      setBlockedEmailsCount(Number(st.blocked_emails || 0));
      setSmtpProxyAddr(String(st.smtp_proxy_addr || ''));
      setBlocklist(Array.isArray(bl.entries) ? bl.entries : []);
      setActiveBlocks(Array.isArray(ab.entries) ? ab.entries : []);
      setUrlAllowlist(Array.isArray(al.entries) ? al.entries : []);
      setQuarantinedEmails(Array.isArray(eq.emails) ? eq.emails : []);
    } catch (e) {
      onNotify?.(e instanceof Error ? e.message : 'Error cargando datos de protección', 'error');
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleRefreshFeeds = async () => {
    setLoading(true);
    try {
      const res = await refreshURLFeeds();
      setUrlFeeds(res.stats || null);
      onNotify?.('Bases de datos de URLs maliciosas actualizadas', 'success');
    } catch (e) {
      onNotify?.(e instanceof Error ? e.message : 'Error refrescando feeds', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleEvaluateURL = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    setLoading(true);
    try {
      const res = await evaluateURL({
        url: urlInput.trim(),
        process_name: processContextInput.trim() || undefined,
        include_online: includeOnline,
      });
      setUrlEval(res);
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Error evaluando URL', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleBlockTarget = async (target: string) => {
    if (!target.trim()) return;
    setLoading(true);
    try {
      const res = await addURLBlockEntry({
        target: target.trim(),
        category: 'custom_block',
        reason: blockReason.trim() || 'Bloqueo manual desde consola Sentinel',
        push_to_agents: true,
      });
      setBlockReason('');
      onNotify?.(`Bloqueado y enviado a ${res.pushed_agents ?? 0} agente(s)`, 'success');
      await loadAll();
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Error añadiendo bloqueo', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleRemoveBlock = async (id: string) => {
    setLoading(true);
    try {
      await removeURLBlockEntry(id);
      onNotify?.('Dominio/URL desbloqueado en consola y agentes', 'info');
      await loadAll();
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Error desbloqueando', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleUnblockTarget = async (target: string, hostId?: string, addToAllowlist = false) => {
    const clean = target.trim();
    if (!clean) return;
    setLoading(true);
    try {
      const res = await unblockURLTarget({
        target: clean,
        host_id: hostId && hostId !== 'all' ? hostId : undefined,
        add_to_allowlist: addToAllowlist,
        reason: addToAllowlist
          ? 'Desbloqueado y añadido a lista blanca desde consola Sentinel'
          : 'Desbloqueado desde consola Sentinel',
      });
      setQuickUnblockTarget('');
      onNotify?.(
        addToAllowlist
          ? `${clean} desbloqueado y añadido a Lista Blanca (${res.pushed_agents ?? 0} agente(s))`
          : `${clean} desbloqueado en ${res.pushed_agents ?? 0} agente(s)`,
        'success'
      );
      await loadAll();
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Error desbloqueando objetivo', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleAddAllowlist = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!allowInput.trim()) return;
    setLoading(true);
    try {
      const res = await addURLAllowlistEntry({
        target: allowInput.trim(),
        reason: allowReason.trim() || undefined,
      });
      setAllowInput('');
      setAllowReason('');
      onNotify?.(
        `Añadido a Lista Blanca y sincronizado con ${res.pushed_agents ?? 0} agente(s)`,
        'success'
      );
      await loadAll();
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Error añadiendo a lista blanca', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleRemoveAllowlist = async (id: string) => {
    setLoading(true);
    try {
      await removeURLAllowlistEntry(id);
      onNotify?.('Entrada eliminada de la Lista Blanca', 'info');
      await loadAll();
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Error eliminando de lista blanca', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleInspectEmail = async () => {
    if (!rawEML.trim()) return;
    setLoading(true);
    try {
      const res = await inspectEmail(rawEML);
      setEmailResult(res);
      if (res.blocked) {
        onNotify?.('Correo malicioso bloqueado y enviado a cuarentena', 'warning');
      } else {
        onNotify?.(`Inspección completada: veredicto ${res.verdict}`, 'info');
      }
      await loadAll();
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Error inspeccionando correo', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleUploadEML = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setRawEML(text);
  };

  const handleDeleteQuarantine = async (id: string) => {
    try {
      await deleteEmailQuarantine(id);
      onNotify?.('Registro de correo eliminado', 'info');
      await loadAll();
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Error eliminando registro', 'error');
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold flex items-center gap-2">
            <Globe className="w-6 h-6 text-emerald-400" />
            Protección Web (URLs) y Correo Electrónico
          </h2>
          <p className="text-sm text-slate-400">
            Detección y bloqueo activo contra bases de datos públicas (URLhaus, OpenPhish, PhishTank, Phishing.Database, ThreatFox) e inspección profunda de correos y adjuntos (hash, tipo, entropía, cabecera mágica, macros).
          </p>
        </div>
        <button
          onClick={handleRefreshFeeds}
          disabled={loading}
          className="flex items-center gap-2 px-4 py-2 bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 rounded-lg text-sm font-medium transition-colors"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          Actualizar Feeds Públicos
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-700 rounded-xl p-4">
          <div className="text-xs text-slate-400">URLs Maliciosas (Feeds)</div>
          <div className="text-2xl font-bold text-red-400 mt-1">{urlFeeds?.total_urls?.toLocaleString() ?? 0}</div>
          <div className="text-[11px] text-slate-500 mt-1">
            URLhaus: {urlFeeds?.source_counts?.urlhaus ?? 0} • OpenPhish: {urlFeeds?.source_counts?.openphish ?? 0} • Phishunt: {urlFeeds?.source_counts?.phishunt ?? 0}
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-700 rounded-xl p-4">
          <div className="text-xs text-slate-400">Dominios Bloqueados (Feeds)</div>
          <div className="text-2xl font-bold text-amber-400 mt-1">{urlFeeds?.total_domains?.toLocaleString() ?? 0}</div>
          <div className="text-[11px] text-slate-500 mt-1">
            PhishTank: {urlFeeds?.source_counts?.phishtank ?? 0} • PhishStats: {urlFeeds?.source_counts?.phishstats ?? 0} • Phishing.DB: {urlFeeds?.source_counts?.phishing_database ?? 0} • IPs: {urlFeeds?.total_ips ?? 0}
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-700 rounded-xl p-4">
          <div className="text-xs text-slate-400">Lista Negra Personalizada</div>
          <div className="text-2xl font-bold text-purple-400 mt-1">{blocklist.length}</div>
          <div className="text-[11px] text-slate-500 mt-1">Sincronizada con agentes (hosts + DNS)</div>
        </div>
        <div className="bg-slate-900 border border-slate-700 rounded-xl p-4">
          <div className="text-xs text-slate-400">Correos Bloqueados</div>
          <div className="text-2xl font-bold text-orange-400 mt-1">{blockedEmailsCount}</div>
          <div className="text-[11px] text-slate-500 mt-1">
            {smtpProxyAddr ? `Proxy SMTP: ${smtpProxyAddr}` : 'Inspección endpoint + API'}
          </div>
        </div>
      </div>

      {urlFeeds?.source_errors && Object.keys(urlFeeds.source_errors).length > 0 && (
        <div className="bg-amber-950/40 border border-amber-700/50 rounded-xl px-4 py-2.5 text-xs text-amber-200 flex flex-wrap items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
          <span className="font-semibold">Avisos en feeds:</span>
          {Object.entries(urlFeeds.source_errors).map(([src, err]) => (
            <span key={src} className="bg-amber-900/50 border border-amber-700/40 px-2 py-0.5 rounded">
              {src}: {err}
            </span>
          ))}
        </div>
      )}

      {/* URL Evaluator & Blocklist */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 space-y-4">
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <Link2 className="w-5 h-5 text-cyan-400" />
            Evaluar y Bloquear URL / Dominio
          </h3>
          <form onSubmit={handleEvaluateURL} className="flex gap-2">
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://sitio-sospechoso.tk/login o dominio.com"
              className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white focus:outline-none focus:border-emerald-500"
            />
            <button
              type="submit"
              disabled={loading || !urlInput.trim()}
              className="px-4 py-2 bg-cyan-600 hover:bg-cyan-700 disabled:opacity-50 rounded-lg text-sm font-medium flex items-center gap-1.5"
            >
              <Search className="w-4 h-4" />
              Analizar
            </button>
          </form>

          <div className="flex flex-wrap items-center gap-3 text-xs text-slate-300">
            <select
              value={processContextInput}
              onChange={(e) => setProcessContextInput(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="">Proceso: Cualquiera (solo URL)</option>
              <option value="chrome.exe">chrome.exe (Navegador)</option>
              <option value="msedge.exe">msedge.exe (Navegador)</option>
              <option value="powershell.exe">powershell.exe (Alto riesgo)</option>
              <option value="mshta.exe">mshta.exe (Alto riesgo)</option>
              <option value="curl.exe">curl.exe (Alto riesgo)</option>
            </select>
            <label className="flex items-center gap-1.5 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={includeOnline}
                onChange={(e) => setIncludeOnline(e.target.checked)}
                className="rounded border-slate-600 bg-slate-950"
              />
              <span>Enriquecer con APIs online (GSB / VT / urlscan)</span>
            </label>
          </div>

          <div className="flex gap-2">
            <input
              type="text"
              value={blockReason}
              onChange={(e) => setBlockReason(e.target.value)}
              placeholder="Motivo del bloqueo (opcional)"
              className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-white"
            />
            <button
              type="button"
              disabled={loading || !urlInput.trim()}
              onClick={() => handleBlockTarget(urlInput)}
              className="px-3 py-1.5 bg-red-600 hover:bg-red-700 disabled:opacity-50 rounded-lg text-xs font-medium flex items-center gap-1.5"
            >
              <Ban className="w-3.5 h-3.5" />
              Bloquear en Endpoints
            </button>
          </div>

          {urlEval && (
            <div className={`rounded-lg border p-3.5 text-sm space-y-2.5 ${
              urlEval.verdict === 'block'
                ? 'bg-red-950/30 border-red-500/40'
                : urlEval.verdict === 'suspicious'
                ? 'bg-amber-950/30 border-amber-500/40'
                : 'bg-emerald-950/20 border-emerald-500/30'
            }`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold flex items-center gap-1.5">
                  {urlEval.verdict === 'block' ? (
                    <ShieldAlert className="w-4 h-4 text-red-400" />
                  ) : urlEval.verdict === 'suspicious' ? (
                    <AlertTriangle className="w-4 h-4 text-amber-400" />
                  ) : (
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                  )}
                  {(urlEval.risk_level || urlEval.verdict).toUpperCase()} — {urlEval.score}/100
                  {urlEval.confidence !== undefined && (
                    <span className="text-xs font-mono text-slate-300 ml-1">
                      (Confianza {Math.round(urlEval.confidence * 100)}%)
                    </span>
                  )}
                  {urlEval.cached && (
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">CACHÉ</span>
                  )}
                </span>
                {urlEval.sources?.length > 0 && (
                  <span className="text-xs font-mono text-slate-300">
                    Fuentes: {urlEval.sources.join(', ')}
                  </span>
                )}
              </div>

              {urlEval.privacy_skipped_online && urlEval.privacy_reason && (
                <div className="text-xs px-2.5 py-1.5 rounded bg-slate-900/90 border border-slate-700 text-sky-300">
                  Privacidad: {urlEval.privacy_reason}
                </div>
              )}

              {urlEval.typosquatting && (
                <div className="text-xs px-2.5 py-1.5 rounded bg-amber-950/50 border border-amber-500/40 text-amber-300">
                  Typosquatting detectado: {urlEval.typosquatting.reason}
                </div>
              )}

              {urlEval.score_breakdown && urlEval.score_breakdown.length > 0 && (
                <div className="space-y-1">
                  <div className="text-[11px] uppercase tracking-wide text-slate-400">Desglose de Scoring</div>
                  <div className="grid grid-cols-1 gap-1">
                    {urlEval.score_breakdown.map((f, i) => (
                      <div key={i} className="flex items-center justify-between gap-2 text-xs bg-slate-950/60 px-2.5 py-1 rounded border border-slate-800">
                        <span className="text-slate-300 truncate">{f.detail}</span>
                        <span className="font-mono text-amber-400 font-semibold">+{f.points}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {urlEval.online_results && urlEval.online_results.length > 0 && (
                <div className="space-y-1">
                  <div className="text-[11px] uppercase tracking-wide text-slate-400">APIs Online</div>
                  <div className="flex flex-wrap gap-2">
                    {urlEval.online_results.map((ol, i) => (
                      <span
                        key={i}
                        className={`text-xs px-2 py-1 rounded border font-mono ${
                          ol.malicious
                            ? 'bg-red-500/15 border-red-500/40 text-red-300'
                            : 'bg-slate-900 border-slate-700 text-slate-300'
                        }`}
                      >
                        {ol.source}: {ol.error ? `error (${ol.error})` : ol.detail}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {urlEval.reasons?.length > 0 && !urlEval.score_breakdown?.length && (
                <ul className="list-disc list-inside text-xs text-slate-300 space-y-0.5">
                  {urlEval.reasons.map((r, i) => <li key={i}>{r}</li>)}
                </ul>
              )}
            </div>
          )}
        </div>

        {/* Active Blocks Table (Manual + Auto-Policy) */}
        <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-lg font-semibold flex items-center gap-2">
              <Ban className="w-5 h-5 text-red-400" />
              Dominios y URLs Bloqueados ({activeBlocks.length})
            </h3>
            <span className="text-[11px] text-slate-400">Manuales: {blocklist.length}</span>
          </div>

          <div className="flex gap-2">
            <input
              type="text"
              value={quickUnblockTarget}
              onChange={(e) => setQuickUnblockTarget(e.target.value)}
              placeholder="Desbloquear dominio/URL manualmente (ej. google.com)"
              className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-white focus:outline-none focus:border-emerald-500"
            />
            <button
              type="button"
              disabled={loading || !quickUnblockTarget.trim()}
              onClick={() => handleUnblockTarget(quickUnblockTarget, undefined, false)}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 border border-slate-600 disabled:opacity-50 rounded-lg text-xs font-medium"
            >
              Desbloquear
            </button>
          </div>

          <div className="max-h-64 overflow-y-auto divide-y divide-slate-800 border border-slate-800 rounded-lg bg-slate-950/50">
            {activeBlocks.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                No hay bloqueos activos en endpoints. Los feeds públicos siguen protegidos automáticamente.
              </div>
            ) : (
              activeBlocks.map((item, idx) => (
                <div key={`${item.host_id}-${item.target}-${idx}`} className="p-3 flex items-center justify-between gap-3 text-xs">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-slate-200 truncate">{item.target}</span>
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                        item.source === 'custom_blocklist'
                          ? 'bg-purple-500/20 text-purple-300'
                          : 'bg-amber-500/20 text-amber-300'
                      }`}>
                        {item.source === 'custom_blocklist' ? 'Manual' : 'Auto-bloqueo'}
                      </span>
                      {item.host_id && item.host_id !== 'all' && (
                        <span className="text-[10px] font-mono text-slate-400">{item.host_id}</span>
                      )}
                    </div>
                    <div className="text-slate-500 truncate">{item.reason || item.target_type}</div>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      onClick={() => handleUnblockTarget(item.target, item.host_id, true)}
                      disabled={loading}
                      className="px-2 py-1 bg-emerald-600/20 hover:bg-emerald-600/40 text-emerald-300 rounded text-[11px] font-medium flex items-center gap-1"
                      title="Desbloquear y añadir a Lista Blanca"
                    >
                      <ShieldCheck className="w-3.5 h-3.5" />
                      Permitir
                    </button>
                    <button
                      onClick={() =>
                        item.custom_id
                          ? handleRemoveBlock(item.custom_id)
                          : handleUnblockTarget(item.target, item.host_id, false)
                      }
                      disabled={loading}
                      className="p-1.5 hover:bg-slate-800 rounded text-slate-400 hover:text-red-400"
                      title="Eliminar bloqueo"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Domain & URL Allowlist */}
      <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-lg font-semibold flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-emerald-400" />
              Lista Blanca de Dominios y URLs ({urlAllowlist.length})
            </h3>
            <p className="text-xs text-slate-400">
              Los dominios o URLs permitidos aquí omiten las alertas de reputación y se desbloquean automáticamente en todos los endpoints (hosts y políticas de navegador).
            </p>
          </div>
        </div>

        <form onSubmit={handleAddAllowlist} className="grid grid-cols-1 md:grid-cols-12 gap-2">
          <input
            type="text"
            value={allowInput}
            onChange={(e) => setAllowInput(e.target.value)}
            placeholder="google.com, intranet.empresa.local o https://..."
            className="md:col-span-5 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white focus:outline-none focus:border-emerald-500"
          />
          <input
            type="text"
            value={allowReason}
            onChange={(e) => setAllowReason(e.target.value)}
            placeholder="Motivo (opcional)"
            className="md:col-span-4 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white focus:outline-none focus:border-emerald-500"
          />
          <button
            type="submit"
            disabled={loading || !allowInput.trim()}
            className="md:col-span-3 px-4 py-2 bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 rounded-lg text-xs font-medium flex items-center justify-center gap-1.5"
          >
            <CheckCircle2 className="w-4 h-4" />
            Añadir a Lista Blanca
          </button>
        </form>

        <div className="max-h-56 overflow-y-auto divide-y divide-slate-800 border border-slate-800 rounded-lg bg-slate-950/50">
          {urlAllowlist.length === 0 ? (
            <div className="p-5 text-center text-xs text-slate-500">
              No hay dominios o URLs en la lista blanca personalizada.
            </div>
          ) : (
            urlAllowlist.map((entry) => (
              <div key={entry.entry_id} className="p-3 flex items-center justify-between gap-3 text-xs">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-emerald-300 truncate">{entry.value}</span>
                    <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] uppercase">
                      {entry.entry_type}
                    </span>
                  </div>
                  <div className="text-slate-500 truncate">{entry.description || entry.reason || 'Permitido por administrador'}</div>
                </div>
                <button
                  onClick={() => handleRemoveAllowlist(entry.entry_id)}
                  disabled={loading}
                  className="p-1.5 hover:bg-slate-800 rounded text-slate-400 hover:text-red-400"
                  title="Eliminar de lista blanca"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Email & Attachment Inspector */}
      <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-lg font-semibold flex items-center gap-2">
              <Mail className="w-5 h-5 text-orange-400" />
              Inspector Forense de Correos (.eml) y Adjuntos
            </h3>
            <p className="text-xs text-slate-400">
              Analiza cabeceras SPF/DKIM/DMARC, spoofing, enlaces maliciosos y adjuntos (SHA-256, entropía de Shannon, cabecera mágica vs extensión, macros VBA, PDF activos y ZIP cifrados).
            </p>
          </div>
          <label className="cursor-pointer px-3 py-1.5 bg-slate-800 hover:bg-slate-700 border border-slate-600 rounded-lg text-xs flex items-center gap-1.5">
            <Upload className="w-3.5 h-3.5" />
            Cargar archivo .eml
            <input type="file" accept=".eml,.txt" onChange={handleUploadEML} className="hidden" />
          </label>
        </div>

        <textarea
          rows={5}
          value={rawEML}
          onChange={(e) => setRawEML(e.target.value)}
          placeholder="Pega aquí el contenido MIME completo (.eml) del correo a inspeccionar..."
          className="w-full bg-slate-950 border border-slate-700 rounded-lg p-3 text-xs font-mono text-slate-200 focus:outline-none focus:border-emerald-500"
        />

        <div className="flex justify-end">
          <button
            onClick={handleInspectEmail}
            disabled={loading || !rawEML.trim()}
            className="px-4 py-2 bg-orange-600 hover:bg-orange-700 disabled:opacity-50 rounded-lg text-sm font-medium flex items-center gap-2"
          >
            <FileWarning className="w-4 h-4" />
            Analizar y Bloquear si es Malicioso
          </button>
        </div>

        {emailResult && (
          <div className="border border-slate-700 rounded-xl p-4 bg-slate-950/70 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {emailResult.blocked ? (
                  <ShieldAlert className="w-5 h-5 text-red-400" />
                ) : (
                  <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                )}
                <span className="font-semibold">
                  Veredicto: {emailResult.verdict.toUpperCase()} — Score {emailResult.analysis.risk_score}/100 ({emailResult.analysis.severity})
                </span>
              </div>
              <div className="flex gap-2 text-xs font-mono">
                <span className="px-2 py-0.5 rounded bg-slate-800">SPF: {emailResult.analysis.spf_status || 'n/a'}</span>
                <span className="px-2 py-0.5 rounded bg-slate-800">DKIM: {emailResult.analysis.dkim_status || 'n/a'}</span>
                <span className="px-2 py-0.5 rounded bg-slate-800">DMARC: {emailResult.analysis.dmarc_status || 'n/a'}</span>
              </div>
            </div>

            {emailResult.analysis.reasons && emailResult.analysis.reasons.length > 0 && (
              <ul className="list-disc list-inside text-xs text-amber-300 space-y-0.5">
                {emailResult.analysis.reasons.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            )}

            {emailResult.analysis.attachments && emailResult.analysis.attachments.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border border-slate-800">
                  <thead className="bg-slate-900 text-slate-400">
                    <tr>
                      <th className="p-2">Adjunto</th>
                      <th className="p-2">Tipo Declarado / Real</th>
                      <th className="p-2">Magic Header</th>
                      <th className="p-2">Entropía</th>
                      <th className="p-2">SHA-256</th>
                      <th className="p-2">Score</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {emailResult.analysis.attachments.map((att, idx) => (
                      <tr key={idx}>
                        <td className="p-2 font-mono text-white">
                          {att.filename}
                          {att.dangerous_mismatch && (
                            <span className="ml-2 px-1.5 py-0.5 rounded bg-red-500/20 text-red-400 text-[10px]">SUPLANTADO</span>
                          )}
                          {att.has_macros && (
                            <span className="ml-2 px-1.5 py-0.5 rounded bg-orange-500/20 text-orange-400 text-[10px]">MACROS</span>
                          )}
                          {att.encrypted_archive && (
                            <span className="ml-2 px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-400 text-[10px]">ZIP CIFRADO</span>
                          )}
                        </td>
                        <td className="p-2 font-mono">
                          {att.expected_type || '?'} / <span className={att.header_mismatch ? 'text-red-400 font-bold' : 'text-emerald-400'}>{att.detected_type}</span>
                        </td>
                        <td className="p-2 font-mono text-slate-400">{att.magic_hex.slice(0, 16)}</td>
                        <td className="p-2 font-mono">{att.entropy.toFixed(2)} b/B</td>
                        <td className="p-2 font-mono text-slate-400">{att.sha256.slice(0, 16)}...</td>
                        <td className="p-2 font-bold text-orange-400">{att.risk_score}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Quarantined / Blocked Emails */}
      <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 space-y-3">
        <h3 className="text-lg font-semibold flex items-center gap-2">
          <Lock className="w-5 h-5 text-red-400" />
          Correos Bloqueados / En Cuarentena ({quarantinedEmails.length})
        </h3>
        <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg bg-slate-950/50">
          {quarantinedEmails.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500">No hay correos bloqueados registrados.</div>
          ) : (
            quarantinedEmails.map((em) => (
              <div key={em.id} className="p-3.5 flex items-start justify-between gap-4 text-xs">
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="px-2 py-0.5 rounded bg-red-500/20 text-red-400 font-semibold uppercase">{em.severity}</span>
                    <span className="font-semibold text-white truncate">{em.subject || '(Sin asunto)'}</span>
                    <span className="text-slate-400 font-mono">Score: {em.risk_score}</span>
                  </div>
                  <div className="text-slate-400">De: <span className="font-mono text-slate-300">{em.from || 'desconocido'}</span></div>
                  {em.reasons && em.reasons.length > 0 && (
                    <div className="text-amber-300/90 truncate">{em.reasons.slice(0, 2).join(' • ')}</div>
                  )}
                </div>
                <button
                  onClick={() => handleDeleteQuarantine(em.id)}
                  className="p-1.5 hover:bg-slate-800 rounded text-slate-400 hover:text-red-400"
                  title="Eliminar registro"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
