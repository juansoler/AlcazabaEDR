import { useState } from 'react';
import {
  Bell, AlertTriangle, Info, Shield, Radar as RadarIcon, X,
  Skull, FileLock, Ban, ShieldAlert, ShieldCheck, CheckCircle2, RefreshCw,
  Copy, Check, PauseCircle, PlayCircle, CalendarClock, KeyRound, Server, Clock, AlertOctagon
} from 'lucide-react';
import type { Alert, PendingActionRequest } from '@/lib/types';
import { createMaintenanceWindow, addURLAllowlistEntry } from '@/lib/api';
import { copyToClipboard, formatAlertForAI, formatTimestamp } from '@/lib/utils';
import { activeMitreTactics, extractMitreTechniques, mitreTechniqueUrl, MITRE_TACTICS } from '@/lib/mitre';
import { extractAlertTargets } from '../AlertRow';

export function AlertDetailModal({
  alert,
  onClose,
  onRequestAction,
  onUpdateStatus,
  actionInProgress
}: {
  alert: Alert;
  onClose: () => void;
  onRequestAction: (req: PendingActionRequest) => void;
  onUpdateStatus: (alertIds: string[], status: 'resolved' | 'dismissed' | 'new', resolution?: string) => void | Promise<void>;
  actionInProgress: string | null;
}) {
  const [activeTab, setActiveTab] = useState<'details' | 'actions' | 'mitre'>('details');
  const [copiedForAI, setCopiedForAI] = useState(false);
  const [preavisoMsg, setPreavisoMsg] = useState<string | null>(null);
  const [fpInProgress, setFpInProgress] = useState(false);
  const [fpMessage, setFpMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [fpOpen, setFpOpen] = useState(false);
  const [fpDomainConfirm, setFpDomainConfirm] = useState(false);
  const [fpScopeProcess, setFpScopeProcess] = useState(true);
  const [fpScopePrefix, setFpScopePrefix] = useState(true);
  const [fpScopeKey, setFpScopeKey] = useState(true);
  const [fpScopeHost, setFpScopeHost] = useState(false);
  const [fpExpiryHours, setFpExpiryHours] = useState(0);
  const { pid, processName, filePath, remoteIp, domain, url } = extractAlertTargets(alert);
  const isResolved = alert.status && alert.status !== 'new';
  const ed = (alert.eventData || {}) as Record<string, unknown>;
  const isBehaviorAlert = Boolean(ed.behavior_kind) || (alert.ruleId || '').startsWith('behavior/');

  const allowDomain = (() => {
    if (domain) return domain;
    const candidate = url || (alert.iocType === 'domain' ? alert.iocValue : '') || '';
    if (!candidate) return '';
    try {
      const parsed = new URL(candidate.includes('://') ? candidate : `https://${candidate}`);
      return parsed.hostname;
    } catch {
      return '';
    }
  })();

  // Contexto disponible en la alerta para acotar el falso positivo. Todo se
  // deriva de la propia alerta: funciona aunque el proceso ya haya terminado.
  const processPath = String(ed.path || ed.file_path || filePath || '');
  const sha256 = String(ed.sha256 || ed.hash || '');
  const commandLine = String(ed.command_line || '');

  const urlPrefix = (() => {
    const candidate = url || (alert.iocType === 'url' ? alert.iocValue : '') || '';
    if (!candidate) return '';
    try {
      const parsed = new URL(candidate.includes('://') ? candidate : `https://${candidate}`);
      const path = parsed.pathname;
      if (!path || path === '/') return '';
      return `${parsed.protocol}//${parsed.host}${path.slice(0, path.lastIndexOf('/') + 1)}`;
    } catch {
      return '';
    }
  })();

  const accessKey = (() => {
    const haystacks = [url, commandLine].filter(Boolean);
    if (haystacks.length === 0) return '';
    const joined = haystacks.join(' ');
    const direct = joined.match(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/);
    if (direct) return direct[0];
    const rclone = joined.match(/access[_-]?key[_-]?id[=:''"\s]+([A-Za-z0-9]{16,128})/i);
    if (rclone) return rclone[1];
    const presigned = joined.match(/X-Amz-Credential=([A-Za-z0-9/=%._-]+?)\//i);
    if (presigned) {
      const cred = presigned[1];
      const keyMatch = cred.match(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/) || cred.match(/^([A-Za-z0-9]{16,128})/);
      if (keyMatch) return keyMatch[1];
    }
    return '';
  })();

  const scopeParts: string[] = [];
  if (fpScopeProcess && (processName || processPath)) scopeParts.push(`proceso ${processName || processPath}${fpScopeProcess && sha256 ? ` (sha256 ${sha256.slice(0, 12)}…)` : ''}`);
  if (fpScopePrefix && urlPrefix) scopeParts.push(`ruta ${urlPrefix}`);
  if (fpScopeKey && accessKey) scopeParts.push(`access key ${accessKey.slice(0, 8)}…`);
  if (fpScopeHost && alert.hostId) scopeParts.push(`host ${alert.hostId}`);
  const scopeLabel = scopeParts.length > 0 ? scopeParts.join(' + ') : 'sin ámbito (dominio completo)';

  const handleMarkFalsePositive = async (domainWide: boolean) => {
    if (!allowDomain || fpInProgress) return;
    setFpInProgress(true);
    setFpMessage(null);
    try {
      const payload: Parameters<typeof addURLAllowlistEntry>[0] = {
        target: allowDomain,
        reason: domainWide
          ? `Falso positivo de DOMINIO COMPLETO confirmado desde alerta ${alert.id}`
          : `Falso positivo acotado marcado desde alerta ${alert.id}`,
      };
      if (!domainWide) {
        if (fpScopeProcess && processName) payload.process_name = processName;
        if (fpScopeProcess && !processName && processPath) payload.process_path = processPath;
        if (fpScopeProcess && sha256) payload.sha256 = sha256;
        if (fpScopePrefix && urlPrefix) payload.url_prefix = urlPrefix;
        if (fpScopeKey && accessKey) payload.access_key = accessKey;
        if (fpScopeHost && alert.hostId) payload.host_id = alert.hostId;
        if (fpExpiryHours > 0) payload.expires_at = Math.floor(Date.now() / 1000) + fpExpiryHours * 3600;
      }
      await addURLAllowlistEntry(payload);
      setFpMessage({
        type: 'ok',
        text: domainWide
          ? `Dominio ${allowDomain} permitido para CUALQUIER proceso; no volverá a alertar`
          : `Permitido con ámbito: ${scopeLabel}. No volverá a alertar dentro de ese ámbito`,
      });
      setFpOpen(false);
      setFpDomainConfirm(false);
      if (!isResolved) {
        await onUpdateStatus([alert.id], 'dismissed', `Falso positivo (${scopeLabel}): ${allowDomain}`);
      }
    } catch (e) {
      setFpMessage({
        type: 'err',
        text: e instanceof Error ? e.message : 'Error permitiendo dominio',
      });
    } finally {
      setFpInProgress(false);
    }
  };

  const handleResumeAndPreaviso = async () => {
    try {
      const nowSec = Math.floor(Date.now() / 1000);
      await createMaintenanceWindow({
        host_id: alert.hostId,
        name: `Preaviso rápido: ${processName || 'proceso'}`,
        process_path: String(ed.path || filePath || processName || ''),
        expected_sha256: String(ed.sha256 || ''),
        starts_at: nowSec - 60,
        ends_at: nowSec + 4 * 3600,
        max_cpu_percent: 95,
        max_disk_mbps: 500,
      });
      setPreavisoMsg('Preaviso de 4h creado');
      if (pid) {
        onRequestAction({
          alertId: alert.id,
          actionType: 'resume',
          targetId: pid,
          targetType: 'process',
          hostId: alert.hostId,
          processName,
          ruleTitle: alert.ruleTitle,
        });
      }
    } catch (e) {
      setPreavisoMsg(e instanceof Error ? e.message : 'Error creando preaviso');
    }
  };

  const handleCopyForAI = async () => {
    const copied = await copyToClipboard(formatAlertForAI(alert));
    if (copied) {
      setCopiedForAI(true);
      setTimeout(() => setCopiedForAI(false), 2000);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4">
      <div className="bg-slate-900 rounded-xl border border-slate-700 w-full max-w-4xl max-h-[90vh] overflow-hidden">
        {/* Header */}
        <div className="p-4 border-b border-slate-700 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className={`w-10 h-10 rounded-full flex items-center justify-center ${
              alert.severity === 'critical' ? 'bg-red-900/50 text-red-400' :
              alert.severity === 'high' ? 'bg-orange-900/50 text-orange-400' :
              'bg-yellow-900/50 text-yellow-400'
            }`}>
              {alert.severity === 'critical' ? <Bell className="w-5 h-5" /> :
               alert.severity === 'high' ? <AlertTriangle className="w-5 h-5" /> :
               <Info className="w-5 h-5" />}
            </div>
            <div>
              <h2 className="text-xl font-bold">{alert.ruleTitle}</h2>
              <div className="flex items-center gap-2 mt-1">
                <span className={`px-2 py-0.5 rounded text-xs uppercase ${
                  alert.severity === 'critical' ? 'bg-red-900/50 text-red-400' :
                  alert.severity === 'high' ? 'bg-orange-900/50 text-orange-400' :
                  'bg-yellow-900/50 text-yellow-400'
                }`}>
                  {alert.severity}
                </span>
                <span className="text-sm text-slate-400">ID: {alert.id}</span>
                <span className="text-sm text-slate-400">•</span>
                <span className="text-sm text-slate-400">{alert.hostId}</span>
                {isResolved && (
                  <span className="px-2 py-0.5 rounded text-xs font-medium bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                    {alert.status === 'mitigated' ? 'Mitigada' : alert.status === 'dismissed' ? 'Descartada' : 'Resuelta'}
                  </span>
                )}
              </div>
            </div>
          </div>
          <button onClick={onClose} className="p-2 hover:bg-slate-800 rounded-lg transition-colors">
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Quick Response Bar */}
        <div className="px-4 py-2.5 bg-slate-950/60 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            {pid && (
              <button
                onClick={() =>
                  onRequestAction({
                    alertId: alert.id,
                    actionType: 'terminate',
                    targetId: pid,
                    targetType: 'process',
                    hostId: alert.hostId,
                    processName,
                    ruleTitle: alert.ruleTitle,
                    allowQuarantineImage: true,
                  })
                }
                disabled={actionInProgress !== null}
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-red-600 hover:bg-red-700 text-white flex items-center gap-1.5 disabled:opacity-50"
              >
                <Skull className="w-3.5 h-3.5" />
                Terminar Proceso (PID {pid})
              </button>
            )}
            {pid && (
              <>
                <button
                  onClick={() =>
                    onRequestAction({
                      alertId: alert.id,
                      actionType: 'suspend',
                      targetId: pid,
                      targetType: 'process',
                      hostId: alert.hostId,
                      processName,
                      ruleTitle: alert.ruleTitle,
                    })
                  }
                  disabled={actionInProgress !== null}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-amber-600 hover:bg-amber-700 text-white flex items-center gap-1.5 disabled:opacity-50"
                >
                  <PauseCircle className="w-3.5 h-3.5" />
                  Congelar
                </button>
                <button
                  onClick={() =>
                    onRequestAction({
                      alertId: alert.id,
                      actionType: 'resume',
                      targetId: pid,
                      targetType: 'process',
                      hostId: alert.hostId,
                      processName,
                      ruleTitle: alert.ruleTitle,
                    })
                  }
                  disabled={actionInProgress !== null}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-emerald-700 hover:bg-emerald-800 text-white flex items-center gap-1.5 disabled:opacity-50"
                >
                  <PlayCircle className="w-3.5 h-3.5" />
                  Reanudar
                </button>
                {(ed.path || filePath || processName) && (
                  <button
                    onClick={handleResumeAndPreaviso}
                    disabled={actionInProgress !== null}
                    className="px-3 py-1.5 rounded-lg text-xs font-medium bg-indigo-600 hover:bg-indigo-700 text-white flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <CalendarClock className="w-3.5 h-3.5" />
                    Reanudar y crear preaviso
                  </button>
                )}
              </>
            )}
            {filePath && (
              <button
                onClick={() =>
                  onRequestAction({
                    alertId: alert.id,
                    actionType: 'quarantine',
                    targetId: filePath,
                    targetType: 'file',
                    hostId: alert.hostId,
                    processName,
                    ruleTitle: alert.ruleTitle,
                  })
                }
                disabled={actionInProgress !== null}
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-orange-600 hover:bg-orange-700 text-white flex items-center gap-1.5 disabled:opacity-50"
              >
                <FileLock className="w-3.5 h-3.5" />
                Cuarentena
              </button>
            )}
            {remoteIp && (
              <button
                onClick={() =>
                  onRequestAction({
                    alertId: alert.id,
                    actionType: 'block',
                    targetId: remoteIp,
                    targetType: 'network',
                    hostId: alert.hostId,
                    processName,
                    ruleTitle: alert.ruleTitle,
                  })
                }
                disabled={actionInProgress !== null}
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-purple-600 hover:bg-purple-700 text-white flex items-center gap-1.5 disabled:opacity-50"
              >
                <Ban className="w-3.5 h-3.5" />
                Bloquear IP {remoteIp}
              </button>
            )}
            {(domain || url) && (
              <button
                onClick={() =>
                  onRequestAction({
                    alertId: alert.id,
                    actionType: 'block_domain',
                    targetId: domain || url,
                    targetType: 'network',
                    hostId: alert.hostId,
                    processName,
                    ruleTitle: alert.ruleTitle,
                  })
                }
                disabled={actionInProgress !== null}
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-purple-700 hover:bg-purple-800 text-white flex items-center gap-1.5 disabled:opacity-50"
              >
                <Ban className="w-3.5 h-3.5" />
                Bloquear Dominio
              </button>
            )}
            <button
              onClick={() =>
                onRequestAction({
                  alertId: alert.id,
                  actionType: 'isolate',
                  targetId: alert.hostId,
                  targetType: 'host',
                  hostId: alert.hostId,
                  processName,
                  ruleTitle: alert.ruleTitle,
                })
              }
              disabled={actionInProgress !== null}
              className="px-3 py-1.5 rounded-lg text-xs font-medium bg-rose-700 hover:bg-rose-800 text-white flex items-center gap-1.5 disabled:opacity-50"
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              Aislar Host
            </button>
            {preavisoMsg && (
              <span className="px-2.5 py-1 rounded text-xs bg-indigo-500/20 text-indigo-300 border border-indigo-500/30">
                {preavisoMsg}
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={handleCopyForAI}
              className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1.5 transition-colors"
            >
              {copiedForAI ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  Copiado para IA
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5 text-sky-400" />
                  Copiar para preguntar a un agente de IA
                </>
              )}
            </button>
            {allowDomain && (
              <div className="relative">
                <button
                  onClick={() => { setFpOpen(!fpOpen); setFpDomainConfirm(false); }}
                  disabled={fpInProgress || actionInProgress !== null}
                  title={`Marcar como falso positivo: elige el ámbito exacto que permitir`}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-emerald-700 hover:bg-emerald-600 text-white flex items-center gap-1.5 disabled:opacity-50"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  {fpInProgress ? 'Permitiendo...' : 'Falso positivo…'}
                </button>
                {fpOpen && (
                  <div className="absolute right-0 top-full mt-2 w-96 max-w-[90vw] bg-slate-900 border border-slate-700 rounded-xl p-4 z-30 shadow-2xl space-y-3 text-xs">
                    <div className="flex items-center justify-between">
                      <div className="font-semibold text-white text-sm">Permitir {allowDomain}</div>
                      <button onClick={() => setFpOpen(false)} className="text-slate-400 hover:text-white">
                        <X className="w-4 h-4" />
                      </button>
                    </div>
                    <p className="text-slate-400 leading-relaxed">
                      Elige qué condiciones exactas se permiten. Lo que no encaje en el ámbito
                      <strong className="text-amber-300"> seguirá alertando y bloqueándose</strong> (p. ej. otro
                      proceso o bucket distinto).
                    </p>
                    <div className="space-y-2">
                      {(processName || processPath) && (
                        <label className="flex items-start gap-2.5 cursor-pointer select-none">
                          <input
                            type="checkbox"
                            checked={fpScopeProcess}
                            onChange={(e) => setFpScopeProcess(e.target.checked)}
                            className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                          />
                          <span className="text-slate-200">
                            Solo este proceso
                            <span className="block font-mono text-[10px] text-emerald-300 truncate">
                              {processName || processPath}{sha256 ? ` · ${sha256.slice(0, 16)}…` : ''}
                            </span>
                          </span>
                        </label>
                      )}
                      {urlPrefix && (
                        <label className="flex items-start gap-2.5 cursor-pointer select-none">
                          <input
                            type="checkbox"
                            checked={fpScopePrefix}
                            onChange={(e) => setFpScopePrefix(e.target.checked)}
                            className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                          />
                          <span className="text-slate-200">
                            Solo esta ruta/bucket
                            <span className="block font-mono text-[10px] text-emerald-300 break-all">
                              {urlPrefix}
                            </span>
                          </span>
                        </label>
                      )}
                      {accessKey && (
                        <label className="flex items-start gap-2.5 cursor-pointer select-none">
                          <input
                            type="checkbox"
                            checked={fpScopeKey}
                            onChange={(e) => setFpScopeKey(e.target.checked)}
                            className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                          />
                          <span className="text-slate-200 flex items-start gap-1.5">
                            <KeyRound className="w-3.5 h-3.5 mt-0.5 text-emerald-300" />
                            <span>
                              Solo esta access key
                              <span className="block font-mono text-[10px] text-emerald-300 truncate">
                                {accessKey.slice(0, 12)}…
                              </span>
                            </span>
                          </span>
                        </label>
                      )}
                      <label className="flex items-start gap-2.5 cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={fpScopeHost}
                          onChange={(e) => setFpScopeHost(e.target.checked)}
                          className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                        />
                        <span className="text-slate-200 flex items-start gap-1.5">
                          <Server className="w-3.5 h-3.5 mt-0.5 text-emerald-300" />
                          <span>
                            Solo este endpoint
                            <span className="block font-mono text-[10px] text-emerald-300">{alert.hostId}</span>
                          </span>
                        </span>
                      </label>
                    </div>
                    <div className="flex items-center gap-2">
                      <Clock className="w-3.5 h-3.5 text-slate-400" />
                      <select
                        value={fpExpiryHours}
                        onChange={(e) => setFpExpiryHours(Number(e.target.value))}
                        className="bg-slate-800 border border-slate-700 rounded px-2 py-1 text-slate-200"
                      >
                        <option value={0}>Sin caducidad</option>
                        <option value={24}>24 horas</option>
                        <option value={168}>7 días</option>
                        <option value={720}>30 días</option>
                      </select>
                    </div>
                    <div className="rounded-lg bg-slate-950/70 border border-slate-800 p-2 text-[10px] text-slate-300">
                      Ámbito resultante: <span className="text-emerald-300 font-medium">{scopeLabel}</span>
                    </div>
                    <button
                      onClick={() => handleMarkFalsePositive(false)}
                      disabled={fpInProgress}
                      className="w-full px-3 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-700 text-white disabled:opacity-50"
                    >
                      Permitir con este ámbito
                    </button>
                    <div className="flex items-center gap-2 text-[10px] text-slate-500">
                      <div className="flex-1 border-t border-slate-800" />
                      o
                      <div className="flex-1 border-t border-slate-800" />
                    </div>
                    {!fpDomainConfirm ? (
                      <button
                        onClick={() => setFpDomainConfirm(true)}
                        className="w-full px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-red-300 border border-red-900/60"
                      >
                        Permitir dominio completo (todas las apps)…
                      </button>
                    ) : (
                      <div className="rounded-lg bg-red-950/60 border border-red-700 p-2.5 space-y-2">
                        <div className="flex items-start gap-2 text-red-300">
                          <AlertOctagon className="w-4 h-4 mt-0.5 flex-shrink-0" />
                          <p className="leading-relaxed">
                            Se permitirá <strong>{allowDomain}</strong> para <strong>cualquier proceso y
                            cualquier ruta</strong> en todos los endpoints, y se desbloqueará en la red.
                            Un atacante podría exfiltrar datos por este dominio sin que salte alerta.
                          </p>
                        </div>
                        <div className="flex gap-2">
                          <button
                            onClick={() => setFpDomainConfirm(false)}
                            className="flex-1 px-2 py-1.5 rounded-lg text-[11px] bg-slate-800 hover:bg-slate-700 text-slate-300"
                          >
                            Cancelar
                          </button>
                          <button
                            onClick={() => handleMarkFalsePositive(true)}
                            disabled={fpInProgress}
                            className="flex-1 px-2 py-1.5 rounded-lg text-[11px] font-semibold bg-red-600 hover:bg-red-700 text-white disabled:opacity-50"
                          >
                            Sí, permitir dominio completo
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
            {fpMessage && (
              <span className={`px-2.5 py-1 rounded text-xs border max-w-xs ${
                fpMessage.type === 'ok'
                  ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30'
                  : 'bg-red-500/20 text-red-300 border-red-500/30'
              }`}>
                {fpMessage.text}
              </span>
            )}
            {!isResolved && (
              <button
                onClick={() => onUpdateStatus([alert.id], 'resolved', 'Resuelta manualmente por operador')}
                className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1.5"
              >
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                Marcar resuelta
              </button>
            )}
          </div>
        </div>

        {/* Tabs */}
        <div className="border-b border-slate-700 flex">
          {[
            { id: 'details', icon: Info, label: 'Detalles' },
            { id: 'actions', icon: Shield, label: 'Acciones de Respuesta' },
            { id: 'mitre', icon: RadarIcon, label: 'MITRE ATT&CK' },
          ].map(tab => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as typeof activeTab)}
              className={`flex items-center gap-2 px-4 py-3 text-sm font-medium transition-colors border-b-2 ${
                activeTab === tab.id
                  ? 'border-emerald-500 text-emerald-400'
                  : 'border-transparent text-slate-400 hover:text-white'
              }`}
            >
              <tab.icon className="w-4 h-4" />
              {tab.label}
            </button>
          ))}
        </div>

        {/* Content */}
        <div className="p-6 overflow-y-auto max-h-[calc(90vh-200px)]">
          {activeTab === 'details' && (
            <AlertDetailsContent alert={alert} />
          )}

          {activeTab === 'actions' && (
            <ResponseActionsContent
              alert={alert}
              onRequestAction={onRequestAction}
              actionInProgress={actionInProgress}
            />
          )}

          {activeTab === 'mitre' && (
            <MITREContent alert={alert} />
          )}
        </div>
      </div>
    </div>
  );
}

function AlertDetailsContent({ alert }: { alert: Alert }) {
  const ed = (alert.eventData || {}) as Record<string, unknown>;
  const isBehavior = Boolean(ed.behavior_kind) || (alert.ruleId || '').startsWith('behavior/');
  const isEmail = alert.detectionMethod === 'email_inspection' || Array.isArray(ed.attachments);
  const emailAttachments = Array.isArray(ed.attachments) ? (ed.attachments as Array<Record<string, unknown>>) : [];
  const samplePaths = Array.isArray(ed.sample_paths) ? (ed.sample_paths as string[]) : [];
  const reasons = Array.isArray(ed.reasons) ? (ed.reasons as string[]) : [];

  return (
    <div className="space-y-6">
      {/* Description */}
      <div className="bg-slate-800/50 rounded-lg p-4">
        <h3 className="text-sm font-medium text-slate-400 mb-2">Descripción</h3>
        <p className="text-white">{alert.description}</p>
      </div>

      {/* Email & Attachment Forensic Evidence */}
      {isEmail && (
        <div className="bg-orange-950/20 border border-orange-500/30 rounded-lg p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-orange-300">Inspección de Correo y Adjuntos</h3>
            <div className="flex gap-2 text-xs font-mono">
              {Boolean(ed.spf) && <span className="px-2 py-0.5 rounded bg-slate-900 text-slate-300">SPF: {String(ed.spf)}</span>}
              {Boolean(ed.dkim) && <span className="px-2 py-0.5 rounded bg-slate-900 text-slate-300">DKIM: {String(ed.dkim)}</span>}
              {Boolean(ed.dmarc) && <span className="px-2 py-0.5 rounded bg-slate-900 text-slate-300">DMARC: {String(ed.dmarc)}</span>}
            </div>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
            {Boolean(ed.from) && <div><span className="text-slate-400">Remitente:</span> <span className="font-mono text-slate-200">{String(ed.from)}</span></div>}
            {Boolean(ed.subject) && <div><span className="text-slate-400">Asunto:</span> <span className="text-slate-200">{String(ed.subject)}</span></div>}
          </div>
          {emailAttachments.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left border border-slate-800">
                <thead className="bg-slate-900 text-slate-400">
                  <tr>
                    <th className="p-2">Adjunto</th>
                    <th className="p-2">Tipo Esperado / Real</th>
                    <th className="p-2">Magic Header</th>
                    <th className="p-2">Entropía</th>
                    <th className="p-2">SHA-256</th>
                    <th className="p-2">Score</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {emailAttachments.map((att, idx) => (
                    <tr key={idx}>
                      <td className="p-2 font-mono text-white">
                        {String(att.filename || 'adjunto')}
                        {Boolean(att.dangerous_mismatch) && <span className="ml-1.5 px-1.5 py-0.5 rounded bg-red-500/20 text-red-400 text-[10px]">SUPLANTADO</span>}
                        {Boolean(att.has_macros) && <span className="ml-1.5 px-1.5 py-0.5 rounded bg-orange-500/20 text-orange-400 text-[10px]">MACROS</span>}
                        {Boolean(att.encrypted_archive) && <span className="ml-1.5 px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-400 text-[10px]">ZIP CIFRADO</span>}
                      </td>
                      <td className="p-2 font-mono">{String(att.expected_type || '?')} / {String(att.detected_type || '?')}</td>
                      <td className="p-2 font-mono text-slate-400">{String(att.magic_hex || '').slice(0, 16)}</td>
                      <td className="p-2 font-mono">{typeof att.entropy === 'number' ? att.entropy.toFixed(2) : String(att.entropy || 0)}</td>
                      <td className="p-2 font-mono text-slate-400">{String(att.sha256 || '').slice(0, 16)}...</td>
                      <td className="p-2 font-bold text-orange-400">{String(att.risk_score ?? 0)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Behavioral / Anti-Ransomware Evidence */}
      {isBehavior && (
        <div className="bg-amber-950/25 border border-amber-500/30 rounded-lg p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-amber-300">Evidencia Anti-Ransomware / Comportamiento</h3>
            {Boolean(ed.auto_suspended) && (
              <span className="px-2 py-0.5 rounded text-xs font-medium bg-amber-500/20 text-amber-300 border border-amber-500/40">
                Proceso Auto-Congelado
              </span>
            )}
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="bg-slate-900/60 rounded p-2.5">
              <div className="text-slate-400">Score Compuesto</div>
              <div className="text-base font-bold text-amber-400">{String(ed.risk_score ?? alert.score ?? '-')}</div>
            </div>
            <div className="bg-slate-900/60 rounded p-2.5">
              <div className="text-slate-400">Archivos Afectados</div>
              <div className="text-base font-bold text-white">{String(ed.files_affected ?? 0)}</div>
            </div>
            <div className="bg-slate-900/60 rounded p-2.5">
              <div className="text-slate-400">Carpetas Tocadas</div>
              <div className="text-base font-bold text-white">{String(ed.dirs_affected ?? 0)}</div>
            </div>
            <div className="bg-slate-900/60 rounded p-2.5">
              <div className="text-slate-400">Δ Entropía Media</div>
              <div className="text-base font-bold text-rose-400">
                {typeof ed.avg_entropy_delta === 'number' ? `+${ed.avg_entropy_delta.toFixed(2)}` : '-'}
              </div>
            </div>
          </div>
          {reasons.length > 0 && (
            <div>
              <div className="text-xs text-slate-400 mb-1">Factores detectados:</div>
              <ul className="text-xs text-slate-200 list-disc list-inside space-y-0.5">
                {reasons.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
            </div>
          )}
          {samplePaths.length > 0 && (
            <div>
              <div className="text-xs text-slate-400 mb-1">Muestras de archivos:</div>
              <div className="text-xs font-mono text-slate-300 bg-slate-900/70 rounded p-2 space-y-0.5">
                {samplePaths.map((p, i) => <div key={i} className="truncate">{p}</div>)}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Scoring */}
      {alert.score !== undefined && (
        <div className="bg-slate-800/50 rounded-lg p-4">
          <h3 className="text-sm font-medium text-slate-400 mb-3">Análisis de Scoring</h3>
          <div className="flex items-center gap-4">
            <div className="text-4xl font-bold text-orange-400">{alert.score}</div>
            <div className="flex-1">
              <div className="h-2 bg-slate-700 rounded-full overflow-hidden">
                <div
                  className={`h-full rounded-full ${
                    alert.score >= 80 ? 'bg-red-500' :
                    alert.score >= 60 ? 'bg-orange-500' :
                    alert.score >= 40 ? 'bg-yellow-500' :
                    'bg-green-500'
                  }`}
                  style={{ width: `${alert.score}%` }}
                />
              </div>
              <div className="flex justify-between mt-1 text-xs text-slate-500">
                <span>0</span>
                <span>50</span>
                <span>100</span>
              </div>
            </div>
          </div>

          {/* Score Breakdown */}
          {alert.scoreBreakdown && (
            <div className="mt-4 space-y-2">
              <h4 className="text-xs font-medium text-slate-400">Desglose del Score</h4>
              {alert.scoreBreakdown.factors?.map((factor, i) => {
                const pct = Math.abs(factor.weight) > 1 ? Math.round(factor.weight) : Math.round(factor.weight * 100);
                return (
                <div key={i} className="flex items-center justify-between text-sm">
                  <span className="text-slate-300">{factor.name}</span>
                  <div className="flex items-center gap-2">
                    <div className="w-24 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                      <div className="h-full bg-emerald-500" style={{ width: `${Math.min(100, Math.max(0, pct))}%` }} />
                    </div>
                    <span className="text-slate-400 w-10 text-right">{pct}%</span>
                  </div>
                </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Automated Enrichment / Auto-Triage */}
      {alert.enrichment && (
        <div className="bg-slate-800/50 border border-slate-700 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-medium text-slate-300">Auto-Triaje y Enriquecimiento</h3>
            {alert.enrichment.verdict_hint && (
              <span className={`text-xs px-2 py-0.5 rounded-full font-semibold ${
                alert.enrichment.verdict_hint === 'likely_tp'
                  ? 'bg-red-500/20 text-red-300 border border-red-500/40'
                  : alert.enrichment.verdict_hint === 'likely_fp'
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                  : 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
              }`}>
                {alert.enrichment.verdict_hint === 'likely_tp'
                  ? 'Probable TP'
                  : alert.enrichment.verdict_hint === 'likely_fp'
                  ? 'Probable FP'
                  : 'Requiere revisión'}{' '}
                ({alert.enrichment.adjusted_score ?? alert.enrichment.original_score}/100)
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            {alert.enrichment.rdap && (
              <div className="bg-slate-900/70 rounded-lg p-3 space-y-1">
                <div className="text-slate-400 font-medium">RDAP / WHOIS y DNS</div>
                <div><span className="text-slate-500">Organización:</span> <span className="text-slate-200">{alert.enrichment.rdap.organization || '—'}</span></div>
                <div><span className="text-slate-500">Red / CIDR:</span> <span className="text-slate-200 font-mono">{alert.enrichment.rdap.network_name || '—'} {alert.enrichment.rdap.cidr ? `(${alert.enrichment.rdap.cidr})` : ''}</span></div>
                <div><span className="text-slate-500">País:</span> <span className="text-slate-200">{alert.enrichment.rdap.country || '—'}</span></div>
                {alert.enrichment.rdap.reverse_dns && alert.enrichment.rdap.reverse_dns.length > 0 && (
                  <div><span className="text-slate-500">PTR:</span> <span className="text-cyan-300 font-mono">{alert.enrichment.rdap.reverse_dns.join(', ')}</span></div>
                )}
              </div>
            )}

            {alert.enrichment.ip_reputation && (
              <div className="bg-slate-900/70 rounded-lg p-3 space-y-1">
                <div className="text-slate-400 font-medium">Reputación IP</div>
                <div><span className="text-slate-500">Score:</span> <span className="text-slate-200 font-mono">{alert.enrichment.ip_reputation.score}/100 ({alert.enrichment.ip_reputation.verdict})</span></div>
                <div><span className="text-slate-500">ASN:</span> <span className="text-slate-200 font-mono">{alert.enrichment.ip_reputation.asn || '—'} {alert.enrichment.ip_reputation.asn_name || ''}</span></div>
                {alert.enrichment.ip_reputation.sources && alert.enrichment.ip_reputation.sources.length > 0 && (
                  <div><span className="text-slate-500">Fuentes:</span> <span className="text-slate-200">{alert.enrichment.ip_reputation.sources.join(', ')}</span></div>
                )}
              </div>
            )}

            {(alert.enrichment.process_inspect?.alive || alert.enrichment.process_context?.command_line) && (
              <div className="bg-slate-900/70 rounded-lg p-3 space-y-1 md:col-span-2">
                <div className="text-slate-400 font-medium">
                  Contexto del Proceso (PID {alert.enrichment.process_inspect?.pid ?? alert.enrichment.process_context?.pid})
                </div>
                <div className="font-mono text-emerald-300 break-all">
                  {alert.enrichment.process_inspect?.command_line || alert.enrichment.process_context?.command_line || '—'}
                </div>
                {alert.enrichment.process_inspect?.alive && (
                  <div className="text-slate-400 flex flex-wrap gap-3 pt-1">
                    <span>user: <strong className="text-slate-200">{alert.enrichment.process_inspect.user || '—'}</strong></span>
                    <span>stdio_socket: <strong className={alert.enrichment.process_inspect.stdio_socket ? 'text-red-400' : 'text-emerald-400'}>{String(Boolean(alert.enrichment.process_inspect.stdio_socket))}</strong></span>
                    {alert.enrichment.process_inspect.cwd && <span>cwd: <span className="font-mono text-slate-200">{alert.enrichment.process_inspect.cwd}</span></span>}
                  </div>
                )}
              </div>
            )}
          </div>

          {alert.enrichment.factors && alert.enrichment.factors.length > 0 && (
            <div className="space-y-1 pt-1">
              {alert.enrichment.factors.map((f, i) => (
                <div key={i} className="flex items-start justify-between gap-2 text-xs">
                  <span className="text-slate-300">{f.detail}</span>
                  <span className={`font-mono shrink-0 ${f.delta >= 0 ? 'text-red-400' : 'text-emerald-400'}`}>
                    {f.delta >= 0 ? `+${f.delta}` : f.delta}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Indicators */}
      {alert.indicators && alert.indicators.length > 0 && (
        <div className="bg-slate-800/50 rounded-lg p-4">
          <h3 className="text-sm font-medium text-slate-400 mb-2">Indicadores Detectados</h3>
          <div className="flex flex-wrap gap-2">
            {alert.indicators.map((indicator, i) => (
              <span key={i} className="px-3 py-1 bg-red-900/30 text-red-400 rounded-full text-sm">
                {indicator}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Event Data */}
      {alert.eventData && Object.keys(alert.eventData).length > 0 && (
        <div className="bg-slate-800/50 rounded-lg p-4">
          <h3 className="text-sm font-medium text-slate-400 mb-2">Datos del Evento</h3>
          <pre className="text-xs text-slate-300 overflow-x-auto">
            {JSON.stringify(alert.eventData, null, 2)}
          </pre>
        </div>
      )}

      {/* Metadata */}
      <div className="grid grid-cols-2 gap-4 text-sm">
        <div>
          <span className="text-slate-400">Regla:</span>
          <span className="ml-2 text-white">{alert.ruleId}</span>
        </div>
        <div>
          <span className="text-slate-400">Tipo de detección:</span>
          <span className="ml-2 text-white">{alert.detectionType || 'N/A'}</span>
        </div>
        <div>
          <span className="text-slate-400">Host:</span>
          <span className="ml-2 text-white">{alert.hostId}</span>
        </div>
        <div>
          <span className="text-slate-400">Timestamp:</span>
          <span className="ml-2 text-white">{formatTimestamp(alert.timestamp)}</span>
        </div>
      </div>

      {/* Tags */}
      {alert.tags && alert.tags.length > 0 && (
        <div>
          <span className="text-sm text-slate-400">Tags:</span>
          <div className="flex flex-wrap gap-2 mt-1">
            {alert.tags.map((tag, i) => (
              <span key={i} className="px-2 py-0.5 bg-slate-700 text-slate-300 rounded text-xs">
                {tag}
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function ResponseActionsContent({
  alert,
  onRequestAction,
  actionInProgress
}: {
  alert: Alert;
  onRequestAction: (req: PendingActionRequest) => void;
  actionInProgress: string | null;
}) {
  const { pid, processName, filePath, remoteIp, domain, url } = extractAlertTargets(alert);

  const actions: Array<{
    type: PendingActionRequest['actionType'];
    label: string;
    icon: typeof Skull;
    color: string;
    description: string;
    targetId: string;
    targetType: PendingActionRequest['targetType'];
    enabled: boolean;
  }> = [
    {
      type: 'terminate',
      label: 'Terminar Proceso',
      icon: Skull,
      color: 'red',
      description: 'Finaliza el proceso malicioso y sus procesos hijos en el endpoint',
      targetId: pid,
      targetType: 'process',
      enabled: Boolean(pid)
    },
    {
      type: 'quarantine',
      label: 'Poner en Cuarentena',
      icon: FileLock,
      color: 'orange',
      description: 'Mueve el archivo ejecutable a la cuarentena segura del agente',
      targetId: filePath,
      targetType: 'file',
      enabled: Boolean(filePath)
    },
    {
      type: 'block',
      label: 'Bloquear Red',
      icon: Ban,
      color: 'purple',
      description: 'Bloquea la IP remota en el firewall del endpoint',
      targetId: remoteIp,
      targetType: 'network',
      enabled: Boolean(remoteIp)
    },
    {
      type: 'allow',
      label: 'Permitir (Lista Blanca)',
      icon: ShieldCheck,
      color: 'emerald',
      description: 'Añade el archivo o proceso a la lista blanca del agente (falso positivo)',
      targetId: filePath || processName,
      targetType: 'file',
      enabled: Boolean(filePath || processName)
    }
  ];

  return (
    <div className="space-y-4">
      <div className="bg-slate-800/60 border border-slate-700 rounded-lg p-3.5 text-sm text-slate-300">
        Las acciones se enviarán directamente al agente en <strong>{alert.hostId}</strong> y mostrarán la confirmación real del endpoint.
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {actions.map(action => (
          <div
            key={action.type}
            className={`bg-slate-800/50 rounded-lg p-4 border ${
              action.enabled ? 'border-slate-600' : 'border-slate-700 opacity-50'
            }`}
          >
            <div className="flex items-start gap-3">
              <div className={`p-2 rounded-lg ${
                action.color === 'red' ? 'bg-red-900/50 text-red-400' :
                action.color === 'orange' ? 'bg-orange-900/50 text-orange-400' :
                action.color === 'purple' ? 'bg-purple-900/50 text-purple-400' :
                'bg-emerald-900/50 text-emerald-400'
              }`}>
                <action.icon className="w-5 h-5" />
              </div>
              <div className="flex-1">
                <h4 className="font-medium">{action.label}</h4>
                <p className="text-sm text-slate-400 mt-1">{action.description}</p>
              </div>
            </div>
            {action.enabled ? (
              <button
                onClick={() =>
                  onRequestAction({
                    alertId: alert.id,
                    actionType: action.type,
                    targetId: action.targetId,
                    targetType: action.targetType,
                    hostId: alert.hostId,
                    processName,
                    ruleTitle: alert.ruleTitle,
                    allowQuarantineImage: action.type === 'terminate',
                  })
                }
                disabled={actionInProgress !== null}
                className={`w-full mt-3 px-4 py-2 rounded-lg font-medium transition-colors ${
                  action.color === 'red' ? 'bg-red-600 hover:bg-red-700' :
                  action.color === 'orange' ? 'bg-orange-600 hover:bg-orange-700' :
                  action.color === 'purple' ? 'bg-purple-600 hover:bg-purple-700' :
                  'bg-emerald-600 hover:bg-emerald-700'
                } disabled:opacity-50`}
              >
                {actionInProgress ? (
                  <span className="flex items-center justify-center gap-2">
                    <RefreshCw className="w-4 h-4 animate-spin" />
                    Ejecutando...
                  </span>
                ) : (
                  'Ejecutar Acción'
                )}
              </button>
            ) : (
              <div className="mt-3 text-sm text-slate-500 text-center">
                No disponible para este tipo de alerta
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Recommended Actions */}
      {alert.recommendedActions && alert.recommendedActions.length > 0 && (
        <div className="mt-6">
          <h4 className="font-medium mb-3">Acciones Recomendadas</h4>
          <div className="space-y-2">
            {alert.recommendedActions.map((action, i) => (
              <div key={i} className="flex items-center gap-3 p-3 bg-slate-800/30 rounded-lg">
                <div className={`w-2 h-2 rounded-full ${
                  action.priority === 'immediate' ? 'bg-red-500' :
                  action.priority === 'recommended' ? 'bg-yellow-500' :
                  'bg-blue-500'
                }`} />
                <span className="text-sm">{action.label}</span>
                <span className="text-xs text-slate-500">{action.description}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function MITREContent({ alert }: { alert: Alert }) {
  const techniques = extractMitreTechniques(alert);
  const activeTactics = activeMitreTactics(alert);

  return (
    <div className="space-y-6">
      <div className="bg-slate-800/50 rounded-lg p-4">
        <h3 className="font-medium mb-3">Técnicas MITRE ATT&CK Asociadas</h3>
        {techniques.length > 0 ? (
          <div className="space-y-3">
            {techniques.map(tech => (
              <a
                key={tech.id}
                href={mitreTechniqueUrl(tech.id)}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-3 p-3 bg-slate-800 rounded-lg hover:bg-slate-700 transition-colors"
              >
                <div className="min-w-[4rem] px-2 h-12 bg-purple-900/50 rounded-lg flex items-center justify-center text-purple-400 font-mono text-xs">
                  {tech.id}
                </div>
                <div className="min-w-0">
                  <div className="font-medium">{tech.name}</div>
                  <div className="text-xs text-slate-500 truncate">
                    {mitreTechniqueUrl(tech.id)}
                  </div>
                  {tech.tactics.length > 0 && (
                    <div className="flex flex-wrap gap-1 mt-1">
                      {tech.tactics.map(tactic => (
                        <span key={tactic} className="px-1.5 py-0.5 bg-slate-700 text-slate-300 rounded text-[10px]">
                          {tactic}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </a>
            ))}
          </div>
        ) : (
          <p className="text-slate-500">No hay técnicas MITRE asociadas a esta alerta.</p>
        )}
      </div>

      <div className="bg-slate-800/50 rounded-lg p-4">
        <h3 className="font-medium mb-3">Matriz de Tácticas ATT&CK</h3>
        <div className="grid grid-cols-3 sm:grid-cols-4 gap-2 text-xs">
          {MITRE_TACTICS.map(tactic => (
            <div
              key={tactic.id}
              className={`p-2 rounded text-center ${
                activeTactics.has(tactic.id)
                  ? 'bg-red-900/50 text-red-400 border border-red-800'
                  : 'bg-slate-700 text-slate-400'
              }`}
              title={tactic.label}
            >
              {tactic.label}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
