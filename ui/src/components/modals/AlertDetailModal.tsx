import { useState } from 'react';
import {
  Bell, AlertTriangle, Info, Shield, Radar as RadarIcon, X,
  Skull, FileLock, Ban, ShieldAlert, ShieldCheck, CheckCircle2, RefreshCw,
  Copy, Check, PauseCircle, PlayCircle, CalendarClock
} from 'lucide-react';
import type { Alert, PendingActionRequest } from '@/lib/types';
import { createMaintenanceWindow } from '@/lib/api';
import { copyToClipboard, formatAlertForAI, formatTimestamp } from '@/lib/utils';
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
  onUpdateStatus: (alertIds: string[], status: 'resolved' | 'dismissed' | 'new', resolution?: string) => void;
  actionInProgress: string | null;
}) {
  const [activeTab, setActiveTab] = useState<'details' | 'actions' | 'mitre'>('details');
  const [copiedForAI, setCopiedForAI] = useState(false);
  const [preavisoMsg, setPreavisoMsg] = useState<string | null>(null);
  const { pid, processName, filePath, remoteIp } = extractAlertTargets(alert);
  const isResolved = alert.status && alert.status !== 'new';
  const ed = (alert.eventData || {}) as Record<string, unknown>;
  const isBehaviorAlert = Boolean(ed.behavior_kind) || (alert.ruleId || '').startsWith('behavior/');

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
  const samplePaths = Array.isArray(ed.sample_paths) ? (ed.sample_paths as string[]) : [];
  const reasons = Array.isArray(ed.reasons) ? (ed.reasons as string[]) : [];

  return (
    <div className="space-y-6">
      {/* Description */}
      <div className="bg-slate-800/50 rounded-lg p-4">
        <h3 className="text-sm font-medium text-slate-400 mb-2">Descripción</h3>
        <p className="text-white">{alert.description}</p>
      </div>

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
              {alert.scoreBreakdown.factors?.map((factor, i) => (
                <div key={i} className="flex items-center justify-between text-sm">
                  <span className="text-slate-300">{factor.name}</span>
                  <div className="flex items-center gap-2">
                    <div className="w-24 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                      <div className="h-full bg-emerald-500" style={{ width: `${factor.weight * 100}%` }} />
                    </div>
                    <span className="text-slate-400 w-8">{Math.round(factor.weight * 100)}%</span>
                  </div>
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
  const { pid, processName, filePath, remoteIp } = extractAlertTargets(alert);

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
  const mitreTechniques = alert.mitreTechniques || [];

  // Parse MITRE techniques if they're in format "T1059 - Command and Scripting Interpreter"
  const techniques = mitreTechniques.map(tech => {
    const match = tech.match(/T(\d+)\.?\d*.*/);
    return {
      id: tech.split(' ')[0],
      name: tech.split(' - ')[1] || tech,
      match
    };
  });

  return (
    <div className="space-y-6">
      <div className="bg-slate-800/50 rounded-lg p-4">
        <h3 className="font-medium mb-3">Técnicas MITRE ATT&CK Asociadas</h3>
        {techniques.length > 0 ? (
          <div className="space-y-3">
            {techniques.map((tech, i) => (
              <div key={i} className="flex items-center gap-3 p-3 bg-slate-800 rounded-lg">
                <div className="w-12 h-12 bg-purple-900/50 rounded-lg flex items-center justify-center text-purple-400 font-mono text-sm">
                  {tech.id}
                </div>
                <div>
                  <div className="font-medium">{tech.name}</div>
                  <div className="text-xs text-slate-500">
                    https://attack.mitre.org/techniques/{tech.id.replace('.', '/')}
                  </div>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-slate-500">No hay técnicas MITRE asociadas a esta alerta.</p>
        )}
      </div>

      <div className="bg-slate-800/50 rounded-lg p-4">
        <h3 className="font-medium mb-3">Matriz de Técnicas</h3>
        <div className="grid grid-cols-4 gap-2 text-xs">
          {['Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'].map((tactic, i) => (
            <div
              key={i}
              className={`p-2 rounded text-center ${
                techniques.some(t => t.name.includes(tactic.split(' ')[0].toLowerCase()))
                  ? 'bg-red-900/50 text-red-400 border border-red-800'
                  : 'bg-slate-700 text-slate-400'
              }`}
            >
              {tactic}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
