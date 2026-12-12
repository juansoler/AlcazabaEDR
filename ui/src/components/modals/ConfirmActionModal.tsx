import { useState } from 'react';
import {
  Skull, FileLock, Ban, ShieldCheck, ShieldAlert, ShieldOff, X, RefreshCw, CheckCircle2, AlertCircle, Wifi, WifiOff, PauseCircle, PlayCircle
} from 'lucide-react';
import type { ActionResult, Agent, PendingActionRequest } from '@/lib/types';

export function ConfirmActionModal({
  request,
  agent,
  onClose,
  onConfirm,
}: {
  request: PendingActionRequest;
  agent?: Agent;
  onClose: () => void;
  onConfirm: (opts: { confirmed: boolean; dryRun: boolean; quarantineImage: boolean }) => Promise<ActionResult>;
}) {
  const [quarantineImage, setQuarantineImage] = useState(false);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<ActionResult | null>(null);

  const meta = {
    terminate: {
      title: 'Terminar Proceso',
      icon: Skull,
      color: 'text-red-400 bg-red-500/15 border-red-500/30',
      btn: 'bg-red-600 hover:bg-red-700',
      summary: 'Finalizará el proceso y sus procesos hijos en el endpoint.',
    },
    suspend: {
      title: 'Congelar Proceso (Suspender)',
      icon: PauseCircle,
      color: 'text-amber-400 bg-amber-500/15 border-amber-500/30',
      btn: 'bg-amber-600 hover:bg-amber-700',
      summary: 'Congelará todos los hilos del proceso sin matarlo para detener cifrado y preservar memoria.',
    },
    resume: {
      title: 'Reanudar Proceso Congelado',
      icon: PlayCircle,
      color: 'text-emerald-400 bg-emerald-500/15 border-emerald-500/30',
      btn: 'bg-emerald-600 hover:bg-emerald-700',
      summary: 'Reanudará la ejecución de un proceso previamente suspendido.',
    },
    quarantine: {
      title: 'Poner en Cuarentena',
      icon: FileLock,
      color: 'text-orange-400 bg-orange-500/15 border-orange-500/30',
      btn: 'bg-orange-600 hover:bg-orange-700',
      summary: 'Moverá el ejecutable/archivo al directorio seguro de cuarentena.',
    },
    block: {
      title: 'Bloquear IP en Firewall',
      icon: Ban,
      color: 'text-purple-400 bg-purple-500/15 border-purple-500/30',
      btn: 'bg-purple-600 hover:bg-purple-700',
      summary: 'Bloqueará el tráfico entrante y saliente hacia esta IP.',
    },
    block_domain: {
      title: 'Bloquear Dominio / URL en Endpoint',
      icon: Ban,
      color: 'text-purple-400 bg-purple-500/15 border-purple-500/30',
      btn: 'bg-purple-600 hover:bg-purple-700',
      summary: 'Bloqueará el dominio en el archivo hosts del endpoint, limpiará la caché DNS y bloqueará su IP.',
    },
    allow: {
      title: 'Añadir a Lista Blanca',
      icon: ShieldCheck,
      color: 'text-emerald-400 bg-emerald-500/15 border-emerald-500/30',
      btn: 'bg-emerald-600 hover:bg-emerald-700',
      summary: 'Permitirá este indicador en el agente para evitar falsos positivos.',
    },
    isolate: {
      title: 'Aislar Endpoint de la Red',
      icon: ShieldAlert,
      color: 'text-red-400 bg-red-500/15 border-red-500/30',
      btn: 'bg-red-600 hover:bg-red-700',
      summary: 'Bloqueará todo el tráfico de red del equipo excepto la comunicación con Sentinel EDR.',
    },
    unisolate: {
      title: 'Quitar Aislamiento de Red',
      icon: ShieldOff,
      color: 'text-emerald-400 bg-emerald-500/15 border-emerald-500/30',
      btn: 'bg-emerald-600 hover:bg-emerald-700',
      summary: 'Restaurará la conectividad de red normal en el endpoint.',
    },
  }[request.actionType];

  const Icon = meta.icon;
  const isConnected = agent ? (agent.streamConnected ?? agent.status === 'online') : undefined;

  const runAction = async (confirmed: boolean, dryRun: boolean) => {
    setRunning(true);
    try {
      const res = await onConfirm({ confirmed, dryRun, quarantineImage });
      setResult(res);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm flex items-center justify-center z-[60] p-4">
      <div className="bg-slate-900 rounded-xl border border-slate-700 w-full max-w-lg shadow-2xl overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className={`w-9 h-9 rounded-lg border flex items-center justify-center ${meta.color}`}>
              <Icon className="w-5 h-5" />
            </div>
            <div>
              <h3 className="font-semibold text-white">{meta.title}</h3>
              <p className="text-xs text-slate-400">{meta.summary}</p>
            </div>
          </div>
          <button onClick={onClose} className="p-1.5 hover:bg-slate-800 rounded-lg text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3.5 space-y-2 text-sm">
            {request.ruleTitle && (
              <div className="flex justify-between gap-3">
                <span className="text-slate-400">Alerta</span>
                <span className="text-slate-200 font-medium text-right truncate">{request.ruleTitle}</span>
              </div>
            )}
            {request.processName && (
              <div className="flex justify-between gap-3">
                <span className="text-slate-400">Proceso</span>
                <span className="text-white font-mono text-xs">{request.processName}</span>
              </div>
            )}
            <div className="flex justify-between gap-3">
              <span className="text-slate-400">Objetivo ({request.targetType})</span>
              <span className="text-amber-300 font-mono text-xs break-all text-right">{request.targetId}</span>
            </div>
            <div className="flex justify-between gap-3 items-center">
              <span className="text-slate-400">Endpoint</span>
              <span className="flex items-center gap-1.5 text-xs">
                {isConnected === true && <Wifi className="w-3.5 h-3.5 text-emerald-400" />}
                {isConnected === false && <WifiOff className="w-3.5 h-3.5 text-red-400" />}
                <span className="text-slate-200 font-mono">{agent?.hostname || request.hostId || 'Desconocido'}</span>
                {isConnected === false && <span className="text-red-400">(sin stream activo)</span>}
              </span>
            </div>
          </div>

          {request.actionType === 'terminate' && request.allowQuarantineImage !== false && !result && (
            <label className="flex items-center gap-2.5 text-sm text-slate-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={quarantineImage}
                onChange={(e) => setQuarantineImage(e.target.checked)}
                className="rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
              />
              <span>Poner también el archivo ejecutable en cuarentena</span>
            </label>
          )}

          {result && (
            <div
              className={`rounded-lg p-3.5 border text-sm flex items-start gap-2.5 ${
                result.status === 'completed'
                  ? 'bg-emerald-950/50 border-emerald-700/70 text-emerald-300'
                  : result.status === 'sent' || result.status === 'dry_run'
                  ? 'bg-amber-950/40 border-amber-700/70 text-amber-300'
                  : 'bg-red-950/50 border-red-700/70 text-red-300'
              }`}
            >
              {result.status === 'completed' ? (
                <CheckCircle2 className="w-5 h-5 flex-shrink-0 mt-0.5 text-emerald-400" />
              ) : (
                <AlertCircle className="w-5 h-5 flex-shrink-0 mt-0.5" />
              )}
              <div className="space-y-1">
                <div className="font-medium">
                  {result.status === 'completed'
                    ? 'Acción ejecutada en el endpoint'
                    : result.status === 'dry_run'
                    ? 'Simulación (Dry-Run)'
                    : result.status === 'sent'
                    ? 'Orden enviada al agente'
                    : 'No se pudo completar la acción'}
                </div>
                <div className="text-xs opacity-90">{result.message}</div>
                {request.actionType === 'resume' &&
                  result.message?.toLowerCase().includes('not running') && (
                    <div className="text-[11px] text-slate-300 border-t border-slate-800 pt-1.5 mt-1.5">
                      El proceso terminó por sí solo (p. ej. una tarea programada que ya acabó).
                      Si la actividad es legítima, cierra este diálogo y usa
                      <strong className="text-emerald-300"> «Falso positivo…» </strong>
                      en la alerta para permitir exactamente esa actividad en el futuro.
                    </div>
                  )}
              </div>
            </div>
          )}
        </div>

        <div className="p-4 border-t border-slate-800 bg-slate-950/40 flex items-center justify-between gap-2">
          {!result ? (
            <>
              <button
                onClick={() => runAction(false, true)}
                disabled={running}
                className="px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 disabled:opacity-50"
              >
                Simular (Dry-Run)
              </button>
              <div className="flex items-center gap-2">
                <button
                  onClick={onClose}
                  disabled={running}
                  className="px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800 disabled:opacity-50"
                >
                  Cancelar
                </button>
                <button
                  onClick={() => runAction(true, false)}
                  disabled={running}
                  className={`px-4 py-2 rounded-lg text-sm font-medium text-white flex items-center gap-2 disabled:opacity-50 ${meta.btn}`}
                >
                  {running && <RefreshCw className="w-4 h-4 animate-spin" />}
                  {running ? 'Ejecutando en agente...' : 'Confirmar y Ejecutar'}
                </button>
              </div>
            </>
          ) : (
            <button
              onClick={onClose}
              className="ml-auto px-4 py-2 rounded-lg text-sm font-medium bg-slate-800 hover:bg-slate-700 text-white"
            >
              Cerrar
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
