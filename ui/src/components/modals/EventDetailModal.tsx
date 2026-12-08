import {
  Cpu, Network, FileCode, X, Skull, FileLock, Ban, RefreshCw
} from 'lucide-react';
import type {
  ActionResult, FileEventData, NetworkEventData,
  ProcessEventData, SecurityEvent
} from '@/lib/types';
import { formatBytes, formatTimestamp } from '@/lib/utils';

export function EventDetailModal({
  event,
  onClose,
  onAction,
  actionInProgress
}: {
  event: SecurityEvent;
  onClose: () => void;
  onAction: (alertId: string, actionType: string, targetId: string, targetType: string, hostId?: string) => Promise<ActionResult>;
  actionInProgress: string | null;
}) {
  return (
    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4">
      <div className="bg-slate-900 rounded-xl border border-slate-700 w-full max-w-2xl max-h-[90vh] overflow-hidden">
        <div className="p-4 border-b border-slate-700 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className={`w-10 h-10 rounded-full flex items-center justify-center ${
              event.type === 'process' ? 'bg-blue-900/50 text-blue-400' :
              event.type === 'network' ? 'bg-green-900/50 text-green-400' :
              'bg-purple-900/50 text-purple-400'
            }`}>
              {event.type === 'process' && <Cpu className="w-5 h-5" />}
              {event.type === 'network' && <Network className="w-5 h-5" />}
              {event.type === 'file' && <FileCode className="w-5 h-5" />}
            </div>
            <div>
              <h2 className="text-xl font-bold capitalize">{event.type} Event</h2>
              <p className="text-sm text-slate-400">{event.hostId} • {formatTimestamp(event.timestamp)}</p>
            </div>
          </div>
          <button onClick={onClose} className="p-2 hover:bg-slate-800 rounded-lg transition-colors">
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 overflow-y-auto max-h-[calc(90vh-100px)]">
          {event.type === 'process' && event.process && (
            <ProcessEventDetails process={event.process} hostId={event.hostId} onAction={onAction} actionInProgress={actionInProgress} />
          )}
          {event.type === 'network' && event.network && (
            <NetworkEventDetails network={event.network} hostId={event.hostId} onAction={onAction} actionInProgress={actionInProgress} />
          )}
          {event.type === 'file' && event.file && (
            <FileEventDetails file={event.file} />
          )}
        </div>
      </div>
    </div>
  );
}

function ProcessEventDetails({
  process,
  hostId,
  onAction,
  actionInProgress
}: {
  process: ProcessEventData;
  hostId: string;
  onAction: (alertId: string, actionType: string, targetId: string, targetType: string, hostId?: string) => Promise<ActionResult>;
  actionInProgress: string | null;
}) {
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <div>
          <span className="text-sm text-slate-400">Process Name</span>
          <p className="font-medium">{process.name}</p>
        </div>
        <div>
          <span className="text-sm text-slate-400">PID</span>
          <p className="font-mono">{process.pid}</p>
        </div>
        <div className="col-span-2">
          <span className="text-sm text-slate-400">Path</span>
          <p className="font-mono text-sm break-all">{process.path}</p>
        </div>
        <div className="col-span-2">
          <span className="text-sm text-slate-400">Command Line</span>
          <p className="font-mono text-sm break-all bg-slate-800 p-2 rounded mt-1">{process.commandLine}</p>
        </div>
        <div>
          <span className="text-sm text-slate-400">User</span>
          <p className="font-medium">{process.user}</p>
        </div>
        <div>
          <span className="text-sm text-slate-400">Parent Process</span>
          <p className="font-medium">{process.parentName} (PPID: {process.parentPid})</p>
        </div>
      </div>

      {/* Process Flags */}
      <div className="flex flex-wrap gap-2">
        {process.signed !== undefined && (
          <span className={`px-2 py-1 rounded text-xs ${process.signed ? 'bg-green-900/50 text-green-400' : 'bg-red-900/50 text-red-400'}`}>
            {process.signed ? 'Firmado' : 'No Firmado'}
          </span>
        )}
        {process.suspicious !== undefined && (
          <span className={`px-2 py-1 rounded text-xs ${process.suspicious ? 'bg-red-900/50 text-red-400' : 'bg-green-900/50 text-green-400'}`}>
            {process.suspicious ? 'Sospechoso' : 'Normal'}
          </span>
        )}
        {process.masquerading !== undefined && (
          <span className={`px-2 py-1 rounded text-xs ${process.masquerading ? 'bg-red-900/50 text-red-400' : 'bg-green-900/50 text-green-400'}`}>
            {process.masquerading ? 'Masquerading' : 'No Masquerading'}
          </span>
        )}
      </div>

      {/* Actions */}
      <div className="flex gap-2 mt-4">
        <button
          onClick={() => onAction('test', 'terminate', String(process.pid), 'process', hostId)}
          disabled={actionInProgress === `terminate-${process.pid}`}
          className="flex-1 flex items-center justify-center gap-2 px-4 py-2 bg-red-600 hover:bg-red-700 rounded-lg font-medium transition-colors disabled:opacity-50"
        >
          {actionInProgress === `terminate-${process.pid}` ? (
            <RefreshCw className="w-4 h-4 animate-spin" />
          ) : (
            <Skull className="w-4 h-4" />
          )}
          Terminar Proceso
        </button>
        <button
          onClick={() => onAction('test', 'quarantine', process.path || '', 'file', hostId)}
          disabled={actionInProgress === `quarantine-${process.path}` || !process.path}
          className="flex-1 flex items-center justify-center gap-2 px-4 py-2 bg-orange-600 hover:bg-orange-700 rounded-lg font-medium transition-colors disabled:opacity-50"
        >
          <FileLock className="w-4 h-4" />
          Cuarentena
        </button>
      </div>
    </div>
  );
}

function NetworkEventDetails({
  network,
  hostId,
  onAction,
  actionInProgress
}: {
  network: NetworkEventData;
  hostId: string;
  onAction: (alertId: string, actionType: string, targetId: string, targetType: string, hostId?: string) => Promise<ActionResult>;
  actionInProgress: string | null;
}) {
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <div>
          <span className="text-sm text-slate-400">Process</span>
          <p className="font-medium">{network.processName} (PID: {network.pid})</p>
        </div>
        <div>
          <span className="text-sm text-slate-400">Protocol</span>
          <p className="font-medium uppercase">{network.protocol}</p>
        </div>
        <div>
          <span className="text-sm text-slate-400">Local Address</span>
          <p className="font-mono">{network.localAddress}:{network.localPort}</p>
        </div>
        <div>
          <span className="text-sm text-slate-400">Remote Address</span>
          <p className="font-mono">{network.remoteAddress}:{network.remotePort}</p>
        </div>
        {network.remoteHostname && (
          <div className="col-span-2">
            <span className="text-sm text-slate-400">Remote Hostname</span>
            <p className="font-medium">{network.remoteHostname}</p>
          </div>
        )}
      </div>

      {/* Warnings */}
      {(network.isTorExit || network.isKnownMalicious || network.suspiciousPort || network.externalIp) && (
        <div className="flex flex-wrap gap-2">
          {network.isTorExit && (
            <span className="px-2 py-1 rounded text-xs bg-red-900/50 text-red-400">Tor Exit Node</span>
          )}
          {network.isKnownMalicious && (
            <span className="px-2 py-1 rounded text-xs bg-red-900/50 text-red-400">Malicious IP</span>
          )}
          {network.suspiciousPort && (
            <span className="px-2 py-1 rounded text-xs bg-orange-900/50 text-orange-400">Puerto Sospechoso</span>
          )}
          {network.externalIp && (
            <span className="px-2 py-1 rounded text-xs bg-yellow-900/50 text-yellow-400">IP Externa</span>
          )}
        </div>
      )}

      {/* Actions */}
      <div className="flex gap-2 mt-4">
        <button
          onClick={() => onAction('test', 'block', network.remoteAddress, 'network', hostId)}
          disabled={actionInProgress === `block-${network.remoteAddress}`}
          className="flex-1 flex items-center justify-center gap-2 px-4 py-2 bg-red-600 hover:bg-red-700 rounded-lg font-medium transition-colors disabled:opacity-50"
        >
          {actionInProgress === `block-${network.remoteAddress}` ? (
            <RefreshCw className="w-4 h-4 animate-spin" />
          ) : (
            <Ban className="w-4 h-4" />
          )}
          Bloquear IP
        </button>
      </div>
    </div>
  );
}

function FileEventDetails({ file }: { file: FileEventData }) {
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <div>
          <span className="text-sm text-slate-400">Path</span>
          <p className="font-mono text-sm break-all">{file.path}</p>
        </div>
        <div>
          <span className="text-sm text-slate-400">Action</span>
          <p className="font-medium capitalize">{file.action}</p>
        </div>
        <div>
          <span className="text-sm text-slate-400">Size</span>
          <p className="font-medium">{formatBytes(file.size)}</p>
        </div>
        <div>
          <span className="text-sm text-slate-400">Permissions</span>
          <p className="font-mono">{file.permissions}</p>
        </div>
        <div className="col-span-2">
          <span className="text-sm text-slate-400">SHA256</span>
          <p className="font-mono text-xs break-all bg-slate-800 p-2 rounded mt-1">{file.sha256}</p>
        </div>
      </div>

      {/* Flags */}
      <div className="flex flex-wrap gap-2">
        <span className={`px-2 py-1 rounded text-xs ${file.isExecutable ? 'bg-yellow-900/50 text-yellow-400' : 'bg-green-900/50 text-green-400'}`}>
          {file.isExecutable ? 'Ejecutable' : 'No Ejecutable'}
        </span>
        <span className={`px-2 py-1 rounded text-xs ${file.isSigned ? 'bg-green-900/50 text-green-400' : 'bg-red-900/50 text-red-400'}`}>
          {file.isSigned ? 'Firmado' : 'No Firmado'}
        </span>
      </div>
    </div>
  );
}
