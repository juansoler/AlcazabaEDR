import { useState } from 'react';
import { FileLock, CheckCircle, RotateCcw, Trash2 } from 'lucide-react';
import type { AllowlistEntry, QuarantineRecord } from '@/lib/types';

export function QuarantineView({
  quarantine,
  allowlist,
  onRestore,
  onDelete,
  onAddToAllowlist,
  onRemoveFromAllowlist,
  actionInProgress
}: {
  quarantine: QuarantineRecord[];
  allowlist: AllowlistEntry[];
  onRestore: (id: string, path: string) => void;
  onDelete: (id: string) => void;
  onAddToAllowlist: (type: string, value: string, reason: string) => void;
  onRemoveFromAllowlist: (id: string) => void;
  actionInProgress: string | null;
}) {
  const [newEntry, setNewEntry] = useState({ type: 'file_hash', value: '', reason: '' });

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Quarantine List */}
        <div className="bg-slate-900 rounded-xl border border-slate-700">
          <div className="p-4 border-b border-slate-700">
            <h3 className="text-lg font-semibold flex items-center gap-2">
              <FileLock className="w-5 h-5 text-red-500" />
              Archivos en Cuarentena ({quarantine.length})
            </h3>
            <p className="text-xs text-slate-400 mt-1">
              Restaura o elimina archivos directamente en el endpoint remoto.
            </p>
          </div>
          <div className="divide-y divide-slate-800 max-h-[500px] overflow-y-auto">
            {quarantine.map(item => (
              <div key={item.id} className="p-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex-1 min-w-0">
                    <div className="font-medium text-white truncate">
                      {item.originalName || item.filePath.split(/[\\/]/).pop()}
                    </div>
                    <div className="text-xs text-slate-400 font-mono mt-1 break-all">{item.filePath}</div>
                    {item.fileHash && (
                      <div className="text-xs text-slate-500 font-mono mt-0.5">
                        SHA-256: {item.fileHash.substring(0, 24)}…
                      </div>
                    )}
                    <div className="text-xs text-slate-500 mt-1">
                      Host: <span className="text-slate-300 font-mono">{item.hostId}</span> • {new Date(item.timestamp * 1000).toLocaleString()}
                    </div>
                    <div className="text-xs text-slate-500">Razón: {item.reason}</div>
                  </div>
                  <div className="flex gap-2 flex-shrink-0">
                    <button
                      onClick={() => onRestore(item.id, item.filePath)}
                      disabled={actionInProgress === `restore-${item.id}`}
                      className="p-2 bg-emerald-900/50 border border-emerald-800 rounded-lg text-emerald-400 hover:bg-emerald-900/70 disabled:opacity-50"
                      title="Restaurar archivo en el endpoint"
                    >
                      <RotateCcw className="w-4 h-4" />
                    </button>
                    <button
                      onClick={() => onDelete(item.id)}
                      disabled={actionInProgress === `delete-${item.id}`}
                      className="p-2 bg-red-900/50 border border-red-800 rounded-lg text-red-400 hover:bg-red-900/70 disabled:opacity-50"
                      title="Eliminar permanentemente del endpoint"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              </div>
            ))}
            {quarantine.length === 0 && (
              <div className="p-8 text-center text-slate-500">
                No hay archivos en cuarentena
              </div>
            )}
          </div>
        </div>

        {/* Allowlist */}
        <div className="bg-slate-900 rounded-xl border border-slate-700">
          <div className="p-4 border-b border-slate-700">
            <h3 className="text-lg font-semibold flex items-center gap-2">
              <CheckCircle className="w-5 h-5 text-emerald-500" />
              Lista de Permitidos ({allowlist.length})
            </h3>
          </div>
          <div className="p-4 border-b border-slate-700 space-y-2">
            <div className="flex gap-2">
              <select
                value={newEntry.type}
                onChange={(e) => setNewEntry({ ...newEntry, type: e.target.value })}
                className="bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm"
              >
                <option value="file_hash">Hash SHA-256</option>
                <option value="path">Ruta</option>
                <option value="process_name">Proceso</option>
                <option value="domain">Dominio</option>
                <option value="ip">IP</option>
                <option value="rule">Regla</option>
              </select>
              <input
                type="text"
                placeholder="Valor..."
                value={newEntry.value}
                onChange={(e) => setNewEntry({ ...newEntry, value: e.target.value })}
                className="bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm flex-1"
              />
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                placeholder="Motivo / descripción (opcional)"
                value={newEntry.reason}
                onChange={(e) => setNewEntry({ ...newEntry, reason: e.target.value })}
                className="bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm flex-1"
              />
              <button
                onClick={() => {
                  if (newEntry.value.trim()) {
                    onAddToAllowlist(newEntry.type, newEntry.value.trim(), newEntry.reason.trim() || 'Agregado manualmente');
                    setNewEntry({ type: 'file_hash', value: '', reason: '' });
                  }
                }}
                className="px-4 py-2 bg-emerald-600 rounded-lg text-sm font-medium hover:bg-emerald-700 transition-colors"
              >
                Agregar
              </button>
            </div>
          </div>
          <div className="divide-y divide-slate-800 max-h-[380px] overflow-y-auto">
            {allowlist.map(item => (
              <div key={item.id} className="p-3 flex items-center justify-between gap-2">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className={`text-xs px-2 py-0.5 rounded ${
                      item.entryType === 'file_hash' ? 'bg-blue-900/50 text-blue-400' :
                      item.entryType === 'domain' || item.entryType === 'url' ? 'bg-purple-900/50 text-purple-400' :
                      item.entryType === 'rule' ? 'bg-amber-900/50 text-amber-400' :
                      'bg-green-900/50 text-green-400'
                    }`}>
                      {item.entryType}
                    </span>
                    <span className="font-mono text-sm truncate">{item.value}</span>
                  </div>
                  {(item.hostId || item.ruleId || item.processName || item.parentName || item.remotePort || item.user || item.urlPrefix || item.expiresAt) && (
                    <div className="flex flex-wrap gap-1 mt-1.5 text-[10px] font-mono">
                      {item.hostId && <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">host:{item.hostId}</span>}
                      {item.ruleId && <span className="px-1.5 py-0.5 rounded bg-slate-800 text-amber-300 border border-slate-700">regla:{item.ruleId.slice(0, 8)}</span>}
                      {item.processName && <span className="px-1.5 py-0.5 rounded bg-slate-800 text-emerald-300 border border-slate-700">proc:{item.processName}</span>}
                      {item.parentName && <span className="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">padre:{item.parentName}</span>}
                      {item.remotePort && <span className="px-1.5 py-0.5 rounded bg-slate-800 text-purple-300 border border-slate-700">puerto:{item.remotePort}</span>}
                      {item.user && <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">user:{item.user}</span>}
                      {item.urlPrefix && <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700 truncate max-w-[200px]">ruta:{item.urlPrefix}</span>}
                      {item.expiresAt && <span className="px-1.5 py-0.5 rounded bg-slate-800 text-amber-200 border border-slate-700">caduca:{new Date(item.expiresAt * 1000).toLocaleDateString()}</span>}
                    </div>
                  )}
                  <div className="text-xs text-slate-500 mt-1">{item.reason}</div>
                </div>
                <button
                  onClick={() => onRemoveFromAllowlist(item.id)}
                  className="p-1.5 text-slate-400 hover:text-red-400 hover:bg-red-950/40 rounded-lg transition-colors"
                  title="Eliminar de la lista blanca"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
            {allowlist.length === 0 && (
              <div className="p-8 text-center text-slate-500">
                No hay elementos en la lista de permitidos
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
