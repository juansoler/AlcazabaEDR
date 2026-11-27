import { useState } from 'react';
import { FileLock, CheckCircle, Check, Trash2 } from 'lucide-react';
import type { AllowlistEntry, QuarantineRecord } from '@/lib/types';

export function QuarantineView({
  quarantine,
  allowlist,
  onRestore,
  onDelete,
  onAddToAllowlist,
  actionInProgress
}: {
  quarantine: QuarantineRecord[];
  allowlist: AllowlistEntry[];
  onRestore: (id: string, path: string) => void;
  onDelete: (id: string) => void;
  onAddToAllowlist: (type: string, value: string, reason: string) => void;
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
          </div>
          <div className="divide-y divide-slate-800 max-h-[400px] overflow-y-auto">
            {quarantine.map(item => (
              <div key={item.id} className="p-4">
                <div className="flex items-start justify-between">
                  <div className="flex-1">
                    <div className="font-medium">{item.originalName || item.filePath.split('\\').pop()}</div>
                    <div className="text-xs text-slate-400 font-mono mt-1">{item.fileHash.substring(0, 16)}...</div>
                    <div className="text-xs text-slate-500 mt-1">
                      Host: {item.hostId} • {new Date(item.timestamp * 1000).toLocaleString()}
                    </div>
                    <div className="text-xs text-slate-500">Razón: {item.reason}</div>
                  </div>
                  <div className="flex gap-2">
                    <button
                      onClick={() => onRestore(item.id, item.filePath)}
                      disabled={actionInProgress === `restore-${item.id}`}
                      className="p-2 bg-emerald-900/50 border border-emerald-800 rounded-lg text-emerald-400 hover:bg-emerald-900/70 disabled:opacity-50"
                      title="Restaurar"
                    >
                      <Check className="w-4 h-4" />
                    </button>
                    <button
                      onClick={() => onDelete(item.id)}
                      disabled={actionInProgress === `delete-${item.id}`}
                      className="p-2 bg-red-900/50 border border-red-800 rounded-lg text-red-400 hover:bg-red-900/70 disabled:opacity-50"
                      title="Eliminar permanentemente"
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
          <div className="p-4 border-b border-slate-700">
            <div className="flex gap-2">
              <select
                value={newEntry.type}
                onChange={(e) => setNewEntry({ ...newEntry, type: e.target.value })}
                className="bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm"
              >
                <option value="file_hash">Hash de archivo</option>
                <option value="path">Ruta</option>
                <option value="process">Proceso</option>
                <option value="domain">Dominio</option>
                <option value="ip">IP</option>
              </select>
              <input
                type="text"
                placeholder="Valor..."
                value={newEntry.value}
                onChange={(e) => setNewEntry({ ...newEntry, value: e.target.value })}
                className="bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm flex-1"
              />
              <button
                onClick={() => {
                  if (newEntry.value) {
                    onAddToAllowlist(newEntry.type, newEntry.value, newEntry.reason || 'Agregado manualmente');
                    setNewEntry({ type: 'file_hash', value: '', reason: '' });
                  }
                }}
                className="px-4 py-2 bg-emerald-600 rounded-lg text-sm hover:bg-emerald-700 transition-colors"
              >
                Agregar
              </button>
            </div>
          </div>
          <div className="divide-y divide-slate-800 max-h-[300px] overflow-y-auto">
            {allowlist.map(item => (
              <div key={item.id} className="p-3 flex items-center justify-between">
                <div>
                  <div className="flex items-center gap-2">
                    <span className={`text-xs px-2 py-0.5 rounded ${
                      item.entryType === 'file_hash' ? 'bg-blue-900/50 text-blue-400' :
                      item.entryType === 'domain' ? 'bg-purple-900/50 text-purple-400' :
                      'bg-green-900/50 text-green-400'
                    }`}>
                      {item.entryType}
                    </span>
                    <span className="font-mono text-sm">{item.value.substring(0, 24)}...</span>
                  </div>
                  <div className="text-xs text-slate-500 mt-1">{item.reason}</div>
                </div>
                <div className={`w-2 h-2 rounded-full ${item.enabled ? 'bg-emerald-500' : 'bg-slate-500'}`} />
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
