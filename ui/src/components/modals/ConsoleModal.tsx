import { useState } from 'react';
import { Terminal as TerminalIcon, X } from 'lucide-react';
import type { Agent } from '@/lib/types';
import { apiFetchRelative } from '@/lib/api';

export function ConsoleModal({
  agent,
  onClose
}: {
  agent: Agent;
  onClose: () => void;
}) {
  const [command, setCommand] = useState('');
  const [history, setHistory] = useState<{cmd: string; output: string}[]>([
    { cmd: 'help', output: 'Comandos disponibles: help, status, processes, network, systeminfo, clear, exit' },
  ]);
  const [loading, setLoading] = useState(false);

  const fetchProcesses = async (): Promise<string> => {
    try {
      const response = await apiFetchRelative(`/agents/${agent.hostId}/processes`);
      if (response.ok) {
        const data = await response.json();
        return data.output || 'No se encontraron procesos.';
      }
      return 'Error al obtener procesos del servidor.';
    } catch (error) {
      return `Error de conexión: ${error}`;
    }
  };

  const fetchNetwork = async (): Promise<string> => {
    try {
      const response = await apiFetchRelative(`/agents/${agent.hostId}/network`);
      if (response.ok) {
        const data = await response.json();
        return data.output || 'No se encontraron conexiones.';
      }
      return 'Error al obtener conexiones de red del servidor.';
    } catch (error) {
      return `Error de conexión: ${error}`;
    }
  };

  const executeCommand = async (cmd: string): Promise<string> => {
    switch (cmd) {
      case 'help':
        return 'Comandos disponibles:\n  help - Muestra esta ayuda\n  status - Estado del agente\n  processes - Lista procesos activos\n  network - Conexiones de red\n  systeminfo - Información del sistema\n  clear - Limpia la terminal\n  exit - Cierra la consola';
      case 'status':
        return `Estado: ${agent.status}\nHostname: ${agent.hostname}\nIP: ${agent.ip}\nOS: ${agent.os} ${agent.arch}\nVersion: ${agent.version}`;
      case 'processes': {
        setLoading(true);
        const procOutput = await fetchProcesses();
        setLoading(false);
        return procOutput;
      }
      case 'network': {
        setLoading(true);
        const netOutput = await fetchNetwork();
        setLoading(false);
        return netOutput;
      }
      case 'systeminfo':
        return `Nombre de host: ${agent.hostname}
Sistema operativo: ${agent.os}
Arquitectura: ${agent.arch}
Version: ${agent.version}
Direccion IP: ${agent.ip}`;
      case 'clear':
        setHistory([]);
        return '';
      case 'exit':
        onClose();
        return 'Saliendo...';
      default:
        return `Comando desconocido: ${cmd}. Escribe 'help' para ver los comandos disponibles.`;
    }
  };

  const handleCommand = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!command.trim() || loading) return;

    const args = command.trim().split(' ');
    const cmd = args[0].toLowerCase();

    setLoading(true);
    const output = await executeCommand(cmd);
    setLoading(false);

    if (cmd !== 'clear') {
      setHistory(prev => [...prev, { cmd: command, output }]);
    }
    setCommand('');
  };

  return (
    <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4">
      <div className="bg-slate-900 rounded-xl border border-slate-700 w-full max-w-3xl max-h-[80vh] overflow-hidden flex flex-col">
        {/* Header */}
        <div className="p-4 border-b border-slate-700 flex items-center justify-between bg-slate-800">
          <div className="flex items-center gap-3">
            <TerminalIcon className="w-5 h-5 text-emerald-400" />
            <div>
              <h2 className="font-semibold">Consola Remota</h2>
              <p className="text-sm text-slate-400">{agent.hostname} ({agent.ip})</p>
            </div>
          </div>
          <button onClick={onClose} className="p-2 hover:bg-slate-700 rounded-lg transition-colors">
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Terminal */}
        <div className="flex-1 overflow-y-auto p-4 font-mono text-sm bg-slate-950">
          <div className="text-slate-400 mb-4">
            Sentinel EDR - Consola Remota{'\n'}
            Conectado a {agent.hostname} ({agent.os}){'\n'}
            Escribe 'help' para ver los comandos disponibles.{'\n'}
          </div>
          {history.map((item, i) => (
            <div key={i} className="mb-2">
              <div className="text-emerald-400">
                <span className="text-slate-500">{'>'}</span> {item.cmd}
              </div>
              <pre className="text-slate-300 whitespace-pre-wrap mt-1">{item.output}</pre>
            </div>
          ))}
          {loading && (
            <div className="text-yellow-400">
              <span className="text-slate-500">{'>'}</span> Ejecutando...
            </div>
          )}
        </div>

        {/* Input */}
        <form onSubmit={handleCommand} className="p-4 border-t border-slate-700 bg-slate-800">
          <div className="flex items-center gap-2">
            <span className="text-emerald-400 font-mono">{'>'}</span>
            <input
              type="text"
              value={command}
              onChange={(e) => setCommand(e.target.value)}
              placeholder="Escribe un comando..."
              disabled={loading}
              className="flex-1 bg-slate-900 border border-slate-600 rounded-lg px-3 py-2 text-white font-mono text-sm focus:outline-none focus:border-emerald-500 disabled:opacity-50"
              autoFocus
            />
          </div>
        </form>
      </div>
    </div>
  );
}
