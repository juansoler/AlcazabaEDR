import { useState } from 'react';
import { Terminal as TerminalIcon, X } from 'lucide-react';
import type { Agent } from '@/lib/types';
import { apiFetch } from '@/lib/api';

export function ConsoleModal({
  agent,
  onClose
}: {
  agent: Agent;
  onClose: () => void;
}) {
  const [command, setCommand] = useState('');
  const [history, setHistory] = useState<{cmd: string; output: string}[]>([
    { cmd: 'help', output: 'Comandos disponibles: help, status, resources, apps, services, updates, posture, processes, network, update, sync-rules, isolate, unisolate, systeminfo, clear, exit' },
  ]);
  const [loading, setLoading] = useState(false);

  const fetchProcesses = async (): Promise<string> => {
    try {
      const response = await apiFetch(`/agents/${agent.hostId}/processes`);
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
      const response = await apiFetch(`/agents/${agent.hostId}/network`);
      if (response.ok) {
        const data = await response.json();
        return data.output || 'No se encontraron conexiones.';
      }
      return 'Error al obtener conexiones de red del servidor.';
    } catch (error) {
      return `Error de conexión: ${error}`;
    }
  };

  const postAgentCmd = async (path: string): Promise<string> => {
    try {
      const response = await apiFetch(path, { method: 'POST' });
      const data = await response.json().catch(() => ({}));
      return `${data.status || response.status}: ${data.message || data.error || 'OK'}`;
    } catch (error) {
      return `Error de conexión: ${error}`;
    }
  };

  const executeCommand = async (cmd: string): Promise<string> => {
    switch (cmd) {
      case 'help':
        return 'Comandos disponibles:\n  help       - Muestra esta ayuda\n  status     - Estado del agente, versión y firmas\n  resources  - CPU, RAM, discos y top procesos\n  apps       - Aplicaciones instaladas\n  services   - Servicios del sistema\n  updates    - Parches del SO pendientes\n  posture    - Escaneo CIS de seguridad\n  processes  - Lista procesos activos\n  network    - Conexiones de red\n  update     - Fuerza actualización del agente\n  sync-rules - Sincroniza firmas YARA en el endpoint\n  isolate    - Aísla el endpoint de la red\n  unisolate  - Quita el aislamiento de red\n  systeminfo - Información del sistema\n  clear      - Limpia la terminal\n  exit       - Cierra la consola';
      case 'resources': {
        const r = await apiFetch(`/agents/${agent.hostId}/resources`);
        const d = await r.json().catch(() => ({}));
        if (!d.resources) return d.error || 'No se pudieron obtener recursos.';
        const res = d.resources;
        return `CPU: ${res.cpu_percent}% (${res.cpu_cores} cores) | RAM: ${res.mem_used_mb}/${res.mem_total_mb} MB (${res.mem_percent}%)\nDisco I/O: ${res.disk_io_percent ?? 0}% (L: ${res.disk_read_mbps ?? 0} MB/s, E: ${res.disk_write_mbps ?? 0} MB/s)\nUptime OS: ${Math.floor((res.os_uptime_sec || 0) / 3600)}h | Procesos: ${res.process_count}\nEspacio en discos:\n` +
          (res.disks || []).map((dk: { mount: string; used_gb: number; total_gb: number; used_percent: number }) => `  ${dk.mount}: ${dk.used_gb}/${dk.total_gb} GB (${dk.used_percent}%)`).join('\n');
      }
      case 'apps': {
        const r = await apiFetch(`/agents/${agent.hostId}/inventory`);
        const d = await r.json().catch(() => ({}));
        if (!r.ok) return d.error || 'Error obteniendo inventario.';
        const list = (d.packages || []).slice(0, 30);
        return `Total: ${d.count ?? list.length} aplicaciones (mostrando ${list.length}):\n` +
          list.map((p: { name: string; version: string }) => `  - ${p.name} (${p.version || 'N/A'})`).join('\n');
      }
      case 'services': {
        const r = await apiFetch(`/agents/${agent.hostId}/services`);
        const d = await r.json().catch(() => ({}));
        if (!r.ok) return d.error || 'Error obteniendo servicios.';
        const list = (d.result?.services || []).slice(0, 30);
        return `Servicios (${d.result?.count ?? list.length}, mostrando ${list.length}):\n` +
          list.map((s: { name: string; status: string }) => `  [${s.status}] ${s.name}`).join('\n');
      }
      case 'updates': {
        const r = await apiFetch(`/agents/${agent.hostId}/updates?refresh=true`);
        const d = await r.json().catch(() => ({}));
        if (!r.ok) return d.error || 'Error comprobando parches.';
        const ups = d.report?.updates || [];
        return `Gestor: ${d.report?.manager || agent.os} | Pendientes: ${ups.length}\n` +
          ups.slice(0, 20).map((u: { id: string; title: string }) => `  - ${u.id}: ${u.title}`).join('\n');
      }
      case 'posture': {
        const r = await apiFetch(`/agents/${agent.hostId}/posture`, { method: 'POST' });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) return d.error || 'Error ejecutando postura CIS.';
        const rep = d.report;
        return `Puntuación CIS: ${rep?.score ?? 0}/100 (${rep?.passed ?? 0} pass, ${rep?.failed ?? 0} fail, ${rep?.warned ?? 0} warn)`;
      }
      case 'status':
        return `Estado: ${agent.status} (stream: ${agent.streamConnected ? 'activo' : 'desconectado'})\nHostname: ${agent.hostname}\nIP: ${agent.ip || 'N/A'}\nOS: ${agent.os} ${agent.arch}\nVersión: ${agent.version} (servidor: ${agent.serverVersion || 'N/A'})\nFirmas YARA: ${agent.signaturesCount ?? 0} reglas (${agent.signaturesStatus || 'N/A'})\nAislado: ${agent.isolated ? 'SÍ' : 'No'}\nUptime: ${agent.uptime || 'N/A'}`;
      case 'processes': {
        return await fetchProcesses();
      }
      case 'network': {
        return await fetchNetwork();
      }
      case 'update':
        return await postAgentCmd(`/agents/${agent.hostId}/update`);
      case 'sync-rules':
        return await postAgentCmd(`/agents/${agent.hostId}/sync-rules`);
      case 'isolate':
        return await postAgentCmd(`/agents/${agent.hostId}/isolate`);
      case 'unisolate':
        return await postAgentCmd(`/agents/${agent.hostId}/unisolate`);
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
