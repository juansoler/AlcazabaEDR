import { useEffect, useState } from 'react';
import {
  Rocket, Copy, Check, Terminal as TerminalIcon, Server,
  ShieldCheck, AlertTriangle, RefreshCw, Monitor, HardDrive
} from 'lucide-react';
import { apiFetch, getApiKey } from '@/lib/api';
import type { Agent } from '@/lib/types';

interface DeployInfo {
  available: Record<string, boolean>;
  tls_enabled: boolean;
  grpc_port: string;
  version: string;
  agent_api_key?: string;
}

export function DeployView({ agents }: { agents: Agent[] }) {
  const [info, setInfo] = useState<DeployInfo | null>(null);
  const [serverHost, setServerHost] = useState('');
  const [apiKey, setApiKey] = useState(getApiKey());
  const [copied, setCopied] = useState<string | null>(null);

  useEffect(() => {
    // Default: same host that serves the UI, API port 8080
    if (typeof window !== 'undefined') {
      setServerHost(`${window.location.hostname}:8080`);
    }
    fetchInfo();
  }, []);

  const fetchInfo = async () => {
    try {
      const response = await apiFetch('/deploy/info');
      if (response.ok) {
        const data: DeployInfo = await response.json();
        setInfo(data);
        if (data.agent_api_key) {
          setApiKey((prev) => prev || data.agent_api_key || '');
        }
      }
    } catch (error) {
      console.error('Error fetching deploy info:', error);
    }
  };

  const windowsCmd = `irm "http://${serverHost}/api/v1/deploy/agent.ps1?api_key=${apiKey}" | iex`;
  const linuxCmd = `curl -fsSL "http://${serverHost}/api/v1/deploy/agent.sh?api_key=${apiKey}" | sudo bash`;

  const copyToClipboard = async (text: string, id: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(id);
      setTimeout(() => setCopied(null), 2000);
    } catch (error) {
      console.error('Copy failed:', error);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold flex items-center gap-2">
            <Rocket className="w-6 h-6 text-emerald-500" />
            Desplegar Agentes
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Instala el agente en nuevos endpoints con un solo comando. El agente se enrola automáticamente al conectar.
          </p>
        </div>
        <button
          onClick={fetchInfo}
          className="p-2 bg-slate-700 rounded-lg hover:bg-slate-600 transition-colors"
          title="Refrescar"
        >
          <RefreshCw className="w-5 h-5" />
        </button>
      </div>

      {/* Configuration */}
      <div className="bg-slate-900 rounded-xl border border-slate-700 p-4">
        <h3 className="text-sm font-semibold text-slate-300 mb-3">Configuración del comando</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="text-xs text-slate-400 block mb-1">Dirección del servidor (host:puerto HTTP)</label>
            <input
              type="text"
              value={serverHost}
              onChange={(e) => setServerHost(e.target.value)}
              className="w-full bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm font-mono focus:outline-none focus:border-emerald-500"
              placeholder="192.168.1.5:8080"
            />
          </div>
          <div>
            <label className="text-xs text-slate-400 block mb-1">API Key (SENTINEL_API_KEY del servidor)</label>
            <input
              type="text"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              className="w-full bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm font-mono focus:outline-none focus:border-emerald-500"
              placeholder="tu-api-key"
            />
          </div>
        </div>
        {info && (
          <div className="flex flex-wrap gap-4 mt-3 text-xs text-slate-400">
            <span className="flex items-center gap-1">
              <ShieldCheck className={`w-3 h-3 ${info.tls_enabled ? 'text-emerald-500' : 'text-yellow-500'}`} />
              mTLS: {info.tls_enabled ? 'Habilitado' : 'Deshabilitado (dev)'}
            </span>
            <span>gRPC: puerto {info.grpc_port}</span>
            <span>Versión servidor: {info.version}</span>
            <span>
              Binarios: {Object.entries(info.available || {}).filter(([, v]) => v).map(([k]) => k).join(', ') || 'ninguno'}
            </span>
          </div>
        )}
      </div>

      {/* Windows */}
      <div className="bg-slate-900 rounded-xl border border-slate-700">
        <div className="p-4 border-b border-slate-700 flex items-center justify-between">
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <Monitor className="w-5 h-5 text-blue-400" />
            Windows
          </h3>
          {info && !info.available?.windows && (
            <span className="text-xs px-2 py-1 bg-yellow-900/50 text-yellow-400 rounded">Binario no disponible en el servidor</span>
          )}
        </div>
        <div className="p-4 space-y-3">
          <p className="text-sm text-slate-400">
            Ejecuta en <strong>PowerShell como Administrador</strong> en el endpoint:
          </p>
          <div className="flex items-start gap-2">
            <pre className="flex-1 bg-slate-950 border border-slate-700 rounded-lg p-3 text-sm font-mono text-emerald-400 overflow-x-auto whitespace-pre-wrap break-all">
              {windowsCmd}
            </pre>
            <button
              onClick={() => copyToClipboard(windowsCmd, 'windows')}
              className="p-2.5 bg-slate-800 border border-slate-600 rounded-lg hover:bg-slate-700 transition-colors flex-shrink-0"
              title="Copiar comando"
            >
              {copied === 'windows' ? <Check className="w-5 h-5 text-emerald-400" /> : <Copy className="w-5 h-5" />}
            </button>
          </div>
          <div className="text-xs text-slate-500 space-y-1">
            <p>• Instala en <code className="text-slate-400">C:\Program Files\SentinelEDR</code></p>
            <p>• Descarga el agente y los certificados mTLS desde este servidor</p>
            <p>• Crea una tarea programada (SYSTEM, arranque automático) y la inicia</p>
            <p>• El agente se registra solo: aparecerá en la pestaña Agentes</p>
          </div>
        </div>
      </div>

      {/* Linux */}
      <div className="bg-slate-900 rounded-xl border border-slate-700">
        <div className="p-4 border-b border-slate-700 flex items-center justify-between">
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <HardDrive className="w-5 h-5 text-orange-400" />
            Linux
          </h3>
          {info && !info.available?.linux && (
            <span className="text-xs px-2 py-1 bg-yellow-900/50 text-yellow-400 rounded">Binario no disponible en el servidor</span>
          )}
        </div>
        <div className="p-4 space-y-3">
          <p className="text-sm text-slate-400">
            Ejecuta en la terminal del endpoint (requiere <strong>root/sudo</strong> y <strong>systemd</strong>):
          </p>
          <div className="flex items-start gap-2">
            <pre className="flex-1 bg-slate-950 border border-slate-700 rounded-lg p-3 text-sm font-mono text-emerald-400 overflow-x-auto whitespace-pre-wrap break-all">
              {linuxCmd}
            </pre>
            <button
              onClick={() => copyToClipboard(linuxCmd, 'linux')}
              className="p-2.5 bg-slate-800 border border-slate-600 rounded-lg hover:bg-slate-700 transition-colors flex-shrink-0"
              title="Copiar comando"
            >
              {copied === 'linux' ? <Check className="w-5 h-5 text-emerald-400" /> : <Copy className="w-5 h-5" />}
            </button>
          </div>
          <div className="text-xs text-slate-500 space-y-1">
            <p>• Instala en <code className="text-slate-400">/opt/sentinel</code></p>
            <p>• Crea el servicio systemd <code className="text-slate-400">sentinel-agent.service</code> (habilitado y arrancado)</p>
            <p>• Logs: <code className="text-slate-400">journalctl -u sentinel-agent -f</code></p>
          </div>
        </div>
      </div>

      {/* Security note */}
      <div className="bg-yellow-900/20 border border-yellow-800 rounded-lg p-4 flex items-start gap-3">
        <AlertTriangle className="w-5 h-5 text-yellow-500 flex-shrink-0 mt-0.5" />
        <div className="text-sm text-yellow-200/80">
          <strong className="text-yellow-400">Seguridad:</strong> el comando incluye la API key, que autoriza la
          descarga del binario y de los certificados mTLS del agente. Distribúyelo solo por canales confiables.
          Tras el despliegue, el agente se comunica exclusivamente por gRPC con mTLS.
        </div>
      </div>

      {/* Connected agents quick view */}
      <div className="bg-slate-900 rounded-xl border border-slate-700">
        <div className="p-4 border-b border-slate-700">
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <Server className="w-5 h-5 text-emerald-500" />
            Agentes enrolados ({agents.length})
          </h3>
        </div>
        <div className="p-4">
          {agents.length === 0 ? (
            <div className="text-center py-6 text-slate-500">
              <TerminalIcon className="w-10 h-10 mx-auto mb-3 opacity-50" />
              <p>Ningún agente conectado todavía.</p>
              <p className="text-sm mt-1">Ejecuta uno de los comandos anteriores en un endpoint para enrolarlo.</p>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {agents.map(agent => (
                <div key={agent.hostId} className="bg-slate-800 rounded-lg p-3 border border-slate-700 flex items-center gap-3">
                  <div className={`w-2 h-2 rounded-full flex-shrink-0 ${agent.status === 'online' ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`} />
                  <div className="min-w-0">
                    <div className="font-medium truncate">{agent.hostname}</div>
                    <div className="text-xs text-slate-400">{agent.os} • v{agent.version}</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
