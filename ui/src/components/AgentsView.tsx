import { Server, RefreshCw, ShieldX, Terminal as TerminalIcon } from 'lucide-react';
import type { Agent } from '@/lib/types';

export function AgentsView({
  agents,
  onAgentClick,
  onIsolate,
  actionInProgress
}: {
  agents: Agent[];
  onAgentClick: (agent: Agent) => void;
  onIsolate: (hostId: string) => void;
  actionInProgress: string | null;
}) {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h2 className="text-2xl font-bold">Agentes Conectados</h2>
        <span className="text-slate-400">{agents.length} agentes</span>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
        {agents.map(agent => (
          <div
            key={agent.hostId}
            className="bg-slate-900 rounded-xl border border-slate-700 hover:border-slate-600 transition-colors cursor-pointer"
            onClick={() => onAgentClick(agent)}
          >
            <div className="p-4 border-b border-slate-700 flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className={`w-3 h-3 rounded-full ${agent.status === 'online' ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`} />
                <span className="font-semibold">{agent.hostname}</span>
              </div>
              <span className={`text-xs px-2 py-1 rounded-full ${
                agent.status === 'online' ? 'bg-emerald-900/50 text-emerald-400' : 'bg-red-900/50 text-red-400'
              }`}>
                {agent.status}
              </span>
            </div>

            <div className="p-4 space-y-2">
              <div className="flex justify-between text-sm">
                <span className="text-slate-400">Host ID</span>
                <span className="font-mono text-xs">{agent.hostId}</span>
              </div>
              <div className="flex justify-between text-sm">
                <span className="text-slate-400">Sistema</span>
                <span>{agent.os} {agent.arch}</span>
              </div>
              <div className="flex justify-between text-sm">
                <span className="text-slate-400">IP</span>
                <span>{agent.ip}</span>
              </div>
              <div className="flex justify-between text-sm">
                <span className="text-slate-400">Version</span>
                <span>{agent.version}</span>
              </div>
              <div className="flex justify-between text-sm">
                <span className="text-slate-400">Último latido</span>
                <span>{agent.lastHeartbeat > 0 ? new Date(agent.lastHeartbeat * 1000).toLocaleString() : 'N/A'}</span>
              </div>
            </div>

            <div className="p-4 border-t border-slate-700 flex gap-2">
              <button
                onClick={(e) => {
                  e.stopPropagation();
                  onIsolate(agent.hostId);
                }}
                disabled={actionInProgress === `isolate-${agent.hostId}`}
                className="flex-1 flex items-center justify-center gap-2 px-3 py-2 bg-red-900/50 border border-red-800 rounded-lg text-red-400 hover:bg-red-900/70 transition-colors disabled:opacity-50"
              >
                {actionInProgress === `isolate-${agent.hostId}` ? (
                  <RefreshCw className="w-4 h-4 animate-spin" />
                ) : (
                  <ShieldX className="w-4 h-4" />
                )}
                Aislar
              </button>
              <button
                onClick={(e) => {
                  e.stopPropagation();
                  onAgentClick(agent);
                }}
                className="flex-1 flex items-center justify-center gap-2 px-3 py-2 bg-slate-800 border border-slate-600 rounded-lg text-slate-300 hover:bg-slate-700 transition-colors"
              >
                <TerminalIcon className="w-4 h-4" />
                Consola
              </button>
            </div>
          </div>
        ))}

        {agents.length === 0 && (
          <div className="col-span-full text-center py-12 text-slate-500">
            <Server className="w-16 h-16 mx-auto mb-4 opacity-50" />
            <p>No hay agentes conectados</p>
            <p className="text-sm mt-2">Los agentes aparecerán aquí cuando se conecten</p>
          </div>
        )}
      </div>
    </div>
  );
}
