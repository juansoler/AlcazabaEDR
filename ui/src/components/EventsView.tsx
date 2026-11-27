import { Cpu, Network, FileCode, Database as DatabaseIcon } from 'lucide-react';
import type { SecurityEvent } from '@/lib/types';
import { formatEventSummary } from '@/lib/utils';

export function EventsView({
  events,
  onEventClick
}: {
  events: SecurityEvent[];
  onEventClick: (event: SecurityEvent) => void;
}) {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h2 className="text-2xl font-bold">Eventos de Seguridad</h2>
        <span className="text-slate-400">{events.length} eventos</span>
      </div>

      <div className="bg-slate-900 rounded-xl border border-slate-700">
        <div className="p-4 border-b border-slate-700">
          <h3 className="text-lg font-semibold">Eventos Recientes</h3>
        </div>
        <div className="divide-y divide-slate-800 max-h-[600px] overflow-y-auto">
          {events.map(event => (
            <div
              key={event.id}
              className="p-4 hover:bg-slate-800/50 cursor-pointer transition-colors"
              onClick={() => onEventClick(event)}
            >
              <div className="flex items-center gap-4">
                <div className={`w-10 h-10 rounded-full flex items-center justify-center ${
                  event.type === 'process' ? 'bg-blue-900/50 text-blue-400' :
                  event.type === 'network' ? 'bg-green-900/50 text-green-400' :
                  event.type === 'file' ? 'bg-purple-900/50 text-purple-400' :
                  'bg-yellow-900/50 text-yellow-400'
                }`}>
                  {event.type === 'process' && <Cpu className="w-5 h-5" />}
                  {event.type === 'network' && <Network className="w-5 h-5" />}
                  {event.type === 'file' && <FileCode className="w-5 h-5" />}
                  {event.type === 'registry' && <DatabaseIcon className="w-5 h-5" />}
                </div>
                <div className="flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-medium capitalize">{event.type}</span>
                    <span className="text-slate-500">•</span>
                    <span className="text-sm text-slate-400">{event.hostId}</span>
                  </div>
                  <div className="text-sm text-slate-500 mt-1">
                    {formatEventSummary(event)}
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-sm text-slate-400">
                    {new Date(event.timestamp * 1000).toLocaleString()}
                  </div>
                </div>
              </div>
            </div>
          ))}
          {events.length === 0 && (
            <div className="p-8 text-center text-slate-500">
              No hay eventos registrados
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
