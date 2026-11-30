import { Info, RefreshCw, Download, ShieldAlert, Mail } from 'lucide-react';
import type { DashboardStats } from '@/lib/types';

export function SettingsView({ stats, onRefresh }: { stats: DashboardStats | null; onRefresh: () => void }) {
  return (
    <div className="space-y-6">
      <h2 className="text-2xl font-bold">Configuración</h2>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* System Info */}
        <div className="bg-slate-900 rounded-xl border border-slate-700 p-6">
          <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
            <Info className="w-5 h-5 text-blue-500" />
            Información del Sistema
          </h3>
          <div className="space-y-3">
            <div className="flex justify-between">
              <span className="text-slate-400">Motor de deteccion</span>
              <span className={stats?.detectionEngines?.enabled ? 'text-emerald-400' : 'text-red-400'}>
                {stats?.detectionEngines?.enabled ? 'Habilitado' : 'Deshabilitado'}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Motores activos</span>
              <span>{stats?.detectionEngines?.engines || 0}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">mTLS</span>
              <span className={stats?.tlsEnabled ? 'text-emerald-400' : 'text-yellow-400'}>
                {stats?.tlsEnabled ? 'Habilitado' : 'Deshabilitado'}
              </span>
            </div>
          </div>
        </div>

        {/* Actions */}
        <div className="bg-slate-900 rounded-xl border border-slate-700 p-6">
          <h3 className="text-lg font-semibold mb-4">Acciones</h3>
          <div className="space-y-3">
            <button
              onClick={onRefresh}
              className="w-full flex items-center justify-center gap-2 px-4 py-2 bg-slate-800 border border-slate-600 rounded-lg hover:bg-slate-700 transition-colors"
            >
              <RefreshCw className="w-5 h-5" />
              Refrescar datos
            </button>
            <button className="w-full flex items-center justify-center gap-2 px-4 py-2 bg-slate-800 border border-slate-600 rounded-lg hover:bg-slate-700 transition-colors">
              <Download className="w-5 h-5" />
              Exportar logs
            </button>
          </div>
        </div>

        {/* Behavioral Containment */}
        <div className="bg-slate-900 rounded-xl border border-slate-700 p-6">
          <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-amber-500" />
            Contención por Comportamiento (I/O y Red)
          </h3>
          <div className="space-y-2 text-sm text-slate-300">
            <p className="text-slate-400">
              El agente monitoriza la línea base de escritura en disco (50 MB/s, 5x media) y red saliente (20 MB/s, 5x media).
            </p>
            <div className="flex justify-between">
              <span className="text-slate-400">Variable en agente</span>
              <code className="text-emerald-400">SENTINEL_AUTO_CONTAIN=true</code>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Lista blanca</span>
              <span>Pestaña Cuarentena → Lista de Permitidos</span>
            </div>
          </div>
        </div>

        {/* SMTP Login Alerts */}
        <div className="bg-slate-900 rounded-xl border border-slate-700 p-6">
          <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
            <Mail className="w-5 h-5 text-cyan-500" />
            Alertas SMTP (Logins Sistema / SSH)
          </h3>
          <div className="space-y-2 text-sm text-slate-300">
            <p className="text-slate-400">
              Envía correo automático ante inicios de sesión o intentos por SSH y login del sistema.
            </p>
            <div className="flex justify-between">
              <span className="text-slate-400">Variables en servidor</span>
              <code className="text-cyan-400">SMTP_HOST, SMTP_FROM, SMTP_TO</code>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
