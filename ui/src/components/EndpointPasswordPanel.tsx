import { useEffect, useState } from 'react';
import { Lock, CheckCircle2, AlertCircle, Trash2, Save, Database, Clock } from 'lucide-react';
import {
  clearEndpointPassword,
  fetchEndpointPasswordStatus,
  updateEndpointPassword,
} from '@/lib/api';
import type { EndpointPasswordStatus } from '@/lib/types';

export function EndpointPasswordPanel({ onSaved }: { onSaved?: () => void }) {
  const [status, setStatus] = useState<EndpointPasswordStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [maxPauseMinutes, setMaxPauseMinutes] = useState(60);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const load = async () => {
    try {
      setLoading(true);
      const data: EndpointPasswordStatus = await fetchEndpointPasswordStatus();
      setStatus(data);
      if (data.max_pause_minutes > 0) {
        setMaxPauseMinutes(data.max_pause_minutes);
      }
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Error cargando estado de contraseña de escritorio',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    const trimmed = password.trim();
    if (trimmed.length < 6) {
      setFeedback({ type: 'err', text: 'La contraseña debe tener al menos 6 caracteres.' });
      return;
    }
    if (trimmed !== confirm.trim()) {
      setFeedback({ type: 'err', text: 'Las contraseñas no coinciden.' });
      return;
    }
    try {
      setSaving(true);
      const res: EndpointPasswordStatus = await updateEndpointPassword({
        password: trimmed,
        max_pause_minutes: maxPauseMinutes,
      });
      setStatus(res);
      setPassword('');
      setConfirm('');
      setFeedback({
        type: 'ok',
        text: `Contraseña guardada (hash bcrypt) y sincronizada con ${res.pushed_agents ?? 0} agente(s) conectado(s).`,
      });
      onSaved?.();
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'No se pudo guardar la contraseña.',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleClear = async () => {
    if (!window.confirm('¿Eliminar la contraseña de desbloqueo de escritorio? Los usuarios no podrán pausar la protección ni restaurar cuarentena localmente.')) {
      return;
    }
    try {
      setSaving(true);
      setFeedback(null);
      const res: EndpointPasswordStatus = await clearEndpointPassword();
      setStatus(res);
      setFeedback({
        type: 'ok',
        text: `Contraseña eliminada y sincronizada con ${res.pushed_agents ?? 0} agente(s) conectado(s).`,
      });
      onSaved?.();
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'No se pudo eliminar la contraseña.',
      });
    } finally {
      setSaving(false);
    }
  };

  const updatedLabel = status?.updated_at
    ? new Date(status.updated_at * 1000).toLocaleString()
    : 'Nunca';

  return (
    <div className="bg-slate-900 rounded-xl border border-slate-700 p-6">
      <div className="flex flex-wrap items-start justify-between gap-3 mb-4">
        <div>
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <Lock className="w-5 h-5 text-emerald-400" />
            Contraseña de Protección de Escritorio (Agentes Windows / Linux)
          </h3>
          <p className="text-sm text-slate-400 mt-1">
            Permite a los usuarios autorizados pausar temporalmente la protección, restaurar elementos de la cuarentena o modificar la lista blanca local desde el icono de la barra de estado. Solo se almacena y envía el hash bcrypt.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {loading ? (
            <span className="text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-400">
              Cargando...
            </span>
          ) : status?.configured ? (
            <span className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-medium">
              <CheckCircle2 className="w-3.5 h-3.5" /> Configurada
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30 font-medium">
              <AlertCircle className="w-3.5 h-3.5" /> Sin configurar
            </span>
          )}
          {status?.storage_mode && (
            <span className="inline-flex items-center gap-1 text-[11px] px-2 py-1 rounded bg-slate-800 text-slate-300 font-mono">
              <Database className="w-3 h-3" /> {status.storage_mode === 'postgres' ? 'PostgreSQL' : 'Archivo local'}
            </span>
          )}
        </div>
      </div>

      {feedback && (
        <div
          className={`mb-4 rounded-lg px-4 py-2.5 text-xs border flex items-center gap-2 ${
            feedback.type === 'ok'
              ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
              : 'bg-red-950/40 border-red-500/40 text-red-200'
          }`}
        >
          {feedback.type === 'ok' ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <AlertCircle className="w-4 h-4 shrink-0" />
          )}
          <span>{feedback.text}</span>
        </div>
      )}

      <form onSubmit={handleSave} className="grid grid-cols-1 md:grid-cols-4 gap-4 items-end">
        <div>
          <label className="block text-xs text-slate-400 mb-1.5">
            {status?.configured ? 'Nueva contraseña (mín. 6)' : 'Contraseña (mín. 6 caracteres)'}
          </label>
          <input
            type="password"
            value={password}
            onChange={e => setPassword(e.target.value)}
            placeholder="••••••••"
            autoComplete="new-password"
            className="w-full px-3 py-2 text-sm bg-slate-950 border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-emerald-500"
          />
        </div>

        <div>
          <label className="block text-xs text-slate-400 mb-1.5">Confirmar contraseña</label>
          <input
            type="password"
            value={confirm}
            onChange={e => setConfirm(e.target.value)}
            placeholder="••••••••"
            autoComplete="new-password"
            className="w-full px-3 py-2 text-sm bg-slate-950 border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-emerald-500"
          />
        </div>

        <div>
          <label className="block text-xs text-slate-400 mb-1.5 flex items-center gap-1">
            <Clock className="w-3.5 h-3.5" /> Pausa máxima permitida
          </label>
          <select
            value={maxPauseMinutes}
            onChange={e => setMaxPauseMinutes(Number(e.target.value))}
            className="w-full px-3 py-2 text-sm bg-slate-950 border border-slate-700 rounded-lg text-slate-100 focus:outline-none focus:border-emerald-500"
          >
            <option value={15}>15 minutos</option>
            <option value={30}>30 minutos</option>
            <option value={60}>1 hora</option>
            <option value={120}>2 horas</option>
            <option value={240}>4 horas</option>
            <option value={480}>8 horas</option>
          </select>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="submit"
            disabled={saving}
            className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white transition-colors"
          >
            <Save className="w-4 h-4" />
            {saving ? 'Guardando...' : 'Guardar y Sincronizar'}
          </button>
          {status?.configured && (
            <button
              type="button"
              disabled={saving}
              onClick={handleClear}
              title="Eliminar contraseña"
              className="p-2 rounded-lg border border-slate-700 bg-slate-950 text-slate-400 hover:text-red-400 hover:border-red-500/50 transition-colors disabled:opacity-50"
            >
              <Trash2 className="w-4 h-4" />
            </button>
          )}
        </div>
      </form>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
        <span>Última actualización: {updatedLabel}{status?.updated_by ? ` (${status.updated_by})` : ''}</span>
        <span>Los agentes reciben la política automáticamente al conectarse o al guardar aquí.</span>
      </div>
    </div>
  );
}
