import { useEffect, useState } from 'react';
import { CheckCircle2, KeyRound, Save, Trash2, AlertCircle, Database, ShieldCheck } from 'lucide-react';
import { fetchThreatIntelSettings, updateThreatIntelSettings } from '@/lib/api';
import type { ThreatIntelSettings, ThreatIntelSettingsUpdate } from '@/lib/types';

interface KeyFieldProps {
  label: string;
  description: string;
  keySet: boolean;
  keyMask?: string;
  enabled?: boolean;
  showToggle?: boolean;
  value: string;
  onChangeValue: (val: string) => void;
  onToggle?: (enabled: boolean) => void;
  onClear?: () => void;
  placeholder: string;
}

function KeyField({
  label,
  description,
  keySet,
  keyMask,
  enabled,
  showToggle,
  value,
  onChangeValue,
  onToggle,
  onClear,
  placeholder,
}: KeyFieldProps) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-4 space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <span className="text-sm font-semibold text-white">{label}</span>
            {keySet ? (
              <span className="text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-mono">
                {keyMask || 'Configurada'}
              </span>
            ) : (
              <span className="text-[10px] px-2 py-0.5 rounded-full bg-slate-800 text-slate-400">
                Sin clave
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400 mt-0.5">{description}</p>
        </div>
        {showToggle && onToggle && (
          <label className="inline-flex items-center gap-2 cursor-pointer text-xs text-slate-300 shrink-0">
            <input
              type="checkbox"
              checked={Boolean(enabled)}
              onChange={e => onToggle(e.target.checked)}
              className="rounded border-slate-600 bg-slate-900 text-emerald-500 focus:ring-emerald-500"
            />
            Activa
          </label>
        )}
      </div>

      <div className="flex items-center gap-2">
        <input
          type="password"
          value={value}
          onChange={e => onChangeValue(e.target.value)}
          placeholder={keySet ? 'Introduce una nueva clave para reemplazar la actual' : placeholder}
          className="flex-1 px-3 py-2 text-xs font-mono bg-slate-900 border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
          autoComplete="off"
        />
        {keySet && onClear && (
          <button
            type="button"
            onClick={onClear}
            title="Eliminar clave guardada"
            className="p-2 rounded-lg border border-slate-700 bg-slate-900 text-slate-400 hover:text-red-400 hover:border-red-500/50 transition-colors"
          >
            <Trash2 className="w-4 h-4" />
          </button>
        )}
      </div>
    </div>
  );
}

export function ThreatIntelSettingsPanel({ onSaved }: { onSaved?: () => void }) {
  const [settings, setSettings] = useState<ThreatIntelSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [abuseKey, setAbuseKey] = useState('');
  const [greyKey, setGreyKey] = useState('');
  const [otxKey, setOtxKey] = useState('');
  const [vtKey, setVtKey] = useState('');
  const [abuseChKey, setAbuseChKey] = useState('');

  const [abuseEnabled, setAbuseEnabled] = useState(false);
  const [greyEnabled, setGreyEnabled] = useState(false);
  const [otxEnabled, setOtxEnabled] = useState(false);
  const [rdapEnabled, setRdapEnabled] = useState(true);
  const [rdnsEnabled, setRdnsEnabled] = useState(true);
  const [autoInspectEnabled, setAutoInspectEnabled] = useState(true);

  const load = async () => {
    try {
      setLoading(true);
      const data = await fetchThreatIntelSettings();
      setSettings(data);
      setAbuseEnabled(data.abuseipdb_enabled);
      setGreyEnabled(data.greynoise_enabled);
      setOtxEnabled(data.alienvault_enabled);
      setRdapEnabled(data.rdap_enabled);
      setRdnsEnabled(data.rdns_enabled);
      setAutoInspectEnabled(data.auto_inspect_enabled);
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Error cargando ajustes' });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const save = async (extra?: Partial<ThreatIntelSettingsUpdate>) => {
    try {
      setSaving(true);
      setFeedback(null);
      const payload: ThreatIntelSettingsUpdate = {
        abuseipdb_enabled: abuseEnabled,
        greynoise_enabled: greyEnabled,
        alienvault_enabled: otxEnabled,
        rdap_enabled: rdapEnabled,
        rdns_enabled: rdnsEnabled,
        auto_inspect_enabled: autoInspectEnabled,
        ...extra,
      };
      if (abuseKey.trim()) payload.abuseipdb_api_key = abuseKey.trim();
      if (greyKey.trim()) payload.greynoise_api_key = greyKey.trim();
      if (otxKey.trim()) payload.alienvault_api_key = otxKey.trim();
      if (vtKey.trim()) payload.virustotal_api_key = vtKey.trim();
      if (abuseChKey.trim()) payload.abusech_auth_key = abuseChKey.trim();

      const updated = await updateThreatIntelSettings(payload);
      setSettings(updated);
      setAbuseKey('');
      setGreyKey('');
      setOtxKey('');
      setVtKey('');
      setAbuseChKey('');
      setFeedback({
        type: 'ok',
        text: `Configuración guardada y recargada en caliente (${updated.enabled_sources.length > 0 ? updated.enabled_sources.join(', ') : 'solo enriquecimiento local'}).`,
      });
      onSaved?.();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Error guardando ajustes' });
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return (
      <div className="bg-slate-900 rounded-xl border border-slate-700 p-6 text-sm text-slate-400">
        Cargando configuración de API Keys y auto-triaje...
      </div>
    );
  }

  return (
    <div className="bg-slate-900 rounded-xl border border-slate-700 p-6 space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <KeyRound className="w-5 h-5 text-amber-400" />
            Configuración de API Keys y Auto-Triaje
          </h3>
          <p className="text-sm text-slate-400 mt-0.5">
            Configura las claves desde el panel sin editar variables de entorno. Las claves nunca se devuelven en texto plano y se recargan en caliente.
          </p>
        </div>
        {settings && (
          <div className="flex items-center gap-2 text-xs px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-300">
            <Database className="w-3.5 h-3.5 text-blue-400" />
            {settings.storage_mode === 'postgres' ? 'Persistido en PostgreSQL' : 'Modo memoria (dev)'}
          </div>
        )}
      </div>

      {/* Automatic triage toggles */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {[
          {
            label: 'RDAP / WHOIS automático',
            desc: 'Consulta organización, ASN y bloque CIDR de IPs públicas en alertas (sin API key).',
            checked: rdapEnabled,
            onChange: setRdapEnabled,
          },
          {
            label: 'Reverse DNS (PTR)',
            desc: 'Resuelve el nombre DNS inverso de las IPs remotas (p. ej. eu1.netbird.services).',
            checked: rdnsEnabled,
            onChange: setRdnsEnabled,
          },
          {
            label: 'Auto-inspección PID (inspect_pid)',
            desc: 'Captura cmdline, árbol padre y sockets fd 0/1/2 de solo lectura en alertas high/critical.',
            checked: autoInspectEnabled,
            onChange: setAutoInspectEnabled,
          },
        ].map(opt => (
          <label
            key={opt.label}
            className={`flex items-start gap-3 p-3.5 rounded-xl border cursor-pointer transition-colors ${
              opt.checked ? 'border-emerald-500/40 bg-emerald-950/15' : 'border-slate-800 bg-slate-950/40'
            }`}
          >
            <input
              type="checkbox"
              checked={opt.checked}
              onChange={e => opt.onChange(e.target.checked)}
              className="mt-0.5 rounded border-slate-600 bg-slate-900 text-emerald-500 focus:ring-emerald-500"
            />
            <div>
              <div className="text-xs font-semibold text-white">{opt.label}</div>
              <div className="text-[11px] text-slate-400 mt-0.5">{opt.desc}</div>
            </div>
          </label>
        ))}
      </div>

      {/* API keys */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <KeyField
          label="AbuseIPDB"
          description="Puntuación de abuso (0–100) y número de reportes de IPs públicas."
          keySet={Boolean(settings?.abuseipdb_key_set)}
          keyMask={settings?.abuseipdb_key_mask}
          enabled={abuseEnabled}
          showToggle
          value={abuseKey}
          onChangeValue={setAbuseKey}
          onToggle={setAbuseEnabled}
          onClear={() => save({ abuseipdb_clear: true, abuseipdb_enabled: false })}
          placeholder="Pega tu ABUSEIPDB_API_KEY"
        />
        <KeyField
          label="GreyNoise"
          description="Identifica ruido de fondo de Internet y servicios legítimos para reducir falsos positivos."
          keySet={Boolean(settings?.greynoise_key_set)}
          keyMask={settings?.greynoise_key_mask}
          enabled={greyEnabled}
          showToggle
          value={greyKey}
          onChangeValue={setGreyKey}
          onToggle={setGreyEnabled}
          onClear={() => save({ greynoise_clear: true, greynoise_enabled: false })}
          placeholder="Pega tu GREYNOISE_API_KEY"
        />
        <KeyField
          label="AlienVault OTX"
          description="Funciona incluso sin clave; la API key opcional amplía el límite de consultas."
          keySet={Boolean(settings?.alienvault_key_set)}
          keyMask={settings?.alienvault_key_mask}
          enabled={otxEnabled}
          showToggle
          value={otxKey}
          onChangeValue={setOtxKey}
          onToggle={setOtxEnabled}
          onClear={() => save({ alienvault_clear: true })}
          placeholder="API key opcional de AlienVault OTX"
        />
        <KeyField
          label="VirusTotal"
          description="Reputación de hashes de archivos y adjuntos (almacenada de forma segura)."
          keySet={Boolean(settings?.virustotal_key_set)}
          keyMask={settings?.virustotal_key_mask}
          value={vtKey}
          onChangeValue={setVtKey}
          onClear={() => save({ virustotal_clear: true })}
          placeholder="Pega tu VIRUSTOTAL_API_KEY"
        />
        <KeyField
          label="Abuse.ch (URLhaus / MalwareBazaar / ThreatFox)"
          description="Auth key gratuito de auth.abuse.ch para los feeds autenticados de URLhaus, MalwareBazaar y ThreatFox."
          keySet={Boolean(settings?.abusech_key_set)}
          keyMask={settings?.abusech_key_mask}
          value={abuseChKey}
          onChangeValue={setAbuseChKey}
          onClear={() => save({ abusech_clear: true })}
          placeholder="Pega tu ABUSECH_AUTH_KEY"
        />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800">
        <div className="flex items-center gap-2 text-xs text-slate-400">
          <ShieldCheck className="w-4 h-4 text-emerald-400" />
          Las consultas externas solo se envían para IPs públicas que han generado alerta.
        </div>
        <button
          type="button"
          disabled={saving}
          onClick={() => save()}
          className="inline-flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-medium rounded-lg transition-colors"
        >
          <Save className="w-4 h-4" />
          {saving ? 'Guardando...' : 'Guardar y recargar'}
        </button>
      </div>

      {feedback && (
        <div
          className={`flex items-center gap-2 text-xs rounded-lg px-3 py-2 border ${
            feedback.type === 'ok'
              ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-300'
              : 'bg-red-950/30 border-red-500/40 text-red-300'
          }`}
        >
          {feedback.type === 'ok' ? <CheckCircle2 className="w-4 h-4" /> : <AlertCircle className="w-4 h-4" />}
          {feedback.text}
        </div>
      )}
    </div>
  );
}
