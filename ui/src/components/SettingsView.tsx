import { useState } from 'react';
import {
  Info, RefreshCw, Download, ShieldAlert, ShieldCheck, Database, FileCheck2, KeyRound, CheckCircle2, XCircle, Eye
} from 'lucide-react';
import { ThreatIntelSettingsPanel } from '@/components/ThreatIntelSettingsPanel';
import { EndpointPasswordPanel } from '@/components/EndpointPasswordPanel';
import { API_URL, getAuthToken } from '@/lib/api';
import type { Alert, DashboardStats, PreventionMode, SystemStatus } from '@/lib/types';

export function SettingsView({
  stats,
  systemStatus,
  alerts,
  onRefresh,
  onUpdatePreventionMode,
  actionInProgress,
}: {
  stats: DashboardStats | null;
  systemStatus: SystemStatus | null;
  alerts: Alert[];
  onRefresh: () => void;
  onUpdatePreventionMode?: (mode: PreventionMode) => void;
  actionInProgress?: string | null;
}) {
  const [exporting, setExporting] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const downloadFromServer = async (format: 'json' | 'csv' | 'summary') => {
    setExporting(format);
    setExportError(null);
    const date = new Date().toISOString().slice(0, 10);
    const filename =
      format === 'summary'
        ? `sentinel-alerts-summary-${date}.json`
        : `sentinel-alerts-${date}.${format}`;
    try {
      const token = getAuthToken();
      const headers: Record<string, string> = {};
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }
      const res = await fetch(`${API_URL}/alerts/export?format=${format}&limit=50000`, {
        headers,
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      if (format === 'summary') {
        setExportError(`No se pudo exportar el resumen desde el servidor: ${err instanceof Error ? err.message : String(err)}`);
      } else if (format === 'json') {
        exportAlertsJSONFallback();
      } else {
        exportAlertsCSVFallback();
      }
    } finally {
      setExporting(null);
    }
  };

  const exportAlertsJSONFallback = () => {
    const blob = new Blob([JSON.stringify(alerts, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-alerts-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportAlertsCSVFallback = () => {
    const header = ['id', 'timestamp', 'severity', 'status', 'hostId', 'ruleId', 'ruleTitle', 'source', 'score'].join(',');
    const rows = alerts.map(a =>
      [
        a.id,
        new Date(a.timestamp).toISOString(),
        a.severity,
        a.status || 'new',
        a.hostId,
        a.ruleId,
        `"${(a.ruleTitle || '').replace(/"/g, '""')}"`,
        a.source || a.detectionMethod || '',
        a.score ?? 0,
      ].join(',')
    );
    const blob = new Blob([[header, ...rows].join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-alerts-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const tierLabel = (tier: string) => {
    if (tier === 'paid') return { text: 'API de Pago / Key', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30' };
    if (tier === 'api_key') return { text: 'API Key', cls: 'bg-blue-500/15 text-blue-300 border-blue-500/30' };
    if (tier === 'free') return { text: 'Gratuita', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' };
    return { text: 'Servicio', cls: 'bg-slate-800 text-slate-300 border-slate-700' };
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold">Estado del Sistema, Firmas e Integraciones</h2>
          <p className="text-sm text-slate-400">
            Visibilidad en tiempo real de bases de datos, paquetes de firmas y APIs externas configuradas.
          </p>
        </div>
        <button
          onClick={onRefresh}
          className="flex items-center gap-2 px-4 py-2 bg-slate-800 border border-slate-600 rounded-lg hover:bg-slate-700 transition-colors text-sm"
        >
          <RefreshCw className="w-4 h-4" />
          Refrescar
        </button>
      </div>

      {/* Auto-Quarantine / Prevention Mode Selector */}
      <div className="bg-slate-900 rounded-xl border border-slate-700 p-6">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h3 className="text-lg font-semibold flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-emerald-400" />
              Modo de Prevención Automática (Auto-Cuarentena)
            </h3>
            <p className="text-sm text-slate-400">
              Controla si las amenazas confirmadas se envían a cuarentena automáticamente nada más detectarse. Nunca afecta a binarios del sistema ni a la Lista Blanca.
            </p>
          </div>
          {systemStatus?.preventionStats && (
            <div className="flex items-center gap-3 text-xs font-mono bg-slate-950/70 border border-slate-800 rounded-lg px-3 py-2">
              <span className="text-emerald-400">
                Auto-cuarentenas: {systemStatus.preventionStats.autoQuarantined}
              </span>
              <span className="text-slate-600">|</span>
              <span className="text-orange-400">
                Auto-terminados: {systemStatus.preventionStats.autoTerminated}
              </span>
              <span className="text-slate-600">|</span>
              <span className="text-purple-400">
                URLs bloqueadas: {systemStatus.preventionStats.autoBlockedUrls ?? 0}
              </span>
              <span className="text-slate-600">|</span>
              <span className="text-cyan-400">
                Correos bloqueados: {systemStatus.preventionStats.autoBlockedEmails ?? 0}
              </span>
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {([
            {
              id: 'detect_only' as PreventionMode,
              title: 'Solo Detectar',
              badge: 'Manual',
              icon: Eye,
              desc: 'Genera alertas en tiempo real y avisa en el endpoint, esperando confirmación del operador para poner en cuarentena.',
              accent: 'border-amber-500/60 bg-amber-950/20',
            },
            {
              id: 'smart_quarantine' as PreventionMode,
              title: 'Auto-Cuarentena Inteligente',
              badge: 'Recomendado',
              icon: ShieldCheck,
              desc: 'Envía automáticamente a cuarentena archivos maliciosos confirmados por firmas YARA o hashes (IOC, VirusTotal, MalwareBazaar, CIRCL) fuera de carpetas del sistema.',
              accent: 'border-emerald-500/70 bg-emerald-950/25',
            },
            {
              id: 'strict_containment' as PreventionMode,
              title: 'Contención Estricta',
              badge: 'Máxima protección',
              icon: ShieldAlert,
              desc: 'Incluye Auto-Cuarentena Inteligente y además termina automáticamente procesos no protegidos ante alertas críticas.',
              accent: 'border-red-500/60 bg-red-950/25',
            },
          ]).map(opt => {
            const active = (systemStatus?.preventionMode || 'smart_quarantine') === opt.id;
            const Icon = opt.icon;
            return (
              <button
                key={opt.id}
                type="button"
                disabled={actionInProgress === 'prevention-policy' || !onUpdatePreventionMode}
                onClick={() => onUpdatePreventionMode && onUpdatePreventionMode(opt.id)}
                className={`text-left rounded-xl p-4 border transition-all ${
                  active ? opt.accent : 'border-slate-800 bg-slate-950/40 hover:border-slate-600'
                } disabled:opacity-60`}
              >
                <div className="flex items-center justify-between gap-2 mb-2">
                  <div className="flex items-center gap-2">
                    <Icon className={`w-4 h-4 ${active ? 'text-emerald-400' : 'text-slate-400'}`} />
                    <span className="font-semibold text-sm text-white">{opt.title}</span>
                  </div>
                  <span className={`text-[10px] px-2 py-0.5 rounded-full font-semibold ${
                    active ? 'bg-emerald-600 text-white' : 'bg-slate-800 text-slate-400'
                  }`}>
                    {active ? 'ACTIVO' : opt.badge}
                  </span>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">{opt.desc}</p>
              </button>
            );
          })}
        </div>
      </div>

      {/* Admin-configured desktop override password (pause protection / restore quarantine) */}
      <EndpointPasswordPanel onSaved={onRefresh} />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* System Info */}
        <div className="bg-slate-900 rounded-xl border border-slate-700 p-5">
          <h3 className="text-base font-semibold mb-4 flex items-center gap-2">
            <Info className="w-5 h-5 text-blue-500" />
            Servidor y Seguridad
          </h3>
          <div className="space-y-2.5 text-sm">
            <div className="flex justify-between">
              <span className="text-slate-400">Versión servidor</span>
              <span className="font-mono">{systemStatus?.serverVersion || stats?.serverVersion || 'dev'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Motor de detección</span>
              <span className={stats?.detectionEngines?.enabled ? 'text-emerald-400' : 'text-red-400'}>
                {stats?.detectionEngines?.enabled ? `Habilitado (${stats?.detectionEngines?.engines || 3} motores)` : 'Deshabilitado'}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">mTLS gRPC</span>
              <span className={(systemStatus?.tlsEnabled ?? stats?.tlsEnabled) ? 'text-emerald-400' : 'text-yellow-400'}>
                {(systemStatus?.tlsEnabled ?? stats?.tlsEnabled) ? 'Habilitado' : 'Deshabilitado (dev)'}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">ClickHouse (Telemetría)</span>
              <span className={systemStatus?.databases.clickhouse === 'connected' ? 'text-emerald-400' : 'text-red-400'}>
                {systemStatus?.databases.clickhouse || '—'}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">PostgreSQL (Registro)</span>
              <span className={
                systemStatus?.databases.postgres === 'connected' ? 'text-emerald-400' :
                systemStatus?.databases.postgres === 'disabled' ? 'text-amber-400' : 'text-red-400'
              }>
                {systemStatus?.databases.postgres || '—'}
              </span>
            </div>
          </div>
        </div>

        {/* Signatures */}
        <div className="bg-slate-900 rounded-xl border border-slate-700 p-5">
          <h3 className="text-base font-semibold mb-4 flex items-center gap-2">
            <FileCheck2 className="w-5 h-5 text-emerald-500" />
            Fichero de Firmas (Sigma y YARA)
          </h3>
          <div className="space-y-2.5 text-sm">
            <div className="flex justify-between">
              <span className="text-slate-400">Reglas Sigma totales</span>
              <span className="font-mono">{systemStatus?.signatures.sigmaTotal ?? 0} ({systemStatus?.signatures.sigmaBuiltin ?? 0} builtin)</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Paquete YARA Windows</span>
              <span className="font-mono">
                {systemStatus?.signatures.yaraWindowsCount ?? 0} reglas
                {systemStatus?.signatures.yaraWindowsSha256 ? ` (${systemStatus.signatures.yaraWindowsSha256.slice(0, 8)})` : ''}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Paquete YARA Linux</span>
              <span className="font-mono">
                {systemStatus?.signatures.yaraLinuxCount ?? 0} reglas
                {systemStatus?.signatures.yaraLinuxSha256 ? ` (${systemStatus.signatures.yaraLinuxSha256.slice(0, 8)})` : ''}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Firma Ed25519</span>
              <span className={systemStatus?.signatures.yaraSigned ? 'text-emerald-400' : 'text-slate-400'}>
                {systemStatus?.signatures.yaraSigned ? 'Configurada' : 'No configurada'}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Hashes conocidos / ThreatFox</span>
              <span className="font-mono">{systemStatus?.signatures.knownGoodHashes ?? 0} / {systemStatus?.signatures.threatfoxIocs ?? 0}</span>
            </div>
          </div>
        </div>

        {/* Export & Containment */}
        <div className="bg-slate-900 rounded-xl border border-slate-700 p-5 flex flex-col justify-between">
          <div>
            <h3 className="text-base font-semibold mb-3 flex items-center gap-2">
              <Database className="w-5 h-5 text-cyan-500" />
              Exportación y Auditoría
            </h3>
            <p className="text-xs text-slate-400 mb-4">
              Descarga el historial actual de alertas para análisis forense o cumplimiento.
            </p>
          </div>
          <div className="space-y-2.5">
            <button
              onClick={() => downloadFromServer('summary')}
              disabled={exporting !== null}
              className="w-full flex items-center justify-center gap-2 px-4 py-2 bg-cyan-500/15 border border-cyan-500/40 text-cyan-200 rounded-lg hover:bg-cyan-500/25 transition-colors text-sm disabled:opacity-50"
            >
              <Download className="w-4 h-4" />
              {exporting === 'summary' ? 'Generando resumen...' : 'Exportar Resumen de Triaje (JSON)'}
            </button>
            <button
              onClick={() => downloadFromServer('json')}
              disabled={exporting !== null}
              className="w-full flex items-center justify-center gap-2 px-4 py-2 bg-slate-800 border border-slate-600 rounded-lg hover:bg-slate-700 transition-colors text-sm disabled:opacity-50"
            >
              <Download className="w-4 h-4" />
              {exporting === 'json' ? 'Exportando...' : 'Exportar Todas las Alertas (JSON)'}
            </button>
            <button
              onClick={() => downloadFromServer('csv')}
              disabled={exporting !== null}
              className="w-full flex items-center justify-center gap-2 px-4 py-2 bg-slate-800 border border-slate-600 rounded-lg hover:bg-slate-700 transition-colors text-sm disabled:opacity-50"
            >
              <Download className="w-4 h-4" />
              {exporting === 'csv' ? 'Exportando...' : 'Exportar Todas las Alertas (CSV)'}
            </button>
            {exportError && (
              <p className="text-xs text-red-400">{exportError}</p>
            )}
          </div>
        </div>
      </div>

      {/* Admin Panel API Keys & Auto-Triage Configuration */}
      <ThreatIntelSettingsPanel onSaved={onRefresh} />

      {/* APIs & External Integrations */}
      <div className="bg-slate-900 rounded-xl border border-slate-700 p-6">
        <h3 className="text-lg font-semibold mb-1 flex items-center gap-2">
          <KeyRound className="w-5 h-5 text-amber-400" />
          APIs de Threat Intelligence, Pago y Notificaciones
        </h3>
        <p className="text-sm text-slate-400 mb-4">
          Muestra qué fuentes externas están habilitadas en el servidor (VirusTotal, AbuseIPDB, GreyNoise, MalwareBazaar, ThreatFox, OTX, CIRCL, SMTP).
        </p>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {(systemStatus?.integrations || []).map(item => {
            const tier = tierLabel(item.tier);
            return (
              <div
                key={item.id}
                className={`rounded-xl p-4 border ${
                  item.enabled ? 'bg-slate-950/60 border-emerald-500/40' : 'bg-slate-950/40 border-slate-800'
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-2">
                  <span className="font-semibold text-sm text-white">{item.name}</span>
                  {item.enabled ? (
                    <span className="flex items-center gap-1 text-xs text-emerald-400 font-medium">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Activa
                    </span>
                  ) : (
                    <span className="flex items-center gap-1 text-xs text-slate-500">
                      <XCircle className="w-3.5 h-3.5" /> Inactiva
                    </span>
                  )}
                </div>
                <p className="text-xs text-slate-400 mb-3">{item.description}</p>
                <div className="flex items-center gap-2 flex-wrap">
                  <span className={`text-[11px] px-2 py-0.5 rounded border ${tier.cls}`}>
                    {tier.text}
                  </span>
                  {item.items !== undefined && item.items > 0 && (
                    <span className="text-[11px] px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono">
                      {item.items} entradas
                    </span>
                  )}
                </div>
              </div>
            );
          })}
          {(!systemStatus || systemStatus.integrations.length === 0) && (
            <div className="col-span-full text-center py-6 text-slate-500 text-sm">
              No se pudo obtener el estado de integraciones del servidor.
            </div>
          )}
        </div>
      </div>

      {/* Behavioral Containment Note */}
      <div className="bg-slate-900 rounded-xl border border-slate-700 p-5 flex items-start gap-3">
        <ShieldAlert className="w-5 h-5 text-amber-500 flex-shrink-0 mt-0.5" />
        <div className="text-sm text-slate-300">
          <strong>Contención por Comportamiento:</strong> El agente monitoriza la línea base de escritura en disco (50 MB/s, 5x media) y red saliente (20 MB/s, 5x media), además de escanear en tiempo real con el motor YARA local.
        </div>
      </div>
    </div>
  );
}
