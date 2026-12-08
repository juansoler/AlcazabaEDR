import type { SecurityEvent } from './types';

// ============================================
// CONSTANTES Y UTILIDADES
// ============================================

export const COLORS = {
  critical: '#dc2626',
  high: '#ea580c',
  medium: '#ca8a04',
  low: '#16a34a',
  success: '#16a34a',
  info: '#0284c7',
  warning: '#ca8a04',
  error: '#dc2626',
  background: '#0f172a',
  surface: '#1e293b',
  border: '#334155',
};

export const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
  info: 4,
};

export function formatActionFeedback(status: string, message?: string): string {
  const raw = (message || '').trim();
  const lower = raw.toLowerCase();

  if (status === 'completed') {
    if (lower.includes('terminated')) {
      return `Proceso terminado en el endpoint (${raw})`;
    }
    if (lower.includes('quarantined')) {
      return `Archivo puesto en cuarentena (${raw})`;
    }
    if (lower.includes('blocked')) {
      return `Conexión/IP bloqueada en el firewall (${raw})`;
    }
    return raw || 'Acción completada en el endpoint';
  }
  if (status === 'sent') {
    return 'Orden enviada al agente; esperando confirmación del endpoint.';
  }
  if (status === 'dry_run') {
    return `Modo simulación (Dry-Run): no se ejecutó ningún cambio real. ${raw}`;
  }
  if (status === 'pending_approval') {
    return 'La acción requiere aprobación manual del operador.';
  }
  if (status === 'no_agent') {
    return 'El agente no tiene un stream gRPC activo en este momento (verifica que esté conectado).';
  }
  if (status === 'disabled') {
    return 'El gestor de acciones está deshabilitado en el servidor.';
  }
  if (lower.includes('not running')) {
    return 'El proceso ya no está en ejecución en el endpoint.';
  }
  if (lower.includes('protected system process')) {
    return 'Operación denegada: el proceso es un proceso protegido del sistema.';
  }
  if (lower.includes('pid reused')) {
    return 'Operación denegada por seguridad: el PID fue reutilizado por otro proceso más reciente.';
  }
  return raw || 'Error al ejecutar la acción';
}

export function formatTimestamp(timestamp: number): string {
  return new Date(timestamp).toLocaleString('es-ES', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  });
}

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

export function getSeverityColor(severity: string): string {
  return COLORS[severity as keyof typeof COLORS] || COLORS.info;
}

export function getSeverityBadge(severity: string): { bg: string; text: string } {
  const colors: Record<string, { bg: string; text: string }> = {
    critical: { bg: 'bg-red-900/50', text: 'text-red-400' },
    high: { bg: 'bg-orange-900/50', text: 'text-orange-400' },
    medium: { bg: 'bg-yellow-900/50', text: 'text-yellow-400' },
    low: { bg: 'bg-green-900/50', text: 'text-green-400' },
  };
  return colors[severity] || colors.medium;
}

export function formatEventSummary(event: SecurityEvent): string {
  switch (event.type) {
    case 'process':
      if (event.process) {
        return `${event.process.name} (PID: ${event.process.pid}) - User: ${event.process.user}`;
      }
      return 'Evento de proceso';
    case 'network':
      if (event.network) {
        return `${event.network.processName} → ${event.network.remoteAddress}:${event.network.remotePort}`;
      }
      return 'Evento de red';
    case 'file':
      if (event.file) {
        return `${event.file.action}: ${event.file.path.split('\\').pop()}`;
      }
      return 'Evento de archivo';
    default:
      return 'Evento de seguridad';
  }
}
