import type { Alert, SecurityEvent } from './types';
import { extractMitreTechniques } from './mitre';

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
    return 'El proceso ya no está en ejecución (terminó por sí solo). Puedes marcar la alerta como falso positivo con ámbito para evitar avisos futuros.';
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

export async function copyToClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback below for non-secure contexts
    }
  }

  if (typeof document === 'undefined') return false;
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.select();
  try {
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    document.body.removeChild(textarea);
  }
}

export function formatAlertForAI(alert: Alert): string {
  const lines: string[] = [
    'Evalúa la siguiente alerta de seguridad detectada por Sentinel EDR. Determina si se trata de un verdadero positivo o un falso positivo, analiza el riesgo e impacto potencial y recomienda los próximos pasos de investigación o contención.',
    '',
    '## Resumen de la Alerta',
    `- **ID de Alerta:** ${alert.id}`,
    `- **Título / Regla:** ${alert.ruleTitle} (${alert.ruleId})`,
    `- **Severidad:** ${alert.severity}`,
    `- **Estado:** ${alert.status || 'new'}${alert.resolution ? ` (${alert.resolution})` : ''}`,
    `- **Host:** ${alert.hostId}`,
    `- **Fecha y hora:** ${formatTimestamp(alert.timestamp)} (${new Date(alert.timestamp).toISOString()})`,
  ];

  if (alert.category) lines.push(`- **Categoría:** ${alert.category}`);
  if (alert.source) lines.push(`- **Fuente:** ${alert.source}`);
  if (alert.engine) lines.push(`- **Motor:** ${alert.engine}`);
  if (alert.detectionType) lines.push(`- **Tipo de detección:** ${alert.detectionType}`);
  if (alert.detectionMethod) lines.push(`- **Método de detección:** ${alert.detectionMethod}`);
  if (alert.detectionRule) lines.push(`- **Regla de detección:** ${alert.detectionRule}`);

  if (alert.description) {
    lines.push('', '## Descripción', alert.description);
  }

  if (alert.score !== undefined || alert.scoreBreakdown) {
    lines.push('', '## Scoring');
    if (alert.score !== undefined) {
      lines.push(`- **Score:** ${alert.score}/100`);
    }
    if (alert.scoreBreakdown) {
      const sb = alert.scoreBreakdown;
      lines.push(
        `- **Desglose:** base=${sb.baseScore}, severidad=${sb.severityWeight}, comportamiento=${sb.behaviorWeight}, reputación=${sb.reputationWeight}, final=${sb.finalScore}`
      );
      if (sb.factors && sb.factors.length > 0) {
        for (const factor of sb.factors) {
          const desc = factor.description ? `: ${factor.description}` : '';
          lines.push(`  - ${factor.name} (${Math.round(factor.weight * 100)}%)${desc}`);
        }
      }
    }
  }

  if (alert.iocType || alert.iocValue || (alert.indicators && alert.indicators.length > 0)) {
    lines.push('', '## Indicadores (IOCs)');
    if (alert.iocType || alert.iocValue) {
      lines.push(`- **IOC:** ${alert.iocType || 'desconocido'} = ${alert.iocValue || 'N/A'}`);
    }
    if (alert.indicators && alert.indicators.length > 0) {
      for (const indicator of alert.indicators) {
        lines.push(`- ${indicator}`);
      }
    }
  }

  const mitreTechniques = extractMitreTechniques(alert);
  if (mitreTechniques.length > 0) {
    lines.push('', '## Técnicas MITRE ATT&CK');
    for (const tech of mitreTechniques) {
      const tactics = tech.tactics.length > 0 ? ` (${tech.tactics.join(', ')})` : '';
      lines.push(`- [${tech.id}] ${tech.name}${tactics}`);
    }
  }

  if (alert.tags && alert.tags.length > 0) {
    lines.push('', '## Tags', alert.tags.join(', '));
  }

  if (alert.recommendedActions && alert.recommendedActions.length > 0) {
    lines.push('', '## Acciones Recomendadas por el EDR');
    for (const action of alert.recommendedActions) {
      lines.push(`- [${action.priority}] **${action.label}** (${action.type}): ${action.description}`);
    }
  }

  if (alert.eventData && Object.keys(alert.eventData).length > 0) {
    lines.push('', '## Datos del Evento (`eventData`)', '```json', JSON.stringify(alert.eventData, null, 2), '```');
  }

  if (alert.event) {
    lines.push('', '## Evento Completo (`event`)', '```json', JSON.stringify(alert.event, null, 2), '```');
  }

  return lines.join('\n');
}
