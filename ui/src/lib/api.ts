// ============================================
// CLIENTE API
// Centraliza las llamadas al backend e inyecta
// la API key en todas las peticiones.
// ============================================

export const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8080/api/v1';
export const API_KEY = process.env.NEXT_PUBLIC_API_KEY || '';

/** Fetch con autenticación: añade el header X-API-Key a todas las peticiones. */
export async function apiFetch(path: string, options: RequestInit = {}): Promise<Response> {
  const headers = new Headers(options.headers);
  if (API_KEY) {
    headers.set('X-API-Key', API_KEY);
  }
  return fetch(`${API_URL}${path}`, { ...options, headers });
}

/** Fetch a rutas relativas /api/v1 (proxy de Next.js) con API key. */
export async function apiFetchRelative(path: string, options: RequestInit = {}): Promise<Response> {
  const headers = new Headers(options.headers);
  if (API_KEY) {
    headers.set('X-API-Key', API_KEY);
  }
  return fetch(`/api/v1${path}`, { ...options, headers });
}

import type { Agent, AllowlistEntry, DashboardStats, QuarantineRecord, SecurityEvent } from './types';

export function normalizeStats(raw: Record<string, unknown>): DashboardStats {
  const engines = (raw.detection_engines || raw.detectionEngines) as Record<string, unknown> | undefined;
  return {
    agentsConnected: Number(raw.agentsConnected ?? raw.agents_connected ?? 0),
    eventsProcessed: Number(raw.eventsProcessed ?? raw.events_processed ?? 0),
    alertsGenerated: Number(raw.alertsGenerated ?? raw.alerts_generated ?? 0),
    criticalAlerts: Number(raw.criticalAlerts ?? raw.critical_alerts ?? 0),
    highAlerts: Number(raw.highAlerts ?? raw.high_alerts ?? 0),
    mediumAlerts: Number(raw.mediumAlerts ?? raw.medium_alerts ?? 0),
    lowAlerts: Number(raw.lowAlerts ?? raw.low_alerts ?? 0),
    detectionEngines: engines
      ? { enabled: Boolean(engines.enabled), engines: Number(engines.engines ?? 3) }
      : undefined,
    tlsEnabled: Boolean(raw.tlsEnabled ?? raw.tls_enabled ?? false),
  };
}

export function normalizeAgent(raw: Record<string, unknown>): Agent {
  return {
    hostId: String(raw.hostId ?? raw.host_id ?? ''),
    hostname: String(raw.hostname ?? raw.host_id ?? 'Desconocido'),
    os: String(raw.os ?? ''),
    arch: String(raw.arch ?? ''),
    version: String(raw.version ?? ''),
    ip: String(raw.ip ?? ''),
    status: String(raw.status ?? 'offline'),
    lastHeartbeat: Number(raw.lastHeartbeat ?? raw.last_heartbeat ?? 0),
    registeredAt: Number(raw.registeredAt ?? raw.registered_at ?? 0),
    streamConnected: Boolean(raw.streamConnected ?? raw.stream_connected ?? false),
    metadata: (raw.metadata as Record<string, string> | undefined) ?? undefined,
  };
}

export function normalizeEvent(raw: Record<string, unknown>): SecurityEvent {
  const eventTypeRaw = String(raw.event_type ?? raw.type ?? '').toLowerCase();
  let type: SecurityEvent['type'] = 'process';
  if (eventTypeRaw.includes('network')) type = 'network';
  else if (eventTypeRaw.includes('resource')) type = 'resource';
  else if (eventTypeRaw.includes('hash') || eventTypeRaw.includes('file')) type = 'file';

  const tsRaw = raw.timestamp;
  const timestamp = typeof tsRaw === 'number'
    ? tsRaw
    : tsRaw
    ? Math.floor(new Date(String(tsRaw)).getTime() / 1000)
    : 0;

  return {
    id: String(raw.event_id ?? raw.id ?? ''),
    type,
    timestamp,
    hostId: String(raw.host_id ?? raw.hostId ?? ''),
    process: type === 'process' ? {
      pid: Number(raw.pid ?? 0),
      ppid: Number(raw.parent_pid ?? 0),
      name: String(raw.name ?? ''),
      path: String(raw.path ?? ''),
      commandLine: String(raw.command_line ?? ''),
      parentName: String(raw.parent_name ?? ''),
      parentPid: Number(raw.parent_pid ?? 0),
      user: String(raw.user ?? ''),
      hash: String(raw.hash ?? ''),
    } : undefined,
    network: type === 'network' ? {
      protocol: String(raw.protocol ?? ''),
      localAddress: String(raw.local_address ?? ''),
      localPort: Number(raw.local_port ?? 0),
      remoteAddress: String(raw.remote_address ?? ''),
      remotePort: Number(raw.remote_port ?? 0),
      state: String(raw.state ?? ''),
      processName: String(raw.process_name ?? ''),
      pid: Number(raw.pid ?? 0),
    } : undefined,
    file: type === 'file' ? {
      path: String(raw.file_path ?? ''),
      action: 'modify',
      size: Number(raw.file_size ?? 0),
      hash: String(raw.sha256 ?? raw.hash ?? ''),
      md5: String(raw.md5 ?? ''),
      sha1: String(raw.sha1 ?? ''),
      sha256: String(raw.sha256 ?? ''),
      permissions: '',
      owner: '',
      isExecutable: true,
      isSigned: false,
    } : undefined,
  };
}

export function normalizeQuarantine(raw: Record<string, unknown>): QuarantineRecord {
  const tsRaw = raw.quarantined_at ?? raw.timestamp;
  const timestamp = typeof tsRaw === 'number'
    ? tsRaw
    : tsRaw
    ? Math.floor(new Date(String(tsRaw)).getTime() / 1000)
    : 0;
  return {
    id: String(raw.quarantine_id ?? raw.id ?? ''),
    filePath: String(raw.original_path ?? raw.filePath ?? ''),
    fileHash: String(raw.file_hash ?? raw.fileHash ?? ''),
    originalName: String(raw.file_name ?? raw.originalName ?? ''),
    quarantinePath: String(raw.quarantine_path ?? raw.quarantinePath ?? ''),
    timestamp,
    reason: String(raw.reason ?? ''),
    hostId: String(raw.host_id ?? raw.hostId ?? ''),
    severity: String(raw.severity ?? 'medium'),
    restored: Boolean(raw.restored ?? false),
  };
}

export function normalizeAllowlist(raw: Record<string, unknown>): AllowlistEntry {
  const tsRaw = raw.added_at ?? raw.addedAt;
  const addedAt = typeof tsRaw === 'number'
    ? tsRaw
    : tsRaw
    ? Math.floor(new Date(String(tsRaw)).getTime() / 1000)
    : 0;
  return {
    id: String(raw.entry_id ?? raw.id ?? ''),
    entryType: (raw.entry_type ?? raw.entryType ?? 'file_hash') as AllowlistEntry['entryType'],
    value: String(raw.value ?? ''),
    reason: String(raw.description ?? raw.reason ?? ''),
    addedAt,
    addedBy: String(raw.added_by ?? raw.addedBy ?? ''),
    enabled: Boolean(raw.enabled ?? true),
  };
}
