// ============================================
// CLIENTE API
// Centraliza las llamadas al backend e inyecta
// el token de sesión (RBAC) en cada petición.
// ============================================

export let API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8080/api/v1';
export let WS_URL = process.env.NEXT_PUBLIC_WS_URL || 'ws://localhost:8080/api/v1/ws';
export let UI_VERSION = process.env.NEXT_PUBLIC_UI_VERSION || '';

export interface RuntimeConfig {
  apiUrl: string;
  wsUrl: string;
  version?: string;
}

let runtimeConfigPromise: Promise<RuntimeConfig> | null = null;

/**
 * Loads runtime config from the Next.js `/config` route once per page load so
 * prebuilt GHCR images can use container environment variables instead of
 * build-time NEXT_PUBLIC_* values.
 */
export function loadRuntimeConfig(): Promise<RuntimeConfig> {
  if (typeof window === 'undefined') {
    return Promise.resolve({ apiUrl: API_URL, wsUrl: WS_URL, version: UI_VERSION });
  }
  if (!runtimeConfigPromise) {
    runtimeConfigPromise = fetch('/config', { cache: 'no-store' })
      .then(async (res) => {
        if (!res.ok) {
          throw new Error(`config HTTP ${res.status}`);
        }
        const cfg = (await res.json()) as Partial<RuntimeConfig>;
        if (cfg.apiUrl) API_URL = cfg.apiUrl;
        if (cfg.wsUrl) WS_URL = cfg.wsUrl;
        if (typeof cfg.version === 'string' && cfg.version) UI_VERSION = cfg.version;
        return { apiUrl: API_URL, wsUrl: WS_URL, version: UI_VERSION };
      })
      .catch(() => ({ apiUrl: API_URL, wsUrl: WS_URL, version: UI_VERSION }));
  }
  return runtimeConfigPromise;
}

const AUTH_TOKEN_STORAGE_KEY = 'sentinel_auth_token';
let authTokenMemory: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function getAuthToken(): string | null {
  if (authTokenMemory) return authTokenMemory;
  if (typeof window !== 'undefined') {
    try {
      authTokenMemory = window.localStorage.getItem(AUTH_TOKEN_STORAGE_KEY);
    } catch {
      authTokenMemory = null;
    }
  }
  return authTokenMemory;
}

export function setAuthToken(token: string | null): void {
  authTokenMemory = token;
  if (typeof window !== 'undefined') {
    try {
      if (token) {
        window.localStorage.setItem(AUTH_TOKEN_STORAGE_KEY, token);
      } else {
        window.localStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
      }
    } catch {
      // ignore storage errors
    }
  }
}

export function clearAuthToken(): void {
  setAuthToken(null);
}

export function onUnauthorized(cb: (() => void) | null): void {
  unauthorizedHandler = cb;
}

export function getAlertsWebSocketUrl(): string {
  const base = WS_URL.replace(/\/$/, '');
  const path = base.endsWith('/alerts') ? base : `${base}/alerts`;
  const token = getAuthToken();
  return token ? `${path}?token=${encodeURIComponent(token)}` : path;
}

/** Fetch con autenticación basada exclusivamente en sesión de usuario (Bearer RBAC). */
export async function apiFetch(path: string, options: RequestInit = {}): Promise<Response> {
  const headers = new Headers(options.headers);
  const token = getAuthToken();
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const res = await fetch(`${API_URL}${path}`, { ...options, headers });
  if (res.status === 401) {
    clearAuthToken();
    unauthorizedHandler?.();
  }
  return res;
}

/** Fetch a rutas relativas /api/v1 (proxy de Next.js) con token de sesión (Bearer RBAC). */
export async function apiFetchRelative(path: string, options: RequestInit = {}): Promise<Response> {
  const headers = new Headers(options.headers);
  const token = getAuthToken();
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const res = await fetch(`/api/v1${path}`, { ...options, headers });
  if (res.status === 401) {
    clearAuthToken();
    unauthorizedHandler?.();
  }
  return res;
}

import type {
  Agent, AllowlistEntry, AuthSession, CreateUserPayload, DashboardStats, HostGroup,
  IntegrationStatus, PreventionMode, QuarantineRecord, SecurityEvent, SetupCompletePayload,
  SetupStatus, SystemStatus, ThreatIntelSettings, ThreatIntelSettingsUpdate, UpdateUserPayload,
  UserAccount, WazuhActionAudit, WazuhAgentMapping, WazuhConfigUpdate, WazuhConfigView,
  WazuhConnectivityReport, WazuhCorrelatedIncident, WazuhStatus,
  DrillBatchResponse, DrillCategorySummary, DrillResponseActionRecord, DrillScenario, DrillSession
} from './types';

export function normalizeStats(raw: Record<string, unknown>): DashboardStats {
  const engines = (raw.detection_engines || raw.detectionEngines) as Record<string, unknown> | undefined;
  return {
    agentsConnected: Number(raw.agentsConnected ?? raw.agents_connected ?? 0),
    serverVersion: raw.server_version ? String(raw.server_version) : undefined,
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

export function normalizeSystemStatus(raw: Record<string, unknown>): SystemStatus {
  const dbs = (raw.databases || {}) as Record<string, unknown>;
  const sigs = (raw.signatures || {}) as Record<string, unknown>;
  const pStats = (raw.prevention_stats || {}) as Record<string, unknown>;
  const rawInt = Array.isArray(raw.integrations) ? raw.integrations : [];
  return {
    serverVersion: String(raw.server_version ?? 'dev'),
    uptimeSeconds: Number(raw.uptime_seconds ?? 0),
    tlsEnabled: Boolean(raw.tls_enabled ?? false),
    preventionMode: (raw.prevention_mode ? String(raw.prevention_mode) : 'smart_quarantine') as PreventionMode,
    preventionStats: {
      autoQuarantined: Number(pStats.auto_quarantined ?? 0),
      autoTerminated: Number(pStats.auto_terminated ?? 0),
      autoSuspended: Number(pStats.auto_suspended ?? 0),
      autoBlockedUrls: Number(pStats.auto_blocked_urls ?? 0),
      autoBlockedEmails: Number(pStats.auto_blocked_emails ?? 0),
    },
    databases: {
      clickhouse: String(dbs.clickhouse ?? 'unknown'),
      postgres: String(dbs.postgres ?? 'unknown'),
    },
    signatures: {
      sigmaTotal: Number(sigs.sigma_total ?? 0),
      sigmaBuiltin: Number(sigs.sigma_builtin ?? 0),
      sigmaLocal: Number(sigs.sigma_local ?? 0),
      yaraWindowsCount: Number(sigs.yara_windows_count ?? 0),
      yaraWindowsSha256: String(sigs.yara_windows_sha256 ?? ''),
      yaraLinuxCount: Number(sigs.yara_linux_count ?? 0),
      yaraLinuxSha256: String(sigs.yara_linux_sha256 ?? ''),
      yaraSigned: Boolean(sigs.yara_signed ?? false),
      knownGoodHashes: Number(sigs.known_good_hashes ?? 0),
      threatfoxIocs: Number(sigs.threatfox_iocs ?? 0),
      maliciousUrls: Number(sigs.malicious_urls ?? 0),
      maliciousDomains: Number(sigs.malicious_domains ?? 0),
      blockedEmails: Number(sigs.blocked_emails ?? 0),
    },
    integrations: rawInt.map((item) => {
      const i = item as Record<string, unknown>;
      return {
        id: String(i.id ?? ''),
        name: String(i.name ?? ''),
        category: String(i.category ?? ''),
        tier: String(i.tier ?? 'free'),
        enabled: Boolean(i.enabled),
        configured: Boolean(i.configured),
        description: String(i.description ?? ''),
        items: i.items !== undefined ? Number(i.items) : undefined,
      } as IntegrationStatus;
    }),
  };
}

export function normalizeAgent(raw: Record<string, unknown>): Agent {
  return {
    hostId: String(raw.hostId ?? raw.host_id ?? ''),
    hostname: String(raw.hostname ?? raw.host_id ?? 'Desconocido'),
    os: String(raw.os ?? ''),
    arch: String(raw.arch ?? ''),
    version: String(raw.version ?? ''),
    serverVersion: raw.server_version ? String(raw.server_version) : undefined,
    latestSha256: raw.latest_sha256 ? String(raw.latest_sha256) : undefined,
    binarySha256: raw.binary_sha256 ? String(raw.binary_sha256) : undefined,
    updateAvailable: Boolean(raw.updateAvailable ?? raw.update_available ?? false),
    ip: String(raw.ip ?? ''),
    status: String(raw.status ?? 'offline'),
    lastHeartbeat: Number(raw.lastHeartbeat ?? raw.last_heartbeat ?? 0),
    registeredAt: Number(raw.registeredAt ?? raw.registered_at ?? 0),
    streamConnected: Boolean(raw.streamConnected ?? raw.stream_connected ?? false),
    isolated: Boolean(raw.isolated ?? false),
    signaturesCount: Number(raw.signatures_count ?? 0),
    signaturesSha256: raw.signatures_sha256 ? String(raw.signatures_sha256) : undefined,
    signaturesUpdatedAt: raw.signatures_updated_at ? String(raw.signatures_updated_at) : undefined,
    signaturesStatus: raw.signatures_status ? String(raw.signatures_status) : undefined,
    updateStatus: raw.update_status ? String(raw.update_status) : undefined,
    updateError: raw.update_error ? String(raw.update_error) : undefined,
    uptime: raw.uptime ? String(raw.uptime) : undefined,
    eventsSent: raw.events_sent ? String(raw.events_sent) : undefined,
    quarantineCount: Number(raw.quarantine_count ?? 0),
    detectionsCount: Number(raw.detections_count ?? 0),
    cpuPercent: raw.cpu_percent !== undefined ? Number(raw.cpu_percent) : undefined,
    memPercent: raw.mem_percent !== undefined ? Number(raw.mem_percent) : undefined,
    memUsedMb: raw.mem_used_mb !== undefined ? Number(raw.mem_used_mb) : undefined,
    memTotalMb: raw.mem_total_mb !== undefined ? Number(raw.mem_total_mb) : undefined,
    diskPercent: raw.disk_percent !== undefined ? Number(raw.disk_percent) : undefined,
    diskUsedGb: raw.disk_used_gb !== undefined ? Number(raw.disk_used_gb) : undefined,
    diskTotalGb: raw.disk_total_gb !== undefined ? Number(raw.disk_total_gb) : undefined,
    diskIoPercent: raw.disk_io_percent !== undefined ? Number(raw.disk_io_percent) : undefined,
    diskReadMbps: raw.disk_read_mbps !== undefined ? Number(raw.disk_read_mbps) : undefined,
    diskWriteMbps: raw.disk_write_mbps !== undefined ? Number(raw.disk_write_mbps) : undefined,
    osUptimeSec: raw.os_uptime_sec !== undefined ? Number(raw.os_uptime_sec) : undefined,
    procCount: raw.proc_count !== undefined ? Number(raw.proc_count) : undefined,
    osVersion: raw.os_version ? String(raw.os_version) : undefined,
    cpuCores: raw.cpu_cores !== undefined ? Number(raw.cpu_cores) : undefined,
    groups: Array.isArray(raw.groups) ? (raw.groups as HostGroup[]) : undefined,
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
  const expRaw = raw.expires_at ?? raw.expiresAt;
  const expiresAt = typeof expRaw === 'number'
    ? expRaw
    : expRaw
    ? Math.floor(new Date(String(expRaw)).getTime() / 1000)
    : undefined;
  const remotePortRaw = raw.remote_port ?? raw.remotePort;
  const remotePort = typeof remotePortRaw === 'number' && remotePortRaw > 0
    ? remotePortRaw
    : undefined;
  return {
    id: String(raw.entry_id ?? raw.id ?? ''),
    entryType: (raw.entry_type ?? raw.entryType ?? 'file_hash') as AllowlistEntry['entryType'],
    value: String(raw.value ?? ''),
    reason: String(raw.description ?? raw.reason ?? ''),
    addedAt,
    addedBy: String(raw.added_by ?? raw.addedBy ?? ''),
    enabled: Boolean(raw.enabled ?? true),
    hostId: raw.host_id ? String(raw.host_id) : raw.hostId ? String(raw.hostId) : undefined,
    ruleId: raw.rule_id ? String(raw.rule_id) : raw.ruleId ? String(raw.ruleId) : undefined,
    processName: raw.process_name ? String(raw.process_name) : raw.processName ? String(raw.processName) : undefined,
    processPath: raw.process_path ? String(raw.process_path) : raw.processPath ? String(raw.processPath) : undefined,
    parentName: raw.parent_name ? String(raw.parent_name) : raw.parentName ? String(raw.parentName) : undefined,
    parentPath: raw.parent_path ? String(raw.parent_path) : raw.parentPath ? String(raw.parentPath) : undefined,
    remotePort,
    sha256: raw.sha256 ? String(raw.sha256) : undefined,
    commandPrefix: raw.command_prefix ? String(raw.command_prefix) : raw.commandPrefix ? String(raw.commandPrefix) : undefined,
    user: raw.user ? String(raw.user) : undefined,
    urlPrefix: raw.url_prefix ? String(raw.url_prefix) : raw.urlPrefix ? String(raw.urlPrefix) : undefined,
    accessKey: raw.access_key ? String(raw.access_key) : raw.accessKey ? String(raw.accessKey) : undefined,
    expiresAt: expiresAt && Number.isFinite(expiresAt) ? expiresAt : undefined,
  };
}

export async function fetchMaintenanceWindows(hostId?: string, activeOnly = false) {
  const params = new URLSearchParams();
  if (hostId) params.set('host_id', hostId);
  if (activeOnly) params.set('active_only', 'true');
  const qs = params.toString();
  const res = await apiFetch(`/maintenance-windows${qs ? `?${qs}` : ''}`);
  if (!res.ok) throw new Error(`Error cargando preavisos (${res.status})`);
  return res.json();
}

export async function createMaintenanceWindow(payload: Record<string, unknown>) {
  const res = await apiFetch('/maintenance-windows', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error creando preaviso (${res.status})`);
  }
  return res.json();
}

export async function revokeMaintenanceWindow(id: string) {
  const res = await apiFetch(`/maintenance-windows/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if (!res.ok) throw new Error(`Error revocando preaviso (${res.status})`);
  return res.json();
}

export async function fetchHostUEBAProfile(hostId: string) {
  const res = await apiFetch(`/ueba/hosts/${encodeURIComponent(hostId)}`);
  if (!res.ok) throw new Error(`Error cargando perfil UEBA (${res.status})`);
  return res.json();
}

export async function fetchProtectionStatus() {
  const res = await apiFetch('/protection/status');
  if (!res.ok) throw new Error(`Error cargando estado Web/Correo (${res.status})`);
  return res.json();
}

export async function refreshURLFeeds() {
  const res = await apiFetch('/protection/feeds/refresh', { method: 'POST' });
  if (!res.ok) throw new Error(`Error refrescando feeds URL (${res.status})`);
  return res.json();
}

export async function evaluateURL(payload: {
  url: string;
  host_id?: string;
  process_name?: string;
  include_online?: boolean;
  block?: boolean;
}) {
  const res = await apiFetch('/evaluate/url', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`Error evaluando URL (${res.status})`);
  return res.json();
}

export async function fetchURLBlocklist() {
  const res = await apiFetch('/protection/url-blocklist');
  if (!res.ok) throw new Error(`Error cargando lista de bloqueo URL (${res.status})`);
  return res.json();
}

export async function addURLBlockEntry(payload: { target: string; category?: string; reason?: string; push_to_agents?: boolean }) {
  const res = await apiFetch('/protection/url-blocklist', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error bloqueando URL/dominio (${res.status})`);
  }
  return res.json();
}

export async function removeURLBlockEntry(id: string) {
  const res = await apiFetch(`/protection/url-blocklist/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if (!res.ok) throw new Error(`Error eliminando bloqueo (${res.status})`);
  return res.json();
}

export async function fetchActiveURLBlocks() {
  const res = await apiFetch('/protection/active-blocks');
  if (!res.ok) throw new Error(`Error cargando bloqueos activos (${res.status})`);
  return res.json();
}

export async function unblockURLTarget(payload: {
  target: string;
  host_id?: string;
  add_to_allowlist?: boolean;
  reason?: string;
}) {
  const res = await apiFetch('/protection/unblock', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error desbloqueando objetivo (${res.status})`);
  }
  return res.json();
}

export async function fetchURLAllowlist() {
  const res = await apiFetch('/protection/url-allowlist');
  if (!res.ok) throw new Error(`Error cargando lista blanca (${res.status})`);
  return res.json();
}

export async function addURLAllowlistEntry(payload: {
  target: string;
  reason?: string;
  process_name?: string;
  process_path?: string;
  sha256?: string;
  url_prefix?: string;
  access_key?: string;
  host_id?: string;
  expires_at?: number;
}) {
  const res = await apiFetch('/protection/url-allowlist', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error añadiendo a lista blanca (${res.status})`);
  }
  return res.json();
}

export async function addScopedAllowlistEntry(payload: {
  entry_type: 'ip' | 'rule' | 'file_hash' | 'path' | 'process_name' | 'domain' | 'url';
  value: string;
  description?: string;
  host_id?: string;
  rule_id?: string;
  process_name?: string;
  process_path?: string;
  parent_name?: string;
  parent_path?: string;
  remote_port?: number;
  sha256?: string;
  command_prefix?: string;
  user?: string;
  expires_at?: number;
}) {
  const res = await apiFetch('/allowlist', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error añadiendo excepción (${res.status})`);
  }
  return res.json();
}

export async function removeURLAllowlistEntry(id: string) {
  const res = await apiFetch(`/protection/url-allowlist/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if (!res.ok) throw new Error(`Error eliminando de lista blanca (${res.status})`);
  return res.json();
}

export async function inspectEmail(rawEML: string, hostId?: string) {
  const res = await apiFetch('/email/inspect', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ raw_eml: rawEML, host_id: hostId || '' }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error inspeccionando correo (${res.status})`);
  }
  return res.json();
}

export async function fetchEmailQuarantine() {
  const res = await apiFetch('/email/quarantine');
  if (!res.ok) throw new Error(`Error cargando correos en cuarentena (${res.status})`);
  return res.json();
}

export async function deleteEmailQuarantine(id: string) {
  const res = await apiFetch(`/email/quarantine/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if (!res.ok) throw new Error(`Error eliminando correo (${res.status})`);
  return res.json();
}

export async function fetchThreatIntelSettings(): Promise<ThreatIntelSettings> {
  const res = await apiFetch('/settings/threat-intel');
  if (!res.ok) throw new Error(`Error cargando configuración de API Keys (${res.status})`);
  return res.json();
}

export async function updateThreatIntelSettings(payload: ThreatIntelSettingsUpdate): Promise<ThreatIntelSettings> {
  const res = await apiFetch('/settings/threat-intel', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error guardando configuración (${res.status})`);
  }
  return res.json();
}

export async function fetchVPatchStatus() {
  const res = await apiFetch('/vpatch/status');
  if (!res.ok) throw new Error(`Error cargando estado Escudo CVE (${res.status})`);
  return res.json();
}

export async function fetchVPatchRules() {
  const res = await apiFetch('/vpatch/rules');
  if (!res.ok) throw new Error(`Error cargando reglas Escudo CVE (${res.status})`);
  return res.json();
}

export async function createVPatchRule(rule: Record<string, unknown>) {
  const res = await apiFetch('/vpatch/rules', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(rule),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error creando escudo (${res.status})`);
  }
  return res.json();
}

export async function updateVPatchRule(id: string, rule: Record<string, unknown>) {
  const res = await apiFetch(`/vpatch/rules/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(rule),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error actualizando escudo (${res.status})`);
  }
  return res.json();
}

export async function deleteVPatchRule(id: string) {
  const res = await apiFetch(`/vpatch/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error eliminando escudo (${res.status})`);
  }
  return res.json();
}

export async function syncVPatchRules(hostId?: string) {
  const suffix = hostId ? `?host_id=${encodeURIComponent(hostId)}` : '';
  const res = await apiFetch(`/vpatch/sync${suffix}`, { method: 'POST' });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error sincronizando escudos (${res.status})`);
  }
  return res.json();
}

export async function testVPatchPayload(payload: {
  rule_id?: string;
  client_ip?: string;
  method?: string;
  uri?: string;
  query?: string;
  headers?: Record<string, string>;
  body?: string;
}) {
  const res = await apiFetch('/vpatch/test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error probando payload (${res.status})`);
  }
  return res.json();
}

export async function fetchVPatchEvents(limit = 100) {
  const res = await apiFetch(`/vpatch/events?limit=${limit}`);
  if (!res.ok) throw new Error(`Error cargando eventos Escudo CVE (${res.status})`);
  return res.json();
}

export async function fetchVPatchExposure() {
  const res = await apiFetch('/vpatch/exposure');
  if (!res.ok) throw new Error(`Error cargando exposición CVE (${res.status})`);
  return res.json();
}

export async function refreshKEVFeed() {
  const res = await apiFetch('/vpatch/kev/refresh', { method: 'POST' });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error actualizando CISA KEV (${res.status})`);
  }
  return res.json();
}

export async function fetchKEVCatalog(params?: {
  q?: string;
  ransomware?: boolean;
  limit?: number;
  offset?: number;
}) {
  const qs = new URLSearchParams();
  if (params?.q) qs.set('q', params.q);
  if (params?.ransomware) qs.set('ransomware', 'true');
  if (params?.limit) qs.set('limit', String(params.limit));
  if (typeof params?.offset === 'number') qs.set('offset', String(params.offset));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  const res = await apiFetch(`/vpatch/kev${suffix}`);
  if (!res.ok) {
    throw new Error(`Error cargando catálogo CISA KEV (${res.status})`);
  }
  return res.json();
}

export async function autoShieldHostCVEs(
  hostId: string,
  payload?: {
    packages?: string[];
    mode?: 'enforce' | 'detect';
    include_network_shield?: boolean;
    vulnerabilities?: Array<{ package: string; version: string; ecosystem: string; vuln_ids: string[] }>;
  }
) {
  const res = await apiFetch(`/vpatch/auto-shield/${encodeURIComponent(hostId)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload || { mode: 'enforce' }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error generando escudos CVE (${res.status})`);
  }
  return res.json();
}

export async function fetchEndpointPasswordStatus() {
  const res = await apiFetch('/settings/endpoint-password');
  if (!res.ok) throw new Error(`Error cargando contraseña de escritorio (${res.status})`);
  return res.json();
}

export async function updateEndpointPassword(payload: { password: string; max_pause_minutes: number }) {
  const res = await apiFetch('/settings/endpoint-password', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error guardando contraseña (${res.status})`);
  }
  return res.json();
}

export async function clearEndpointPassword() {
  const res = await apiFetch('/settings/endpoint-password', { method: 'DELETE' });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Error eliminando contraseña (${res.status})`);
  }
  return res.json();
}

// ============================================
// AUTENTICACIÓN, ASISTENTE INICIAL Y USUARIOS
// ============================================

export async function fetchSetupStatus(): Promise<SetupStatus> {
  const res = await fetch(`${API_URL}/setup/status`, { cache: 'no-store' });
  if (!res.ok) {
    throw new Error(`Error verificando estado inicial (${res.status})`);
  }
  return res.json();
}

export async function completeInitialSetup(payload: SetupCompletePayload): Promise<AuthSession> {
  const res = await fetch(`${API_URL}/setup/complete`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Error completando la configuración inicial (${res.status})`);
  }
  if (data.token) {
    setAuthToken(data.token);
  }
  return data as AuthSession;
}

export async function loginWithPassword(username: string, password: string): Promise<AuthSession> {
  const res = await fetch(`${API_URL}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Error iniciando sesión (${res.status})`);
  }
  if (data.token) {
    setAuthToken(data.token);
  }
  return data as AuthSession;
}

export async function fetchCurrentUser(): Promise<{
  user: UserAccount;
  role: string;
  auth_method: string;
  organization_name: string;
}> {
  const res = await apiFetch('/auth/me');
  if (!res.ok) {
    throw new Error(`Sesión no válida (${res.status})`);
  }
  return res.json();
}

export async function logoutSession(): Promise<void> {
  try {
    await apiFetch('/auth/logout', { method: 'POST' });
  } catch {
    // ignore network errors during logout
  } finally {
    clearAuthToken();
  }
}

export async function changeOwnPassword(
  currentPassword: string,
  newPassword: string
): Promise<AuthSession> {
  const res = await apiFetch('/auth/password', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Error cambiando la contraseña (${res.status})`);
  }
  if (data.token) {
    setAuthToken(data.token);
  }
  return data as AuthSession;
}

export async function fetchUsers(): Promise<{ users: UserAccount[]; count: number }> {
  const res = await apiFetch('/users');
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Error cargando usuarios (${res.status})`);
  }
  return data;
}

export async function createUser(payload: CreateUserPayload): Promise<{ user: UserAccount }> {
  const res = await apiFetch('/users', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Error creando usuario (${res.status})`);
  }
  return data;
}

export async function updateUser(id: string, payload: UpdateUserPayload): Promise<{ user: UserAccount }> {
  const res = await apiFetch(`/users/${encodeURIComponent(id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Error actualizando usuario (${res.status})`);
  }
  return data;
}

export async function resetUserPassword(id: string, password: string): Promise<{ message: string }> {
  const res = await apiFetch(`/users/${encodeURIComponent(id)}/password`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Error restableciendo contraseña (${res.status})`);
  }
  return data;
}

export async function deleteUser(id: string): Promise<{ message: string }> {
  const res = await apiFetch(`/users/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Error eliminando usuario (${res.status})`);
  }
  return data;
}

// ============================================
// INTEGRACIÓN BIDIRECCIONAL WAZUH (4.x & 5.x)
// ============================================

export async function fetchWazuhStatus(): Promise<WazuhStatus> {
  const res = await apiFetch('/wazuh/status');
  if (!res.ok) throw new Error(`Error cargando estado de Wazuh (${res.status})`);
  return res.json();
}

export async function fetchWazuhConfig(): Promise<WazuhConfigView> {
  const res = await apiFetch('/wazuh/config');
  if (!res.ok) throw new Error(`Error cargando configuración de Wazuh (${res.status})`);
  return res.json();
}

export async function updateWazuhConfig(payload: WazuhConfigUpdate): Promise<WazuhConfigView> {
  const res = await apiFetch('/wazuh/config', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error guardando configuración de Wazuh (${res.status})`);
  return data;
}

export async function testWazuhConnection(): Promise<WazuhConnectivityReport> {
  const res = await apiFetch('/wazuh/test-connection', { method: 'POST' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error probando conectividad (${res.status})`);
  return data;
}

export async function validateWazuhCredentials(): Promise<{
  valid: boolean;
  generation: string;
  manager: WazuhConnectivityReport['manager'];
  indexer: WazuhConnectivityReport['indexer'];
  checked_at: string;
}> {
  const res = await apiFetch('/wazuh/validate-credentials', { method: 'POST' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error validando credenciales (${res.status})`);
  return data;
}

export async function syncWazuhNow(): Promise<{ agents_synced: number; vulns_synced: number; status: string; error?: string }> {
  const res = await apiFetch('/wazuh/sync', { method: 'POST' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error sincronizando Wazuh (${res.status})`);
  return data;
}

export async function rotateWazuhToken(kind: 'ingest_token' | 'hmac'): Promise<{
  kind: string;
  secret: string;
  note: string;
  config: WazuhConfigView;
}> {
  const res = await apiFetch('/wazuh/tokens/rotate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ kind }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error rotando credencial (${res.status})`);
  return data;
}

export async function revokeWazuhToken(kind: 'ingest_token' | 'hmac' | 'all'): Promise<{
  revoked: string;
  config: WazuhConfigView;
}> {
  const res = await apiFetch('/wazuh/tokens/revoke', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ kind }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error revocando credencial (${res.status})`);
  return data;
}

export async function fetchWazuhAgents(): Promise<{ agents: WazuhAgentMapping[]; count: number }> {
  const res = await apiFetch('/wazuh/agents');
  if (!res.ok) throw new Error(`Error cargando agentes Wazuh (${res.status})`);
  return res.json();
}

export async function saveWazuhMapping(wazuh_agent_id: string, alcazaba_host_id: string): Promise<void> {
  const res = await apiFetch('/wazuh/mappings', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ wazuh_agent_id, alcazaba_host_id }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error guardando mapeo (${res.status})`);
}

export async function deleteWazuhMapping(agentId: string): Promise<void> {
  const res = await apiFetch(`/wazuh/mappings/${encodeURIComponent(agentId)}`, { method: 'DELETE' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error eliminando mapeo (${res.status})`);
}

export async function fetchWazuhIncidents(): Promise<{ incidents: WazuhCorrelatedIncident[]; count: number }> {
  const res = await apiFetch('/wazuh/incidents');
  if (!res.ok) throw new Error(`Error cargando incidentes correlacionados (${res.status})`);
  return res.json();
}

export async function executeWazuhCoordinatedAction(payload: {
  host_id: string;
  wazuh_agent_id?: string;
  incident_id?: string;
  target_platform: 'alcazaba' | 'wazuh' | 'both';
  action: string;
  target_id: string;
  target_type: string;
  wazuh_command?: string;
  reason: string;
  confirmed: boolean;
}): Promise<WazuhActionAudit> {
  const res = await apiFetch('/wazuh/actions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || data.message || `Error ejecutando acción (${res.status})`);
  return data;
}

export async function fetchWazuhActionAudit(): Promise<{ records: WazuhActionAudit[]; count: number }> {
  const res = await apiFetch('/wazuh/actions/audit');
  if (!res.ok) throw new Error(`Error cargando auditoría (${res.status})`);
  return res.json();
}

// ============================================
// CENTRO DE SIMULACROS INTERACTIVOS (DRILLS)
// ============================================

export async function fetchDrillCatalog(): Promise<{
  scenarios: DrillScenario[];
  categories: DrillCategorySummary[];
  total: number;
}> {
  const res = await apiFetch('/drills/catalog');
  if (!res.ok) throw new Error(`Error cargando catálogo de simulacros (${res.status})`);
  return res.json();
}

export async function fetchDrillSessions(): Promise<{ sessions: DrillSession[]; count: number }> {
  const res = await apiFetch('/drills/sessions');
  if (!res.ok) throw new Error(`Error cargando sesiones de simulacros (${res.status})`);
  return res.json();
}

export async function fetchDrillSession(id: string): Promise<DrillSession> {
  const res = await apiFetch(`/drills/sessions/${encodeURIComponent(id)}`);
  if (!res.ok) throw new Error(`Error cargando sesión de simulacro (${res.status})`);
  return res.json();
}

export async function startDrillSession(payload: {
  scenario_id: string;
  mode: 'realtime' | 'step';
  speed?: 'slow' | 'normal' | 'fast';
  host_id?: string;
  target_type?: 'sim' | 'agent';
  containment_mode?: 'observe_only' | 'sandbox_containment';
  confirmed?: boolean;
}): Promise<DrillSession> {
  const res = await apiFetch('/drills/sessions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error iniciando simulacro (${res.status})`);
  return data as DrillSession;
}

export async function stepDrillSession(id: string): Promise<DrillSession> {
  const res = await apiFetch(`/drills/sessions/${encodeURIComponent(id)}/step`, { method: 'POST' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error avanzando simulacro (${res.status})`);
  return data as DrillSession;
}

export async function pauseDrillSession(id: string): Promise<DrillSession> {
  const res = await apiFetch(`/drills/sessions/${encodeURIComponent(id)}/pause`, { method: 'POST' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error pausando simulacro (${res.status})`);
  return data as DrillSession;
}

export async function resumeDrillSession(id: string): Promise<DrillSession> {
  const res = await apiFetch(`/drills/sessions/${encodeURIComponent(id)}/resume`, { method: 'POST' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error reanudando simulacro (${res.status})`);
  return data as DrillSession;
}

export async function stopDrillSession(id: string): Promise<DrillSession> {
  const res = await apiFetch(`/drills/sessions/${encodeURIComponent(id)}/stop`, { method: 'POST' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error deteniendo simulacro (${res.status})`);
  return data as DrillSession;
}

export async function respondDrillSession(
  id: string,
  payload: { action_type: string; target?: string }
): Promise<{ session: DrillSession; action: DrillResponseActionRecord }> {
  const res = await apiFetch(`/drills/sessions/${encodeURIComponent(id)}/respond`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error ejecutando respuesta (${res.status})`);
  return data;
}

export async function runDrillBatch(scenario = 'all'): Promise<DrillBatchResponse> {
  const res = await apiFetch('/predictive/drill/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scenario }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error ejecutando batería de simulacros (${res.status})`);
  return data as DrillBatchResponse;
}

export async function cleanupDrillSandbox(id: string): Promise<{ message: string }> {
  const res = await apiFetch(`/drills/sessions/${encodeURIComponent(id)}/cleanup-sandbox`, { method: 'POST' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error limpiando sandbox (${res.status})`);
  return data;
}

export async function cleanupDrillData(): Promise<{
  message: string;
  events_cleared: number;
  alerts_cleared: number;
  sessions_removed: number;
}> {
  const res = await apiFetch('/drills/cleanup', { method: 'DELETE' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error limpiando datos SIM-* (${res.status})`);
  return data;
}
