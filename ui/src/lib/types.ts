// ============================================
// TIPOS DE DATOS
// ============================================

export interface DashboardStats {
  agentsConnected: number;
  eventsProcessed: number;
  alertsGenerated: number;
  criticalAlerts: number;
  highAlerts: number;
  mediumAlerts: number;
  lowAlerts: number;
  detectionEngines?: {
    enabled: boolean;
    engines: number;
  };
  tlsEnabled?: boolean;
}

export interface Agent {
  hostId: string;
  hostname: string;
  os: string;
  arch: string;
  version: string;
  ip: string;
  status: string;
  lastHeartbeat: number;
  registeredAt: number;
  streamConnected?: boolean;
  metadata?: Record<string, string>;
}

export interface Alert {
  id: string;
  ruleId: string;
  ruleTitle: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  description: string;
  hostId: string;
  timestamp: number;
  eventData: Record<string, unknown>;
  category?: string;
  tags?: string[];
  score?: number;
  status?: 'new' | 'mitigated' | 'resolved' | 'dismissed' | string;
  resolution?: string;
  detectionType?: string;
  detectionRule?: string;
  detectionMethod?: string;
  mitreTechniques?: string[];
  indicators?: string[];
  scoreBreakdown?: ScoreBreakdown;
  recommendedActions?: RecommendedAction[];
  event?: SecurityEvent;
}

export interface ScoreBreakdown {
  baseScore: number;
  severityWeight: number;
  behaviorWeight: number;
  reputationWeight: number;
  finalScore: number;
  factors: ScoreFactor[];
}

export interface ScoreFactor {
  name: string;
  weight: number;
  description: string;
}

export interface RecommendedAction {
  type: string;
  label: string;
  description: string;
  priority: 'immediate' | 'recommended' | 'optional';
}

export interface SecurityEvent {
  id: string;
  type: 'process' | 'network' | 'file' | 'registry' | 'resource';
  timestamp: number;
  hostId: string;
  process?: ProcessEventData;
  network?: NetworkEventData;
  file?: FileEventData;
  registry?: RegistryEventData;
  resource?: ResourceEventData;
}

export interface ProcessEventData {
  pid: number;
  ppid?: number;
  name: string;
  path: string;
  commandLine: string;
  parentName: string;
  parentPid: number;
  user: string;
  hash: string;
  company?: string;
  description?: string;
  version?: string;
  signature?: string;
  memoryUsage?: number;
  workingSet?: number;
  threadCount?: number;
  handleCount?: number;
  isSystemProcess?: boolean;
  integrityLevel?: string;
  signed?: boolean;
  suspicious?: boolean;
  masquerading?: boolean;
  children?: ProcessEventData[];
}

export interface NetworkEventData {
  protocol: string;
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  state: string;
  processName: string;
  pid: number;
  processPath?: string;
  bytesSent?: number;
  bytesReceived?: number;
  remoteHostname?: string;
  remoteCountry?: string;
  remoteASN?: string;
  isTorExit?: boolean;
  isKnownMalicious?: boolean;
  tcpFlags?: string;
  lastActivity?: string;
  domain?: string;
  suspiciousPort?: boolean;
  externalIp?: boolean;
}

export interface FileEventData {
  path: string;
  action: 'create' | 'modify' | 'delete' | 'read' | 'write';
  size: number;
  hash: string;
  md5: string;
  sha1: string;
  sha256: string;
  permissions: string;
  owner: string;
  isExecutable: boolean;
  isSigned: boolean;
  quarantine?: boolean;
}

export interface RegistryEventData {
  key: string;
  valueName: string;
  valueData: string;
  valueType: string;
  action: 'set' | 'delete' | 'modify';
  previousValue?: string;
  autorun?: boolean;
}

export interface ResourceEventData {
  pid: number;
  processName: string;
  cpuPercent: number;
  memoryBytes: number;
  threadCount: number;
  handleCount: number;
  cpuHistory?: number[];
  memoryHistory?: number[];
}

export interface QuarantineRecord {
  id: string;
  filePath: string;
  fileHash: string;
  originalName: string;
  quarantinePath: string;
  timestamp: number;
  reason: string;
  hostId: string;
  severity: string;
  restored: boolean;
}

export interface AllowlistEntry {
  id: string;
  entryType: 'file_hash' | 'path' | 'process' | 'domain' | 'ip';
  value: string;
  reason: string;
  addedAt: number;
  addedBy: string;
  enabled: boolean;
}

export type ActionBackendStatus =
  | 'completed'
  | 'sent'
  | 'dry_run'
  | 'pending_approval'
  | 'no_agent'
  | 'disabled'
  | 'failed'
  | 'error';

export interface ActionResult {
  status: ActionBackendStatus;
  message: string;
  actionId?: string;
  hostId?: string;
}

export interface PendingActionRequest {
  alertId: string;
  actionType: 'terminate' | 'quarantine' | 'block' | 'allow';
  targetId: string;
  targetType: 'process' | 'file' | 'network';
  hostId?: string;
  processName?: string;
  ruleTitle?: string;
  allowQuarantineImage?: boolean;
  /** Unix seconds. When the target was observed, for a request that is not about an alert. */
  notAfter?: number;
}

export interface Notification {
  id: number;
  message: string;
  type: 'success' | 'error' | 'warning' | 'info';
  timestamp: number;
}
