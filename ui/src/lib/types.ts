// ============================================
// TIPOS DE DATOS
// ============================================

export interface DashboardStats {
  agentsConnected: number;
  serverVersion?: string;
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

export interface IntegrationStatus {
  id: string;
  name: string;
  category: string;
  tier: 'free' | 'paid' | 'api_key' | 'service' | 'local' | string;
  enabled: boolean;
  configured: boolean;
  description: string;
  items?: number;
}

export type PreventionMode = 'detect_only' | 'smart_quarantine' | 'strict_containment';

export interface SystemStatus {
  serverVersion: string;
  uptimeSeconds: number;
  tlsEnabled: boolean;
  preventionMode?: PreventionMode;
  preventionStats?: {
    autoQuarantined: number;
    autoTerminated: number;
    autoSuspended?: number;
    autoBlockedUrls?: number;
    autoBlockedEmails?: number;
  };
  databases: {
    clickhouse: string;
    postgres: string;
  };
  signatures: {
    sigmaTotal: number;
    sigmaBuiltin: number;
    sigmaLocal: number;
    yaraWindowsCount: number;
    yaraWindowsSha256: string;
    yaraLinuxCount: number;
    yaraLinuxSha256: string;
    yaraSigned: boolean;
    knownGoodHashes: number;
    threatfoxIocs: number;
    maliciousUrls?: number;
    maliciousDomains?: number;
    blockedEmails?: number;
  };
  integrations: IntegrationStatus[];
}

export interface Agent {
  hostId: string;
  hostname: string;
  os: string;
  arch: string;
  version: string;
  serverVersion?: string;
  latestSha256?: string;
  binarySha256?: string;
  updateAvailable?: boolean;
  ip: string;
  status: string;
  lastHeartbeat: number;
  registeredAt: number;
  streamConnected?: boolean;
  isolated?: boolean;
  signaturesCount?: number;
  signaturesSha256?: string;
  signaturesUpdatedAt?: string;
  signaturesStatus?: string;
  updateStatus?: string;
  updateError?: string;
  uptime?: string;
  eventsSent?: string;
  quarantineCount?: number;
  detectionsCount?: number;
  cpuPercent?: number;
  memPercent?: number;
  memUsedMb?: number;
  memTotalMb?: number;
  diskPercent?: number;
  diskUsedGb?: number;
  diskTotalGb?: number;
  diskIoPercent?: number;
  diskReadMbps?: number;
  diskWriteMbps?: number;
  osUptimeSec?: number;
  procCount?: number;
  osVersion?: string;
  cpuCores?: number;
  groups?: HostGroup[];
  metadata?: Record<string, string>;
}

export interface HostGroup {
  id: string;
  name: string;
  description?: string;
  color?: string;
  host_ids: string[];
  tags?: string[];
  created_at?: number;
  updated_at?: number;
}

export interface SoftwarePackage {
  id: string;
  name: string;
  version?: string;
  os: string;
  provider: string;
  package_id?: string;
  file_name?: string;
  download_path?: string;
  sha256?: string;
  size_bytes?: number;
  silent_args?: string;
  description?: string;
  created_at: number;
}

export interface InstalledApp {
  name: string;
  version: string;
  ecosystem: string;
  source?: string;
  publisher?: string;
  install_date?: string;
  install_location?: string;
  uninstall_string?: string;
  quiet_uninstall_string?: string;
  product_code?: string;
  size_kb?: number;
  scope?: string;
  package_id?: string;
}

export interface FleetAppHostEntry {
  host_id: string;
  hostname: string;
  os: string;
  version: string;
  source?: string;
  publisher?: string;
  package_id?: string;
  product_code?: string;
  uninstall_string?: string;
  quiet_uninstall_string?: string;
}

export interface AggregatedApp {
  name: string;
  ecosystem: string;
  publisher?: string;
  host_count: number;
  versions: string[];
  hosts: FleetAppHostEntry[];
}

export interface SoftwarePolicy {
  id: string;
  name: string;
  description?: string;
  enabled: boolean;
  type: 'prohibited' | 'min_version';
  match_pattern: string;
  min_version?: string;
  severity: 'low' | 'medium' | 'high' | 'critical' | string;
  group_ids?: string[];
  preferred_package_id?: string;
  created_at?: number;
  updated_at?: number;
}

export interface PolicyViolation {
  policy_id: string;
  policy_name: string;
  policy_type: 'prohibited' | 'min_version' | string;
  severity: string;
  min_version?: string;
  preferred_package_id?: string;
  host_id: string;
  hostname: string;
  os: string;
  package: InstalledApp;
  detected_at: number;
}

export interface JobTarget {
  host_id: string;
  action_id?: string;
  status: 'queued' | 'dispatched' | 'completed' | 'failed';
  message?: string;
  output?: string;
  updated_at: number;
  finished_at?: number;
}

export interface DeploymentJob {
  id: string;
  operation: 'install' | 'update' | 'uninstall' | string;
  package_id?: string;
  package_name: string;
  provider: string;
  version?: string;
  download_url?: string;
  sha256?: string;
  file_name?: string;
  silent_args?: string;
  group_ids?: string[];
  host_ids: string[];
  status: 'pending' | 'running' | 'completed' | 'partial' | 'failed' | string;
  targets: Record<string, JobTarget>;
  created_at: number;
  updated_at: number;
  created_by?: string;
}

export interface DiskUsage {
  mount: string;
  fs_type?: string;
  total_gb: number;
  used_gb: number;
  free_gb: number;
  used_percent: number;
}

export interface NetIOStat {
  interface: string;
  bytes_sent: number;
  bytes_recv: number;
}

export interface ProcessResource {
  pid: number;
  name: string;
  user?: string;
  cpu_percent: number;
  memory_mb: number;
  mem_percent: number;
  threads?: number;
}

export interface SystemResources {
  host_id: string;
  os: string;
  arch: string;
  os_version: string;
  cpu_model: string;
  cpu_cores: number;
  cpu_percent: number;
  load_avg?: number[];
  mem_total_mb: number;
  mem_used_mb: number;
  mem_percent: number;
  swap_total_mb: number;
  swap_used_mb: number;
  disks: DiskUsage[];
  disk_io_percent?: number;
  disk_read_mbps?: number;
  disk_write_mbps?: number;
  net_io?: NetIOStat[];
  top_processes: ProcessResource[];
  process_count: number;
  os_uptime_sec: number;
  collected_at: number;
}

export interface ResourceSample {
  timestamp: number;
  cpu_percent: number;
  mem_percent: number;
  mem_used_mb: number;
  mem_total_mb: number;
  disk_percent: number;
  disk_used_gb: number;
  disk_total_gb: number;
  disk_io_percent?: number;
  disk_read_mbps?: number;
  disk_write_mbps?: number;
  os_uptime_sec: number;
  proc_count: number;
}

export interface ServiceInfo {
  name: string;
  display_name: string;
  status: 'running' | 'stopped' | 'paused' | 'pending' | string;
  start_type: string;
  description?: string;
  pid?: number;
}

export interface OSUpdateInfo {
  id: string;
  title: string;
  current_version?: string;
  available_version?: string;
  category?: string;
  severity?: string;
  reboot_required?: boolean;
}

export interface OSUpdatesReport {
  host_id: string;
  os: string;
  manager: string;
  updates: OSUpdateInfo[];
  count: number;
  reboot_required: boolean;
  checked_at: number;
  error?: string;
}

export interface PostureCheck {
  id: string;
  title: string;
  category: string;
  status: 'pass' | 'fail' | 'warn' | string;
  current: string;
  expected: string;
  remediation?: string;
}

export interface PostureReport {
  host_id: string;
  os: string;
  score: number;
  passed: number;
  failed: number;
  warned: number;
  checks: PostureCheck[];
  scanned_at: number;
}

export interface LiveQueryResult {
  engine: string;
  columns: string[];
  rows: Record<string, unknown>[];
  row_count: number;
  duration_ms: number;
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
  source?: string;
  engine?: string;
  iocType?: string;
  iocValue?: string;
  mitreTechniques?: string[];
  indicators?: string[];
  scoreBreakdown?: ScoreBreakdown;
  recommendedActions?: RecommendedAction[];
  event?: SecurityEvent;
  enrichment?: AlertEnrichment;
}

export interface AlertEnrichment {
  alert_id: string;
  rule_id?: string;
  remote_ip?: string;
  remote_port?: number;
  original_score?: number;
  adjusted_score?: number;
  verdict_hint?: 'likely_fp' | 'needs_review' | 'likely_tp' | string;
  factors?: Array<{ name: string; delta: number; detail: string }>;
  ip_reputation?: {
    ip: string;
    score: number;
    verdict: string;
    country?: string;
    asn?: string;
    asn_name?: string;
    scanner?: boolean;
    common_service?: boolean;
    known_clean?: boolean;
    sources?: string[];
  };
  rdap?: {
    ip: string;
    network_name?: string;
    organization?: string;
    country?: string;
    cidr?: string;
    reverse_dns?: string[];
    error?: string;
  };
  process_context?: {
    pid: number;
    name?: string;
    path?: string;
    command_line?: string;
    parent_pid?: number;
    parent_name?: string;
    parent_path?: string;
    user?: string;
  };
  process_inspect?: {
    pid: number;
    alive: boolean;
    name?: string;
    exe?: string;
    deleted_exe?: boolean;
    command_line?: string;
    cwd?: string;
    user?: string;
    parent_pid?: number;
    stdio_socket?: boolean;
    stdin_socket?: boolean;
    stdout_socket?: boolean;
    stderr_socket?: boolean;
    sha256?: string;
    parent_chain?: Array<{ pid: number; name: string; exe?: string; command_line?: string }>;
    fd_targets?: Record<string, string>;
  };
  updated_at?: string;
}

export interface ThreatIntelSettings {
  abuseipdb_enabled: boolean;
  abuseipdb_key_set: boolean;
  abuseipdb_key_mask?: string;
  greynoise_enabled: boolean;
  greynoise_key_set: boolean;
  greynoise_key_mask?: string;
  alienvault_enabled: boolean;
  alienvault_key_set: boolean;
  alienvault_key_mask?: string;
  virustotal_key_set: boolean;
  virustotal_key_mask?: string;
  abusech_key_set: boolean;
  abusech_key_mask?: string;
  rdap_enabled: boolean;
  rdns_enabled: boolean;
  auto_inspect_enabled: boolean;
  storage_mode: 'postgres' | 'memory' | string;
  enabled_sources: string[];
}

export interface ThreatIntelSettingsUpdate {
  abuseipdb_api_key?: string;
  abuseipdb_clear?: boolean;
  abuseipdb_enabled?: boolean;
  greynoise_api_key?: string;
  greynoise_clear?: boolean;
  greynoise_enabled?: boolean;
  alienvault_enabled?: boolean;
  alienvault_api_key?: string;
  alienvault_clear?: boolean;
  virustotal_api_key?: string;
  virustotal_clear?: boolean;
  abusech_auth_key?: string;
  abusech_clear?: boolean;
  rdap_enabled?: boolean;
  rdns_enabled?: boolean;
  auto_inspect_enabled?: boolean;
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
  entryType: 'file_hash' | 'path' | 'process' | 'process_name' | 'domain' | 'url' | 'ip' | 'rule';
  value: string;
  reason: string;
  addedAt: number;
  addedBy: string;
  enabled: boolean;
  hostId?: string;
  ruleId?: string;
  processName?: string;
  processPath?: string;
  parentName?: string;
  parentPath?: string;
  remotePort?: number;
  sha256?: string;
  commandPrefix?: string;
  user?: string;
  urlPrefix?: string;
  accessKey?: string;
  expiresAt?: number;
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
  actionType: 'terminate' | 'suspend' | 'resume' | 'quarantine' | 'block' | 'block_domain' | 'allow' | 'isolate' | 'unisolate';
  targetId: string;
  targetType: 'process' | 'file' | 'network' | 'host';
  hostId?: string;
  processName?: string;
  ruleTitle?: string;
  allowQuarantineImage?: boolean;
  /** Unix seconds. When the target was observed, for a request that is not about an alert. */
  notAfter?: number;
}

export interface MaintenanceWindow {
  id: string;
  host_id: string;
  name: string;
  process_path: string;
  expected_sha256?: string;
  expected_signer?: string;
  user_account?: string;
  allowed_paths?: string[];
  max_cpu_percent?: number;
  max_disk_mbps?: number;
  starts_at: number;
  ends_at: number;
  cron_expr?: string;
  duration_minutes?: number;
  created_by: string;
  enabled: boolean;
  created_at: number;
  revoked_at?: number;
}

export interface HourlyBaselineBucket {
  host_id: string;
  is_weekend: boolean;
  hour_of_day: number;
  metric_name: string;
  sample_count: number;
  ewma_mean: number;
  ewma_variance: number;
  p95_estimate: number;
  updated_at: number;
}

export interface LineageEntry {
  parent_image: string;
  child_image: string;
  seen_count: number;
  first_seen: number;
  last_seen: number;
}

export interface HostUEBAProfile {
  host_id: string;
  learning: boolean;
  total_buckets: number;
  ready_buckets: number;
  buckets: HourlyBaselineBucket[];
  top_lineages: LineageEntry[];
  known_binaries: number;
  process_samples: number;
}

export interface Notification {
  id: number;
  message: string;
  type: 'success' | 'error' | 'warning' | 'info';
  timestamp: number;
}

export interface URLFeedStatus {
  enabled: boolean;
  total_urls: number;
  total_domains: number;
  total_ips?: number;
  custom_count: number;
  source_counts?: Record<string, number>;
  source_errors?: Record<string, string>;
  last_refresh?: string;
}

export interface URLBlockEntry {
  id: string;
  url?: string;
  domain?: string;
  source: string;
  category: string;
  reason?: string;
  added_by?: string;
  added_at?: string;
}

export interface ActiveURLBlockEntry {
  target: string;
  target_type: 'domain' | 'url';
  host_id: string;
  source: string;
  reason?: string;
  blocked_at?: string;
  custom_id?: string;
}

export interface URLAllowlistEntry {
  entry_id: string;
  entry_type: 'domain' | 'url';
  value: string;
  description?: string;
  reason?: string;
  added_by?: string;
  added_at?: string;
  enabled: boolean;
  /** Condiciones opcionales de ámbito (falso positivo acotado) */
  process_name?: string;
  process_path?: string;
  sha256?: string;
  url_prefix?: string;
  access_key?: string;
  host_id?: string;
  expires_at?: string | number | null;
}

/** Ámbito elegible al marcar un falso positivo desde una alerta */
export interface URLAllowlistScope {
  processName?: boolean;
  urlPrefix?: boolean;
  accessKey?: boolean;
  hostId?: boolean;
  expiresAtHours?: number; // 0 = nunca
}

export interface URLScoreFactor {
  factor: string;
  points: number;
  detail: string;
}

export interface OnlineURLResult {
  source: string;
  malicious: boolean;
  category?: string;
  threat_type?: string;
  detections?: number;
  total?: number;
  detail?: string;
  screenshot?: string;
  asn_name?: string;
  country?: string;
  server_ip?: string;
  error?: string;
}

export interface TyposquattingFinding {
  matched_brand: string;
  domain_label: string;
  distance: number;
  homoglyph_normalized: string;
  reason: string;
}

export interface URLEvaluationResult {
  url: string;
  domain: string;
  url_hash?: string;
  verdict: 'allow' | 'suspicious' | 'block' | string;
  risk_level?: 'low' | 'suspicious' | 'high' | 'critical' | string;
  malicious: boolean;
  score: number;
  confidence?: number;
  sources: string[];
  category?: string;
  reasons: string[];
  score_breakdown?: URLScoreFactor[];
  typosquatting?: TyposquattingFinding;
  process_context?: string;
  online_results?: OnlineURLResult[];
  privacy_skipped_online?: boolean;
  privacy_reason?: string;
  cached?: boolean;
  alert_id?: string;
  blocked_on_host?: boolean;
}

export interface EmailAttachmentFinding {
  filename: string;
  content_type?: string;
  size: number;
  sha256: string;
  sha1?: string;
  md5?: string;
  entropy: number;
  magic_hex: string;
  detected_type: string;
  expected_type: string;
  header_mismatch: boolean;
  dangerous_mismatch: boolean;
  double_extension: boolean;
  rtl_override: boolean;
  has_macros: boolean;
  has_suspicious_pdf: boolean;
  encrypted_archive: boolean;
  html_smuggling: boolean;
  inner_dangerous_files?: string[];
  inner_hashes?: string[];
  risk_score: number;
  reasons?: string[];
}

export interface EmailAnalysisResult {
  message_id?: string;
  file_path?: string;
  from?: string;
  reply_to?: string;
  return_path?: string;
  to?: string;
  subject?: string;
  spf_status?: string;
  dkim_status?: string;
  dmarc_status?: string;
  spoofing_indicators?: string[];
  phishing_indicators?: string[];
  extracted_urls?: string[];
  malicious_urls?: Array<{ url: string; domain: string; source: string; category: string }>;
  attachments?: EmailAttachmentFinding[];
  risk_score: number;
  severity: string;
  verdict: 'allow' | 'suspicious' | 'block' | string;
  action_taken?: string;
  reasons?: string[];
  timestamp: number;
}

export interface EmailInspectionResult {
  verdict: string;
  blocked: boolean;
  alert_id?: string;
  analysis: EmailAnalysisResult;
}

export interface QuarantinedEmailRecord {
  id: string;
  host_id?: string;
  from: string;
  reply_to?: string;
  to?: string;
  subject: string;
  verdict: string;
  severity: string;
  risk_score: number;
  spf_status?: string;
  dkim_status?: string;
  dmarc_status?: string;
  reasons?: string[];
  malicious_urls?: Array<{ url: string; domain: string; source: string; category: string }>;
  attachments?: EmailAttachmentFinding[];
  alert_id?: string;
  blocked_at: number;
}

export interface SystemUpdateStatus {
  current_version: string;
  latest_version: string;
  update_available: boolean;
  release_url: string;
  release_notes: string;
  published_at: string;
  signatures_update_available: boolean;
  latest_rules_sha: string;
  latest_rules_message: string;
  latest_rules_date: string;
  latest_rules_url: string;
  applied_rules_sha: string;
  last_checked_at: string;
  last_signatures_reload_at: string;
  server_auto_update_configured: boolean;
  rules_auto_update_configured: boolean;
  updating: boolean;
  reloading_signatures: boolean;
  update_error: string;
  check_error: string;
  manual_command: string;
  repo: string;
  enabled: boolean;
}

export interface HTTPPatternRule {
  id: string;
  name: string;
  target: 'uri' | 'query' | 'header' | 'body' | 'any' | string;
  match_type: 'contains' | 'regex' | 'path_prefix' | string;
  pattern: string;
  header_name?: string;
  case_insensitive?: boolean;
}

export interface HTTPShieldConfig {
  listen_addr: string;
  upstream_addr: string;
  block_status_code?: number;
  rate_limit_per_min?: number;
  burst_size?: number;
  max_body_bytes?: number;
  protected_paths?: string[];
  allowed_cidrs?: string[];
  patterns?: HTTPPatternRule[];
}

export interface NetworkShieldConfig {
  port: number;
  protocol: 'tcp' | 'udp' | string;
  direction: 'in' | 'out' | string;
  action: 'restrict_to_cidrs' | 'block_all' | 'block_egress_ports' | string;
  allowed_cidrs?: string[];
  egress_ports?: number[];
  process_path?: string;
}

export interface RuntimeGuardConfig {
  parent_processes?: string[];
  forbidden_children?: string[];
  forbidden_egress_ports?: number[];
  forbidden_cmd_patterns?: string[];
  allowed_cmd_patterns?: string[];
  auto_contain?: boolean;
}

export interface VirtualPatchRule {
  id: string;
  name: string;
  cve_id?: string;
  shield_kind?: 'cve_specific' | 'compensating_guard' | string;
  severity: 'critical' | 'high' | 'medium' | 'low' | string;
  category: 'http_waf' | 'network_port' | 'runtime_guard' | 'ddos_shield' | string;
  description?: string;
  enabled: boolean;
  mode: 'detect' | 'enforce' | string;
  target_hosts?: string[];
  target_products?: string[];
  mitre_tags?: string[];
  built_in?: boolean;
  auto_block_attacker?: boolean;
  http_shield?: HTTPShieldConfig;
  network_shield?: NetworkShieldConfig;
  runtime_guard?: RuntimeGuardConfig;
  created_at?: number;
  updated_at?: number;
}

export interface VPatchEvent {
  id: string;
  host_id: string;
  rule_id: string;
  cve_id?: string;
  rule_name?: string;
  layer: string;
  action_taken: string;
  severity: string;
  client_ip?: string;
  method?: string;
  path?: string;
  pattern_id?: string;
  matched_snippet?: string;
  process_name?: string;
  pid?: number;
  timestamp: number;
}

export interface VPatchStatus {
  total_rules: number;
  active_rules: number;
  enforce_rules: number;
  detect_rules: number;
  total_events: number;
  blocked_events: number;
  kev_count: number;
  kev_last_refresh: number;
  connected_agents: number;
}

export interface VPatchExposureItem {
  host_id: string;
  hostname?: string;
  os?: string;
  package_name: string;
  package_version: string;
  cve_id?: string;
  source: string;
  ransomware_linked?: boolean;
  severity: string;
  status: 'shielded' | 'detect_only' | 'exposed' | string;
  recommended_rule_id?: string;
  shield_rule_name?: string;
  description?: string;
}

export interface VPatchExposureReport {
  total_findings: number;
  total_exposed: number;
  total_detect_only: number;
  total_shielded: number;
  kev_matches: number;
  coverage_percent: number;
  kev_count: number;
  kev_last_refresh: number;
  items: VPatchExposureItem[];
}

export interface KEVEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  knownRansomwareCampaignUse: string;
}

export interface KEVCatalogResponse {
  entries: KEVEntry[];
  total: number;
  count: number;
  last_refresh: number;
  offset: number;
  limit: number;
}

export interface VPatchTestMatch {
  rule_id: string;
  rule_name: string;
  cve_id?: string;
  mode: string;
  severity: string;
  pattern_id: string;
  pattern_name: string;
  snippet: string;
  reason: string;
}

export interface VPatchTestResult {
  matched: boolean;
  matches?: VPatchTestMatch[];
}

export interface PackageVulnerability {
  package: string;
  version: string;
  ecosystem: string;
  vuln_ids: string[];
}

export interface AutoShieldItemResult {
  package: string;
  version: string;
  cve_ids: string[];
  rule_id: string;
  rule_name: string;
  action: 'activated_builtin' | 'created_custom' | 'updated_custom' | 'already_shielded' | 'patch_required' | string;
  protection_type: 'waf_and_runtime' | 'network_and_runtime' | 'runtime_guard' | 'library_compensating_guard' | 'advisory_patch_required' | string;
  note?: string;
}

export interface AutoShieldResult {
  host_id: string;
  total_packages: number;
  total_cves: number;
  shielded_packages: number;
  patch_required_packages?: number;
  created_rules: number;
  activated_builtins: number;
  updated_rules: number;
  library_advisories: number;
  pushed_agents: number;
  items: AutoShieldItemResult[];
}

export interface EndpointPasswordStatus {
  configured: boolean;
  max_pause_minutes: number;
  updated_at: number;
  updated_by: string;
  storage_mode: 'postgres' | 'file' | string;
  pushed_agents?: number;
}

export interface EndpointPasswordUpdate {
  password: string;
  max_pause_minutes: number;
}

export type UserRole = 'admin' | 'analyst' | 'viewer';

export interface UserAccount {
  id: string;
  username: string;
  display_name: string;
  email: string;
  role: UserRole;
  enabled: boolean;
  created_at?: string;
  updated_at?: string;
  last_login_at?: string | null;
}

export interface AuthSession {
  token: string;
  expires_at: number;
  user: UserAccount;
  setup?: {
    setup_completed: boolean;
    organization_name: string;
    setup_completed_at?: number;
    setup_completed_by?: string;
  };
}

export interface SetupStatus {
  needs_setup: boolean;
  organization_name: string;
  version: string;
  tls_enabled: boolean;
  prevention_mode: PreventionMode;
  databases: {
    clickhouse: string;
    postgres: string;
  };
}

export interface SetupCompletePayload {
  username: string;
  display_name?: string;
  email?: string;
  password: string;
  organization_name: string;
  prevention_mode?: PreventionMode;
  endpoint_password?: string;
  endpoint_max_pause_minutes?: number;
  threat_intel?: ThreatIntelSettingsUpdate;
}

export interface CreateUserPayload {
  username: string;
  display_name?: string;
  email?: string;
  role: UserRole;
  password: string;
}

export interface UpdateUserPayload {
  display_name?: string;
  email?: string;
  role?: UserRole;
  enabled?: boolean;
}

// ============================================
// INTEGRACIÓN BIDIRECCIONAL WAZUH (4.x & 5.x)
// ============================================

export interface WazuhConfigView {
  enabled: boolean;
  generation: 'auto' | '4.x' | '5.x' | string;

  manager_enabled: boolean;
  manager_url: string;
  manager_username: string;
  manager_password_set: boolean;
  manager_password_mask?: string;

  indexer_enabled: boolean;
  indexer_url: string;
  indexer_username: string;
  indexer_password_set: boolean;
  indexer_password_mask?: string;
  alerts_index_pattern: string;
  events_v5_index_pattern: string;
  vulns_index_pattern: string;

  tls_ca_cert_set: boolean;
  tls_client_cert_set: boolean;
  tls_client_key_set: boolean;
  tls_insecure_skip_verify: boolean;
  allow_loopback: boolean;

  ingest_enabled: boolean;
  export_enabled: boolean;
  export_jsonl_path: string;
  export_max_size_mb: number;
  export_max_backups: number;
  export_webhook_url: string;
  export_webhook_token_set: boolean;
  export_webhook_token_mask?: string;
  export_min_severity: string;
  export_categories?: string[];
  correlation_enabled: boolean;
  enrichment_enabled: boolean;
  active_response_enabled: boolean;
  api_pull_enabled: boolean;
  api_pull_interval_sec: number;

  ingest_min_level: number;
  ingest_exclude_groups?: string[];
  alcazaba_rule_id_min: number;
  alcazaba_rule_id_max: number;

  ingest_token_set: boolean;
  ingest_token_mask?: string;
  ingest_hmac_secret_set: boolean;
  ingest_hmac_secret_mask?: string;
  require_hmac: boolean;
  rate_limit_per_min: number;
  origin_instance_id: string;
  storage_mode: 'postgres' | 'file' | string;
}

export interface WazuhConfigUpdate {
  enabled?: boolean;
  generation?: string;
  manager_enabled?: boolean;
  manager_url?: string;
  manager_username?: string;
  manager_password?: string;
  manager_password_clear?: boolean;
  indexer_enabled?: boolean;
  indexer_url?: string;
  indexer_username?: string;
  indexer_password?: string;
  indexer_password_clear?: boolean;
  alerts_index_pattern?: string;
  events_v5_index_pattern?: string;
  vulns_index_pattern?: string;
  tls_ca_cert_pem?: string;
  tls_ca_cert_clear?: boolean;
  tls_client_cert_pem?: string;
  tls_client_cert_clear?: boolean;
  tls_client_key_pem?: string;
  tls_client_key_clear?: boolean;
  tls_insecure_skip_verify?: boolean;
  allow_loopback?: boolean;
  ingest_enabled?: boolean;
  export_enabled?: boolean;
  export_jsonl_path?: string;
  export_webhook_url?: string;
  export_webhook_token?: string;
  export_webhook_clear?: boolean;
  export_min_severity?: string;
  correlation_enabled?: boolean;
  enrichment_enabled?: boolean;
  active_response_enabled?: boolean;
  api_pull_enabled?: boolean;
  api_pull_interval_sec?: number;
  ingest_min_level?: number;
  require_hmac?: boolean;
  rate_limit_per_min?: number;
}

export interface WazuhIndexProbe {
  pattern: string;
  exists: boolean;
  matches?: string[];
  error?: string;
}

export interface WazuhComponentCheck {
  enabled: boolean;
  url?: string;
  reachable: boolean;
  auth_ok: boolean;
  version?: string;
  generation?: string;
  latency_ms: number;
  indices?: WazuhIndexProbe[];
  daemons?: Record<string, string>;
  error?: string;
}

export interface WazuhConnectivityReport {
  checked_at: string;
  generation: string;
  manager: WazuhComponentCheck;
  indexer: WazuhComponentCheck;
}

export interface WazuhExchangeRecord {
  timestamp: string;
  direction: string;
  kind: string;
  summary: string;
  status: string;
}

export interface WazuhStatus {
  enabled: boolean;
  generation: string;
  detected_generation: string;
  manager_configured: boolean;
  indexer_configured: boolean;
  ingest_enabled: boolean;
  export_enabled: boolean;
  correlation_enabled: boolean;
  enrichment_enabled: boolean;
  active_response_enabled: boolean;
  ingest_token_set: boolean;
  require_hmac: boolean;
  received: number;
  accepted: number;
  deduplicated: number;
  loop_prevented: number;
  filtered: number;
  export_stats: {
    exported: number;
    dropped: number;
    retries: number;
    errors: number;
    last_export_at?: string;
    last_error?: string;
    queue_depth: number;
    circuit_open: boolean;
  };
  correlated_incidents: number;
  mapped_agents: number;
  last_ingest_at?: string;
  last_sync_at?: string;
  last_connectivity?: WazuhConnectivityReport;
  recent_exchanges: WazuhExchangeRecord[];
  recent_errors: string[];
}

export interface WazuhAgentMapping {
  wazuh_agent_id: string;
  wazuh_agent_name: string;
  wazuh_agent_ip?: string;
  wazuh_status?: string;
  wazuh_version?: string;
  alcazaba_host_id: string;
  match_method: string;
  registered: boolean;
  last_seen_at: string;
}

export interface WazuhSignal {
  id: string;
  platform: 'alcazaba' | 'wazuh' | string;
  host_id: string;
  wazuh_agent_id?: string;
  timestamp: string;
  rule_id: string;
  title: string;
  severity: string;
  score: number;
  category: string;
  mitre_techniques?: string[];
  summary?: string;
}

export interface WazuhCorrelatedIncident {
  incident_id: string;
  correlation_id: string;
  correlation_rule: string;
  host_id: string;
  wazuh_agent_id?: string;
  title: string;
  severity: string;
  status: string;
  explanation: string;
  platforms: string[];
  shared_entities?: string[];
  mitre_techniques?: string[];
  first_seen: string;
  last_seen: string;
  timeline: WazuhSignal[];
}

export interface WazuhActionAudit {
  audit_id: string;
  incident_id?: string;
  alert_id?: string;
  requested_by: string;
  source_platform: string;
  target_platform: string;
  host_id: string;
  wazuh_agent_id?: string;
  action: string;
  target_id: string;
  dry_run: boolean;
  confirmed: boolean;
  status: string;
  message: string;
  created_at: string;
}

// ============================================
// CENTRO DE SIMULACROS INTERACTIVOS (DRILLS)
// ============================================

export interface DrillStepPreview {
  index: number;
  phase: string;
  title: string;
  description: string;
  telemetry_type: string;
  mitre: string;
  expected_engine: string;
}

export interface DrillCategorySummary {
  id: string;
  label: string;
  count: number;
}

export interface DrillScenario {
  id: string;
  title: string;
  category: string;
  category_label: string;
  severity: string;
  mitre: string;
  description: string;
  target_os: string;
  default_host: string;
  engines_tested: string[];
  telemetry_types: string[];
  recommended_actions: string[];
  steps: DrillStepPreview[];
}

export interface DrillTelemetryItem {
  event_id: string;
  timestamp: number;
  host_id: string;
  telemetry_type: string;
  summary: string;
  fields?: Record<string, unknown>;
  pipeline_score: number;
  score_factors?: string[];
  correlation_id?: string;
  duplicate?: boolean;
}

export interface DrillAlertSnapshot {
  id: string;
  rule_id: string;
  rule_title: string;
  severity: string;
  description: string;
  host_id: string;
  engine: string;
  detection_method: string;
  source: string;
  score: number;
  mitre_tags?: string[];
  timestamp: number;
}

export interface DrillProbeResult {
  session_id: string;
  scenario_id: string;
  step_index: number;
  host_id: string;
  hostname: string;
  os: string;
  arch: string;
  sandbox_dir: string;
  sandbox_file_path?: string;
  sandbox_pid?: number;
  events_emitted: number;
  local_yara_matches?: string[];
  actions_performed?: string[];
  safe_equivalence_note?: string;
  duration_ms: number;
}

export interface DrillStepExecution {
  index: number;
  phase: string;
  title: string;
  description: string;
  telemetry_type: string;
  mitre: string;
  expected_engine: string;
  execution_source?: 'server_sim' | 'real_agent' | string;
  status: 'pending' | 'emitting' | 'analyzing' | 'detected' | 'clean' | string;
  error?: string;
  started_at?: number;
  completed_at?: number;
  duration_ms?: number;
  pipeline_stages?: string[];
  telemetry?: DrillTelemetryItem[];
  alerts?: DrillAlertSnapshot[];
  predictive_hits?: string[];
  agent_probe?: DrillProbeResult;
}

export interface DrillResponseActionRecord {
  id: string;
  action_type: string;
  label: string;
  target?: string;
  actor: string;
  status: string;
  details: string;
  timestamp: number;
}

export interface DrillSession {
  id: string;
  scenario_id: string;
  title: string;
  category: string;
  category_label: string;
  severity: string;
  mitre: string;
  host_id: string;
  target_type?: 'sim' | 'agent' | string;
  containment_mode?: 'observe_only' | 'sandbox_containment' | string;
  agent_os?: string;
  agent_hostname?: string;
  sandbox_dir?: string;
  sandbox_file_path?: string;
  sandbox_pid?: number;
  mode: 'realtime' | 'step' | string;
  speed: 'slow' | 'normal' | 'fast' | string;
  status: 'running' | 'paused' | 'completed' | 'stopped' | string;
  current_step: number;
  total_steps: number;
  events_sent: number;
  alerts_triggered: number;
  max_score: number;
  passed: boolean;
  contained: boolean;
  engines_fired?: string[];
  predictive_hits?: string[];
  steps: DrillStepExecution[];
  response_actions?: DrillResponseActionRecord[];
  started_at: number;
  completed_at?: number;
  duration_ms?: number;
  created_by?: string;
}

export interface DrillBatchResult {
  scenario_id: string;
  title: string;
  category: string;
  mitre: string;
  events_sent: number;
  alerts_triggered: number;
  rule_ids?: string[];
  predictive_hits?: string[];
  passed: boolean;
  duration_ms: number;
}

export interface DrillBatchResponse {
  total_scenarios: number;
  passed: number;
  failed: number;
  total_alerts: number;
  results: DrillBatchResult[];
}
