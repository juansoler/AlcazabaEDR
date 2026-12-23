// ============================================
// MITRE ATT&CK
// Interpreta las técnicas y tácticas ATT&CK de
// una alerta, tanto desde `mitreTechniques`
// ("T1059.001 - PowerShell") como desde los
// tags Sigma (`attack.t1059.001`,
// `attack.defense-evasion` / `attack.defense_evasion`).
// ============================================

import type { Alert } from './types';

export interface MitreTechnique {
  /** ID canónico ATT&CK, p. ej. "T1059.001". */
  id: string;
  /** Nombre oficial ATT&CK cuando está catalogado; si no, el propio ID. */
  name: string;
  /** Tácticas ATT&CK (ids normalizados con guiones) de la técnica. */
  tactics: string[];
}

interface MitreCatalogEntry {
  name: string;
  tactics: string[];
}

// Catálogo de las técnicas que los motores del servidor emiten. Una técnica
// sin entrada se sigue mostrando, solo queda sin nombre ni tácticas.
const MITRE_TECHNIQUES: Record<string, MitreCatalogEntry> = {
  T1003: { name: 'OS Credential Dumping', tactics: ['credential-access'] },
  'T1003.001': { name: 'LSASS Memory', tactics: ['credential-access'] },
  'T1021.003': { name: 'Distributed Component Object Model', tactics: ['lateral-movement'] },
  T1036: { name: 'Masquerading', tactics: ['defense-evasion'] },
  'T1036.005': { name: 'Match Legitimate Name or Location', tactics: ['defense-evasion'] },
  T1041: { name: 'Exfiltration Over C2 Channel', tactics: ['exfiltration'] },
  T1047: { name: 'Windows Management Instrumentation', tactics: ['execution'] },
  T1053: { name: 'Scheduled Task/Job', tactics: ['execution', 'persistence', 'privilege-escalation'] },
  'T1053.005': { name: 'Scheduled Task', tactics: ['execution', 'persistence', 'privilege-escalation'] },
  T1059: { name: 'Command and Scripting Interpreter', tactics: ['execution'] },
  'T1059.001': { name: 'PowerShell', tactics: ['execution'] },
  T1071: { name: 'Application Layer Protocol', tactics: ['command-and-control'] },
  'T1071.004': { name: 'DNS', tactics: ['command-and-control'] },
  T1112: { name: 'Modify Registry', tactics: ['defense-evasion'] },
  T1204: { name: 'User Execution', tactics: ['execution'] },
  'T1204.002': { name: 'Malicious File', tactics: ['execution'] },
  T1485: { name: 'Data Destruction', tactics: ['impact'] },
  T1486: { name: 'Data Encrypted for Impact', tactics: ['impact'] },
  T1490: { name: 'Inhibit System Recovery', tactics: ['impact'] },
  T1496: { name: 'Resource Hijacking', tactics: ['impact'] },
  'T1547.001': { name: 'Registry Run Keys / Startup Folder', tactics: ['persistence', 'privilege-escalation'] },
  T1555: { name: 'Credentials from Password Stores', tactics: ['credential-access'] },
  'T1555.003': { name: 'Credentials from Web Browsers', tactics: ['credential-access'] },
  'T1565.001': { name: 'Stored Data Manipulation', tactics: ['impact'] },
  T1566: { name: 'Phishing', tactics: ['initial-access'] },
  'T1566.001': { name: 'Spearphishing Attachment', tactics: ['initial-access'] },
  'T1566.002': { name: 'Spearphishing Link', tactics: ['initial-access'] },
  'T1562.001': { name: 'Disable or Modify Tools', tactics: ['defense-evasion'] },
  'T1574.001': { name: 'DLL Search Order Hijacking', tactics: ['persistence', 'privilege-escalation', 'defense-evasion'] },
};

/** Las 14 tácticas Enterprise ATT&CK en el orden de la matriz oficial. */
export const MITRE_TACTICS: Array<{ id: string; label: string }> = [
  { id: 'reconnaissance', label: 'Reconnaissance' },
  { id: 'resource-development', label: 'Resource Development' },
  { id: 'initial-access', label: 'Initial Access' },
  { id: 'execution', label: 'Execution' },
  { id: 'persistence', label: 'Persistence' },
  { id: 'privilege-escalation', label: 'Privilege Escalation' },
  { id: 'defense-evasion', label: 'Defense Evasion' },
  { id: 'credential-access', label: 'Credential Access' },
  { id: 'discovery', label: 'Discovery' },
  { id: 'lateral-movement', label: 'Lateral Movement' },
  { id: 'collection', label: 'Collection' },
  { id: 'command-and-control', label: 'Command and Control' },
  { id: 'exfiltration', label: 'Exfiltration' },
  { id: 'impact', label: 'Impact' },
];

const TECHNIQUE_ID_RE = /T\d{4}(?:\.\d{3})?/i;
const ATTACK_TECHNIQUE_TAG_RE = /^attack\.(t\d{4}(?:\.\d{3})?)$/i;
const ATTACK_TACTIC_TAG_RE = /^attack\.([a-z][a-z_-]+)$/i;

/** URL oficial de una técnica (la sub-técnica usa barra: T1059/001). */
export function mitreTechniqueUrl(id: string): string {
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
}

function techniqueFromId(id: string, label?: string): MitreTechnique {
  const entry = MITRE_TECHNIQUES[id];
  return {
    id,
    name: label || entry?.name || id,
    tactics: entry?.tactics ? [...entry.tactics] : [],
  };
}

/**
 * Extrae las técnicas ATT&CK de una alerta. Lee `mitreTechniques` y, como
 * retrocompatibilidad, los tags `attack.t*`; deduplica por ID y ordena.
 */
export function extractMitreTechniques(alert: Pick<Alert, 'mitreTechniques' | 'tags'>): MitreTechnique[] {
  const byId = new Map<string, MitreTechnique>();

  for (const raw of alert.mitreTechniques || []) {
    const match = raw.match(TECHNIQUE_ID_RE);
    if (!match) continue;
    const id = match[0].toUpperCase();
    if (byId.has(id)) continue;
    byId.set(id, techniqueFromId(id, raw.split(' - ')[1]));
  }

  for (const tag of alert.tags || []) {
    const match = ATTACK_TECHNIQUE_TAG_RE.exec(String(tag).trim());
    if (!match) continue;
    const id = match[1].toUpperCase();
    if (byId.has(id)) continue;
    byId.set(id, techniqueFromId(id));
  }

  return Array.from(byId.values()).sort((a, b) => a.id.localeCompare(b.id));
}

/**
 * Extrae las tácticas ATT&CK nombradas por los tags de una alerta,
 * normalizando el separador (`attack.command_and_control` y
 * `attack.command-and-control` devuelven "command-and-control").
 */
export function extractMitreTacticTags(tags?: string[]): string[] {
  const out = new Set<string>();
  for (const tag of tags || []) {
    const match = ATTACK_TACTIC_TAG_RE.exec(String(tag).trim());
    if (!match) continue;
    out.add(match[1].toLowerCase().replace(/_/g, '-'));
  }
  return Array.from(out);
}

/** Tácticas activas de una alerta: las de sus tags más las de sus técnicas. */
export function activeMitreTactics(alert: Pick<Alert, 'mitreTechniques' | 'tags'>): Set<string> {
  const active = new Set<string>(extractMitreTacticTags(alert.tags));
  for (const tech of extractMitreTechniques(alert)) {
    for (const tactic of tech.tactics) {
      active.add(tactic);
    }
  }
  return active;
}
