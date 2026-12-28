import { useState } from 'react';
import {
  ShieldCheck, X, KeyRound, Server, Clock, AlertOctagon, GitBranch, Terminal, User
} from 'lucide-react';
import type { Alert } from '@/lib/types';
import { addScopedAllowlistEntry, addURLAllowlistEntry } from '@/lib/api';

function baseProcessName(raw: string): string {
  const trimmed = raw.trim();
  const idx = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
  return idx >= 0 ? trimmed.slice(idx + 1) : trimmed;
}

export function ScopedFalsePositivePopover({
  alert,
  processName,
  processPath,
  parentName,
  parentPath,
  user,
  sha256,
  commandLine,
  remoteIp,
  remotePort,
  domain,
  url,
  disabled,
  onFeedback,
  onResolved,
  onAllowlistUpdated,
}: {
  alert: Alert;
  processName: string;
  processPath: string;
  parentName: string;
  parentPath: string;
  user: string;
  sha256: string;
  commandLine: string;
  remoteIp: string;
  remotePort: number;
  domain: string;
  url: string;
  disabled?: boolean;
  onFeedback: (msg: { type: 'ok' | 'err'; text: string }) => void;
  onResolved: (resolution: string) => void | Promise<void>;
  onAllowlistUpdated?: () => void | Promise<void>;
}) {
  const allowDomain = (() => {
    if (domain) return domain;
    const candidate = url || (alert.iocType === 'domain' ? alert.iocValue : '') || '';
    if (!candidate) return '';
    try {
      const parsed = new URL(candidate.includes('://') ? candidate : `https://${candidate}`);
      return parsed.hostname;
    } catch {
      return '';
    }
  })();

  const isDomainMode = Boolean(allowDomain);
  const canShowGeneral = Boolean(remoteIp || alert.ruleId || processPath || sha256);

  const [open, setOpen] = useState(false);
  const [inProgress, setInProgress] = useState(false);
  const [expiryHours, setExpiryHours] = useState(0);

  // Domain/URL mode state
  const [domainConfirm, setDomainConfirm] = useState(false);
  const [scopePrefix, setScopePrefix] = useState(true);
  const [scopeKey, setScopeKey] = useState(true);

  // Shared scope state
  const [scopeProcess, setScopeProcess] = useState(true);
  const [scopeHost, setScopeHost] = useState(true);

  // General Sigma/network/process mode state
  const [scopeRule, setScopeRule] = useState(Boolean(alert.ruleId));
  const [scopeParent, setScopeParent] = useState(Boolean(parentName));
  const [parentInput, setParentInput] = useState(parentName ? baseProcessName(parentName) : '');
  const [scopeIp, setScopeIp] = useState(Boolean(remoteIp));
  const [scopePort, setScopePort] = useState(Boolean(remotePort > 0));
  const [scopeUser, setScopeUser] = useState(Boolean(user));
  const [scopeCmd, setScopeCmd] = useState(false);
  const [cmdInput, setCmdInput] = useState(commandLine);

  if (!isDomainMode && !canShowGeneral) {
    return null;
  }

  const urlPrefix = (() => {
    const candidate = url || (alert.iocType === 'url' ? alert.iocValue : '') || '';
    if (!candidate) return '';
    try {
      const parsed = new URL(candidate.includes('://') ? candidate : `https://${candidate}`);
      const path = parsed.pathname;
      if (!path || path === '/') return '';
      return `${parsed.protocol}//${parsed.host}${path.slice(0, path.lastIndexOf('/') + 1)}`;
    } catch {
      return '';
    }
  })();

  const accessKey = (() => {
    const haystacks = [url, commandLine].filter(Boolean);
    if (haystacks.length === 0) return '';
    const joined = haystacks.join(' ');
    const direct = joined.match(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/);
    if (direct) return direct[0];
    const rclone = joined.match(/access[_-]?key[_-]?id[=:''"\s]+([A-Za-z0-9]{16,128})/i);
    if (rclone) return rclone[1];
    const presigned = joined.match(/X-Amz-Credential=([A-Za-z0-9/=%._-]+?)\//i);
    if (presigned) {
      const cred = presigned[1];
      const keyMatch = cred.match(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/) || cred.match(/^([A-Za-z0-9]{16,128})/);
      if (keyMatch) return keyMatch[1];
    }
    return '';
  })();

  const cleanProcName = processName ? baseProcessName(processName) : processPath ? baseProcessName(processPath) : '';
  const cleanParentInput = parentInput.trim();

  // Domain mode handler (preserves exact existing behavior)
  const domainScopeParts: string[] = [];
  if (scopeProcess && (processName || processPath)) {
    domainScopeParts.push(`proceso ${processName || processPath}${sha256 ? ` (sha256 ${sha256.slice(0, 12)}…)` : ''}`);
  }
  if (scopePrefix && urlPrefix) domainScopeParts.push(`ruta ${urlPrefix}`);
  if (scopeKey && accessKey) domainScopeParts.push(`access key ${accessKey.slice(0, 8)}…`);
  if (scopeHost && alert.hostId) domainScopeParts.push(`host ${alert.hostId}`);
  const domainScopeLabel = domainScopeParts.length > 0 ? domainScopeParts.join(' + ') : 'sin ámbito (dominio completo)';

  const handleDomainFP = async (domainWide: boolean) => {
    if (!allowDomain || inProgress) return;
    setInProgress(true);
    try {
      const payload: Parameters<typeof addURLAllowlistEntry>[0] = {
        target: allowDomain,
        reason: domainWide
          ? `Falso positivo de DOMINIO COMPLETO confirmado desde alerta ${alert.id}`
          : `Falso positivo acotado marcado desde alerta ${alert.id}`,
      };
      if (!domainWide) {
        if (scopeProcess && processName) payload.process_name = processName;
        if (scopeProcess && !processName && processPath) payload.process_path = processPath;
        if (scopeProcess && sha256) payload.sha256 = sha256;
        if (scopePrefix && urlPrefix) payload.url_prefix = urlPrefix;
        if (scopeKey && accessKey) payload.access_key = accessKey;
        if (scopeHost && alert.hostId) payload.host_id = alert.hostId;
        if (expiryHours > 0) payload.expires_at = Math.floor(Date.now() / 1000) + expiryHours * 3600;
      }
      await addURLAllowlistEntry(payload);
      onFeedback({
        type: 'ok',
        text: domainWide
          ? `Dominio ${allowDomain} permitido para CUALQUIER proceso; no volverá a alertar`
          : `Permitido con ámbito: ${domainScopeLabel}. No volverá a alertar dentro de ese ámbito`,
      });
      setOpen(false);
      setDomainConfirm(false);
      await onAllowlistUpdated?.();
      await onResolved(`Falso positivo (${domainScopeLabel}): ${allowDomain}`);
    } catch (e) {
      onFeedback({
        type: 'err',
        text: e instanceof Error ? e.message : 'Error permitiendo dominio',
      });
    } finally {
      setInProgress(false);
    }
  };

  // General Sigma/network/process mode calculations
  const useIpPrimary = Boolean(scopeIp && remoteIp);
  const useRulePrimary = !useIpPrimary && Boolean(alert.ruleId);
  const useHashPrimary = !useIpPrimary && !useRulePrimary && Boolean(sha256);

  const generalScopeParts: string[] = [];
  if (scopeRule && alert.ruleId) generalScopeParts.push(`regla ${alert.ruleTitle || alert.ruleId}`);
  if (scopeHost && alert.hostId) generalScopeParts.push(`host ${alert.hostId}`);
  if (scopeProcess && (cleanProcName || processPath)) {
    generalScopeParts.push(`proceso ${cleanProcName || processPath}${sha256 ? ` (sha256 ${sha256.slice(0, 12)}…)` : ''}`);
  }
  if (scopeParent && cleanParentInput) generalScopeParts.push(`padre ${cleanParentInput}`);
  if (useIpPrimary) {
    generalScopeParts.push(`destino ${remoteIp}${scopePort && remotePort > 0 ? `:${remotePort}` : ''}`);
  }
  if (scopeUser && user) generalScopeParts.push(`usuario ${user}`);
  if (scopeCmd && cmdInput.trim()) generalScopeParts.push(`cmd "${cmdInput.trim()}"`);

  const hasExtraScopeForRule =
    (scopeHost && Boolean(alert.hostId)) ||
    (scopeProcess && Boolean(cleanProcName || processPath || sha256)) ||
    (scopeParent && Boolean(cleanParentInput)) ||
    (scopeUser && Boolean(user)) ||
    (scopeCmd && Boolean(cmdInput.trim())) ||
    (scopePort && remotePort > 0);

  const canSubmitGeneral = useIpPrimary
    ? true
    : useRulePrimary
    ? hasExtraScopeForRule
    : useHashPrimary || Boolean(processPath);

  const generalScopeLabel = generalScopeParts.length > 0 ? generalScopeParts.join(' + ') : 'sin ámbito';

  const handleGeneralFP = async () => {
    if (inProgress || !canSubmitGeneral) return;
    setInProgress(true);
    try {
      let entryType: Parameters<typeof addScopedAllowlistEntry>[0]['entry_type'] = 'path';
      let value = processPath;
      if (useIpPrimary) {
        entryType = 'ip';
        value = remoteIp;
      } else if (useRulePrimary) {
        entryType = 'rule';
        value = alert.ruleId;
      } else if (useHashPrimary) {
        entryType = 'file_hash';
        value = sha256;
      }

      const payload: Parameters<typeof addScopedAllowlistEntry>[0] = {
        entry_type: entryType,
        value,
        description: `Falso positivo acotado (${generalScopeLabel}) desde alerta ${alert.id}`,
      };
      if (scopeRule && alert.ruleId) payload.rule_id = alert.ruleId;
      if (scopeHost && alert.hostId) payload.host_id = alert.hostId;
      if (scopeProcess) {
        if (cleanProcName) payload.process_name = cleanProcName;
        if (processPath) payload.process_path = processPath;
        if (sha256) payload.sha256 = sha256;
      }
      if (scopeParent && cleanParentInput) {
        payload.parent_name = cleanParentInput;
        if (parentPath && baseProcessName(parentPath).toLowerCase() === cleanParentInput.toLowerCase()) {
          payload.parent_path = parentPath;
        }
      }
      if (useIpPrimary && scopePort && remotePort > 0) payload.remote_port = remotePort;
      if (scopeUser && user) payload.user = user;
      if (scopeCmd && cmdInput.trim()) payload.command_prefix = cmdInput.trim();
      if (expiryHours > 0) payload.expires_at = Math.floor(Date.now() / 1000) + expiryHours * 3600;

      await addScopedAllowlistEntry(payload);
      onFeedback({
        type: 'ok',
        text: `Excepción creada: ${generalScopeLabel}. No volverá a alertar dentro de ese ámbito`,
      });
      setOpen(false);
      await onAllowlistUpdated?.();
      await onResolved(`Falso positivo acotado (${generalScopeLabel})`);
    } catch (e) {
      onFeedback({
        type: 'err',
        text: e instanceof Error ? e.message : 'Error creando excepción acotada',
      });
    } finally {
      setInProgress(false);
    }
  };

  return (
    <div className="relative">
      <button
        onClick={() => {
          setOpen(!open);
          setDomainConfirm(false);
        }}
        disabled={inProgress || disabled}
        title="Marcar como falso positivo: elige el ámbito exacto que permitir"
        className="px-3 py-1.5 rounded-lg text-xs font-medium bg-emerald-700 hover:bg-emerald-600 text-white flex items-center gap-1.5 disabled:opacity-50"
      >
        <ShieldCheck className="w-3.5 h-3.5" />
        {inProgress ? 'Permitiendo...' : 'Falso positivo…'}
      </button>

      {open && isDomainMode && (
        <div className="absolute right-0 top-full mt-2 w-96 max-w-[90vw] bg-slate-900 border border-slate-700 rounded-xl p-4 z-30 shadow-2xl space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <div className="font-semibold text-white text-sm">Permitir {allowDomain}</div>
            <button onClick={() => setOpen(false)} className="text-slate-400 hover:text-white">
              <X className="w-4 h-4" />
            </button>
          </div>
          <p className="text-slate-400 leading-relaxed">
            Elige qué condiciones exactas se permiten. Lo que no encaje en el ámbito
            <strong className="text-amber-300"> seguirá alertando y bloqueándose</strong> (p. ej. otro
            proceso o bucket distinto).
          </p>
          <div className="space-y-2">
            {(processName || processPath) && (
              <label className="flex items-start gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={scopeProcess}
                  onChange={(e) => setScopeProcess(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                />
                <span className="text-slate-200">
                  Solo este proceso
                  <span className="block font-mono text-[10px] text-emerald-300 truncate">
                    {processName || processPath}{sha256 ? ` · ${sha256.slice(0, 16)}…` : ''}
                  </span>
                </span>
              </label>
            )}
            {urlPrefix && (
              <label className="flex items-start gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={scopePrefix}
                  onChange={(e) => setScopePrefix(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                />
                <span className="text-slate-200">
                  Solo esta ruta/bucket
                  <span className="block font-mono text-[10px] text-emerald-300 break-all">
                    {urlPrefix}
                  </span>
                </span>
              </label>
            )}
            {accessKey && (
              <label className="flex items-start gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={scopeKey}
                  onChange={(e) => setScopeKey(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                />
                <span className="text-slate-200 flex items-start gap-1.5">
                  <KeyRound className="w-3.5 h-3.5 mt-0.5 text-emerald-300" />
                  <span>
                    Solo esta access key
                    <span className="block font-mono text-[10px] text-emerald-300 truncate">
                      {accessKey.slice(0, 12)}…
                    </span>
                  </span>
                </span>
              </label>
            )}
            <label className="flex items-start gap-2.5 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={scopeHost}
                onChange={(e) => setScopeHost(e.target.checked)}
                className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
              />
              <span className="text-slate-200 flex items-start gap-1.5">
                <Server className="w-3.5 h-3.5 mt-0.5 text-emerald-300" />
                <span>
                  Solo este endpoint
                  <span className="block font-mono text-[10px] text-emerald-300">{alert.hostId}</span>
                </span>
              </span>
            </label>
          </div>
          <div className="flex items-center gap-2">
            <Clock className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={expiryHours}
              onChange={(e) => setExpiryHours(Number(e.target.value))}
              className="bg-slate-800 border border-slate-700 rounded px-2 py-1 text-slate-200"
            >
              <option value={0}>Sin caducidad</option>
              <option value={24}>24 horas</option>
              <option value={168}>7 días</option>
              <option value={720}>30 días</option>
            </select>
          </div>
          <div className="rounded-lg bg-slate-950/70 border border-slate-800 p-2 text-[10px] text-slate-300">
            Ámbito resultante: <span className="text-emerald-300 font-medium">{domainScopeLabel}</span>
          </div>
          <button
            onClick={() => handleDomainFP(false)}
            disabled={inProgress}
            className="w-full px-3 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-700 text-white disabled:opacity-50"
          >
            Permitir con este ámbito
          </button>
          <div className="flex items-center gap-2 text-[10px] text-slate-500">
            <div className="flex-1 border-t border-slate-800" />
            o
            <div className="flex-1 border-t border-slate-800" />
          </div>
          {!domainConfirm ? (
            <button
              onClick={() => setDomainConfirm(true)}
              className="w-full px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-red-300 border border-red-900/60"
            >
              Permitir dominio completo (todas las apps)…
            </button>
          ) : (
            <div className="rounded-lg bg-red-950/60 border border-red-700 p-2.5 space-y-2">
              <div className="flex items-start gap-2 text-red-300">
                <AlertOctagon className="w-4 h-4 mt-0.5 flex-shrink-0" />
                <p className="leading-relaxed">
                  Se permitirá <strong>{allowDomain}</strong> para <strong>cualquier proceso y
                  cualquier ruta</strong> en todos los endpoints, y se desbloqueará en la red.
                  Un atacante podría exfiltrar datos por este dominio sin que salte alerta.
                </p>
              </div>
              <div className="flex gap-2">
                <button
                  onClick={() => setDomainConfirm(false)}
                  className="flex-1 px-2 py-1.5 rounded-lg text-[11px] bg-slate-800 hover:bg-slate-700 text-slate-300"
                >
                  Cancelar
                </button>
                <button
                  onClick={() => handleDomainFP(true)}
                  disabled={inProgress}
                  className="flex-1 px-2 py-1.5 rounded-lg text-[11px] font-semibold bg-red-600 hover:bg-red-700 text-white disabled:opacity-50"
                >
                  Sí, permitir dominio completo
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {open && !isDomainMode && (
        <div className="absolute right-0 top-full mt-2 w-[26rem] max-w-[92vw] bg-slate-900 border border-slate-700 rounded-xl p-4 z-30 shadow-2xl space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <div className="font-semibold text-white text-sm">Excepción acotada</div>
            <button onClick={() => setOpen(false)} className="text-slate-400 hover:text-white">
              <X className="w-4 h-4" />
            </button>
          </div>
          <p className="text-slate-400 leading-relaxed">
            La regla seguirá activa para el resto de casos. Solo se suprimirá cuando coincidan
            <strong className="text-amber-300"> todas</strong> las condiciones marcadas.
          </p>

          <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
            {alert.ruleId && (
              <label className="flex items-start gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={scopeRule}
                  onChange={(e) => setScopeRule(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                />
                <span className="text-slate-200 min-w-0">
                  Solo esta regla
                  <span className="block text-[10px] text-emerald-300 truncate">{alert.ruleTitle}</span>
                </span>
              </label>
            )}

            {alert.hostId && (
              <label className="flex items-start gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={scopeHost}
                  onChange={(e) => setScopeHost(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                />
                <span className="text-slate-200 flex items-start gap-1.5">
                  <Server className="w-3.5 h-3.5 mt-0.5 text-emerald-300" />
                  <span>
                    Solo este endpoint
                    <span className="block font-mono text-[10px] text-emerald-300">{alert.hostId}</span>
                  </span>
                </span>
              </label>
            )}

            {(cleanProcName || processPath) && (
              <label className="flex items-start gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={scopeProcess}
                  onChange={(e) => setScopeProcess(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                />
                <span className="text-slate-200 min-w-0">
                  Solo este proceso
                  <span className="block font-mono text-[10px] text-emerald-300 truncate">
                    {cleanProcName || processPath}{sha256 ? ` · ${sha256.slice(0, 12)}…` : ''}
                  </span>
                </span>
              </label>
            )}

            <div className="space-y-1">
              <label className="flex items-start gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={scopeParent}
                  onChange={(e) => setScopeParent(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                />
                <span className="text-slate-200 flex items-center gap-1.5">
                  <GitBranch className="w-3.5 h-3.5 text-emerald-300" />
                  Solo este proceso padre
                </span>
              </label>
              {scopeParent && (
                <input
                  type="text"
                  value={parentInput}
                  onChange={(e) => setParentInput(e.target.value)}
                  placeholder="p. ej. meshagent"
                  className="ml-6 w-[calc(100%-1.5rem)] bg-slate-800 border border-slate-700 rounded px-2 py-1 font-mono text-[11px] text-slate-200 placeholder:text-slate-500"
                />
              )}
            </div>

            {remoteIp && (
              <div className="space-y-1.5">
                <label className="flex items-start gap-2.5 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={scopeIp}
                    onChange={(e) => setScopeIp(e.target.checked)}
                    className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                  />
                  <span className="text-slate-200">
                    Solo esta IP destino
                    <span className="block font-mono text-[10px] text-emerald-300">{remoteIp}</span>
                  </span>
                </label>
                {scopeIp && remotePort > 0 && (
                  <label className="ml-6 flex items-center gap-2 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={scopePort}
                      onChange={(e) => setScopePort(e.target.checked)}
                      className="rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                    />
                    <span className="text-slate-300">
                      Solo puerto <span className="font-mono text-emerald-300">{remotePort}</span>
                    </span>
                  </label>
                )}
              </div>
            )}

            {user && (
              <label className="flex items-start gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={scopeUser}
                  onChange={(e) => setScopeUser(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                />
                <span className="text-slate-200 flex items-center gap-1.5">
                  <User className="w-3.5 h-3.5 text-emerald-300" />
                  Solo usuario <span className="font-mono text-emerald-300">{user}</span>
                </span>
              </label>
            )}

            <div className="space-y-1">
              <label className="flex items-start gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={scopeCmd}
                  onChange={(e) => setScopeCmd(e.target.checked)}
                  className="mt-0.5 rounded border-slate-600 bg-slate-800 text-emerald-500 focus:ring-emerald-500"
                />
                <span className="text-slate-200 flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-emerald-300" />
                  Solo prefijo de comando
                </span>
              </label>
              {scopeCmd && (
                <input
                  type="text"
                  value={cmdInput}
                  onChange={(e) => setCmdInput(e.target.value)}
                  placeholder="/usr/bin/bash ..."
                  className="ml-6 w-[calc(100%-1.5rem)] bg-slate-800 border border-slate-700 rounded px-2 py-1 font-mono text-[11px] text-slate-200 placeholder:text-slate-500"
                />
              )}
            </div>
          </div>

          <div className="flex items-center gap-2">
            <Clock className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={expiryHours}
              onChange={(e) => setExpiryHours(Number(e.target.value))}
              className="bg-slate-800 border border-slate-700 rounded px-2 py-1 text-slate-200"
            >
              <option value={0}>Sin caducidad</option>
              <option value={24}>24 horas</option>
              <option value={168}>7 días</option>
              <option value={720}>30 días</option>
            </select>
          </div>

          <div className="rounded-lg bg-slate-950/70 border border-slate-800 p-2 text-[10px] text-slate-300 break-words">
            Ámbito resultante: <span className="text-emerald-300 font-medium">{generalScopeLabel}</span>
          </div>

          {!canSubmitGeneral && (
            <div className="text-[10px] text-amber-300">
              Selecciona al menos una condición de ámbito adicional para no desactivar la regla globalmente.
            </div>
          )}

          <button
            onClick={handleGeneralFP}
            disabled={inProgress || !canSubmitGeneral}
            className="w-full px-3 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-700 text-white disabled:opacity-50"
          >
            {inProgress ? 'Guardando excepción...' : 'Permitir con este ámbito'}
          </button>
        </div>
      )}
    </div>
  );
}
