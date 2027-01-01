"use client";

import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity, AlertTriangle, Ban, Bot, Bug, CheckCircle2, ChevronDown, ChevronRight,
  Cpu, ExternalLink, Eye, FileLock, FlaskConical, Globe, KeyRound, Loader2, Lock,
  MailWarning, Network, Pause, Play, Radar, RefreshCw, RotateCcw, Search, Server,
  Shield, ShieldAlert, ShieldCheck, Skull, SkipForward, Square, Terminal, Trash2,
  UploadCloud, Zap
} from 'lucide-react';
import type {
  Agent, DrillBatchResponse, DrillCategorySummary, DrillScenario, DrillSession,
  DrillStepExecution, DrillTelemetryItem, UserAccount
} from '@/lib/types';
import {
  cleanupDrillData, cleanupDrillSandbox, fetchDrillCatalog, fetchDrillSession, fetchDrillSessions,
  pauseDrillSession, respondDrillSession, resumeDrillSession, runDrillBatch,
  startDrillSession, stepDrillSession, stopDrillSession
} from '@/lib/api';

interface DrillsViewProps {
  agents?: Agent[];
  currentUser: UserAccount;
  wsConnected: boolean;
  latestDrillUpdate: DrillSession | null;
  onNotify: (message: string, type: 'success' | 'error' | 'warning' | 'info') => void;
  onViewHostAlerts?: (hostId: string) => void;
}

type InspectorTab = 'telemetry' | 'alerts' | 'predictive' | 'response';

const PIPELINE_PHASES = [
  { id: 'telemetry_captured', label: '1. Endpoint SIM-*' },
  { id: 'normalized', label: '2. Normalización' },
  { id: 'scored', label: '3. Scoring / UEBA' },
  { id: 'rules_evaluated', label: '4. Motores Detección' },
  { id: 'alert_published', label: '5. Alerta / Respuesta' },
];

const SEVERITY_BADGE: Record<string, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/40',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-slate-700/60 text-slate-300 border-slate-600',
};

const TELEMETRY_BADGE: Record<string, string> = {
  process: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  network: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/30',
  yara: 'bg-purple-500/20 text-purple-300 border-purple-500/30',
  behavior: 'bg-rose-500/20 text-rose-300 border-rose-500/30',
  email: 'bg-amber-500/20 text-amber-300 border-amber-500/30',
  url: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
  fim: 'bg-pink-500/20 text-pink-300 border-pink-500/30',
  registry: 'bg-indigo-500/20 text-indigo-300 border-indigo-500/30',
  vpatch: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30',
  resource: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  hash: 'bg-slate-600/40 text-slate-200 border-slate-500/40',
  surface: 'bg-teal-500/20 text-teal-300 border-teal-500/30',
  deception: 'bg-fuchsia-500/20 text-fuchsia-300 border-fuchsia-500/30',
  ai_adversary: 'bg-red-500/20 text-red-300 border-red-500/30',
  aisoc: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30',
  predictive: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/30',
};

function categoryIcon(category: string) {
  switch (category) {
    case 'malware': return Bug;
    case 'impact': return Lock;
    case 'phishing': return MailWarning;
    case 'exfiltration': return UploadCloud;
    case 'network_c2': return Network;
    case 'credential_access': return KeyRound;
    case 'persistence': return ShieldAlert;
    case 'lateral_cve': return Zap;
    case 'cryptojacking': return Cpu;
    case 'predictive_ai': return Bot;
    case 'baseline': return ShieldCheck;
    default: return FlaskConical;
  }
}

const RESPONSE_BUTTONS = [
  { id: 'terminate_process', label: 'Terminar Proceso', icon: Skull, color: 'bg-red-600 hover:bg-red-500' },
  { id: 'quarantine_file', label: 'Cuarentena Archivo', icon: FileLock, color: 'bg-orange-600 hover:bg-orange-500' },
  { id: 'block_network', label: 'Bloquear IP / Dominio', icon: Ban, color: 'bg-amber-600 hover:bg-amber-500' },
  { id: 'isolate_host', label: 'Aislar Host SIM-*', icon: Server, color: 'bg-purple-600 hover:bg-purple-500' },
  { id: 'apply_vpatch', label: 'Aplicar Escudo Virtual', icon: Shield, color: 'bg-cyan-600 hover:bg-cyan-500' },
  { id: 'investigate_aisoc', label: 'Investigar con AI SOC', icon: Bot, color: 'bg-emerald-600 hover:bg-emerald-500' },
];

export function DrillsView({
  agents = [],
  currentUser,
  wsConnected,
  latestDrillUpdate,
  onNotify,
  onViewHostAlerts,
}: DrillsViewProps) {
  const canExecute = currentUser.role !== 'viewer';
  const isAdmin = currentUser.role === 'admin';
  const onlineAgents = useMemo(
    () => agents.filter(a => a.streamConnected || a.status === 'online'),
    [agents]
  );

  const [scenarios, setScenarios] = useState<DrillScenario[]>([]);
  const [categories, setCategories] = useState<DrillCategorySummary[]>([]);
  const [sessions, setSessions] = useState<DrillSession[]>([]);
  const [loading, setLoading] = useState(true);

  // Filters
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState<string>('all');
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>('ransomware');

  // Config for launching session
  const [targetType, setTargetType] = useState<'sim' | 'agent'>('sim');
  const [selectedAgentId, setSelectedAgentId] = useState<string>('');
  const [containmentMode, setContainmentMode] = useState<'observe_only' | 'sandbox_containment'>('observe_only');
  const [realAgentConfirmed, setRealAgentConfirmed] = useState(false);
  const [runMode, setRunMode] = useState<'realtime' | 'step'>('realtime');
  const [speed, setSpeed] = useState<'slow' | 'normal' | 'fast'>('normal');
  const [customHost, setCustomHost] = useState('');

  // Live session state
  const [activeSession, setActiveSession] = useState<DrillSession | null>(null);
  const [selectedStepIdx, setSelectedStepIdx] = useState<number | 'all'>('all');
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('telemetry');
  const [expandedJson, setExpandedJson] = useState<Record<string, boolean>>({});
  const [busyAction, setBusyAction] = useState<string | null>(null);

  // Batch battery state
  const [batchResult, setBatchResult] = useState<DrillBatchResponse | null>(null);
  const [runningBatch, setRunningBatch] = useState(false);

  const loadInitial = async () => {
    setLoading(true);
    try {
      const [catRes, sessRes] = await Promise.all([
        fetchDrillCatalog(),
        fetchDrillSessions().catch(() => ({ sessions: [], count: 0 })),
      ]);
      setScenarios(catRes.scenarios || []);
      setCategories(catRes.categories || []);
      setSessions(sessRes.sessions || []);
      if (catRes.scenarios?.length > 0 && !catRes.scenarios.some(s => s.id === selectedScenarioId)) {
        setSelectedScenarioId(catRes.scenarios[0].id);
      }
      if (!activeSession && sessRes.sessions?.length > 0) {
        setActiveSession(sessRes.sessions[0]);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error cargando simulacros', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadInitial();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Real-time WebSocket updates from page.tsx
  useEffect(() => {
    if (!latestDrillUpdate) return;
    setSessions(prev => {
      const exists = prev.some(s => s.id === latestDrillUpdate.id);
      if (!exists) return [latestDrillUpdate, ...prev].slice(0, 50);
      return prev.map(s => s.id === latestDrillUpdate.id ? latestDrillUpdate : s);
    });
    setActiveSession(prev => {
      if (!prev || prev.id === latestDrillUpdate.id) {
        return latestDrillUpdate;
      }
      return prev;
    });
  }, [latestDrillUpdate]);

  // Fallback polling when WebSocket is disconnected and a session is actively running
  useEffect(() => {
    if (wsConnected || !activeSession || activeSession.status !== 'running') return;
    const timer = setInterval(async () => {
      try {
        const updated = await fetchDrillSession(activeSession.id);
        setActiveSession(updated);
        setSessions(prev => prev.map(s => s.id === updated.id ? updated : s));
      } catch {
        // ignore transient polling failure
      }
    }, 800);
    return () => clearInterval(timer);
  }, [wsConnected, activeSession?.id, activeSession?.status]);

  const selectedScenario = useMemo(
    () => scenarios.find(s => s.id === selectedScenarioId) || scenarios[0] || null,
    [scenarios, selectedScenarioId]
  );

  const filteredScenarios = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return scenarios.filter(sc => {
      if (selectedCategory !== 'all' && sc.category !== selectedCategory) return false;
      if (!q) return true;
      return (
        sc.title.toLowerCase().includes(q) ||
        sc.description.toLowerCase().includes(q) ||
        sc.mitre.toLowerCase().includes(q) ||
        sc.category_label.toLowerCase().includes(q) ||
        sc.engines_tested.some(e => e.toLowerCase().includes(q)) ||
        sc.telemetry_types.some(t => t.toLowerCase().includes(q))
      );
    });
  }, [scenarios, selectedCategory, searchQuery]);

  // Derived KPI stats
  const kpiStats = useMemo(() => {
    const executedMap = new Map<string, DrillSession>();
    for (const s of sessions) {
      if (!executedMap.has(s.scenario_id) && (s.status === 'completed' || s.current_step > 0)) {
        executedMap.set(s.scenario_id, s);
      }
    }
    const completed = sessions.filter(s => s.status === 'completed');
    const passed = completed.filter(s => s.passed).length;
    const totalAlerts = sessions.reduce((acc, s) => acc + s.alerts_triggered, 0);
    const passRate = batchResult
      ? Math.round((batchResult.passed / Math.max(batchResult.total_scenarios, 1)) * 100)
      : completed.length > 0
      ? Math.round((passed / completed.length) * 100)
      : 0;
    return {
      totalScenarios: scenarios.length,
      categoriesCount: categories.length,
      executedCount: batchResult ? batchResult.total_scenarios : executedMap.size,
      passRate,
      totalAlerts: batchResult ? batchResult.total_alerts : totalAlerts,
    };
  }, [scenarios, categories, sessions, batchResult]);

  const handleSelectScenario = (sc: DrillScenario) => {
    setSelectedScenarioId(sc.id);
    setCustomHost(sc.default_host);
    setSelectedStepIdx('all');
    const existing = sessions.find(s => s.scenario_id === sc.id);
    if (existing) {
      setActiveSession(existing);
    } else if (activeSession && activeSession.scenario_id !== sc.id && activeSession.status !== 'running') {
      setActiveSession(null);
    }
  };

  const handleStart = async () => {
    if (!selectedScenario || !canExecute) return;
    if (targetType === 'agent') {
      if (!isAdmin) {
        onNotify('Solo un administrador puede ejecutar simulacros en un agente real', 'error');
        return;
      }
      const chosenAgent = selectedAgentId || onlineAgents[0]?.hostId || '';
      if (!chosenAgent) {
        onNotify('No hay ningún agente online seleccionado', 'warning');
        return;
      }
      if (!realAgentConfirmed) {
        onNotify('Marca la confirmación explícita antes de lanzar un simulacro sobre un equipo real', 'warning');
        return;
      }
      setBusyAction('start');
      try {
        const sess = await startDrillSession({
          scenario_id: selectedScenario.id,
          mode: runMode,
          speed,
          host_id: chosenAgent,
          target_type: 'agent',
          containment_mode: containmentMode,
          confirmed: true,
        });
        setActiveSession(sess);
        setSelectedStepIdx('all');
        setInspectorTab('telemetry');
        setSessions(prev => [sess, ...prev.filter(s => s.id !== sess.id)].slice(0, 50));
        onNotify(
          `Simulacro REAL "${selectedScenario.title}" iniciado en ${sess.agent_hostname || sess.host_id}`,
          'info'
        );
      } catch (err) {
        onNotify(err instanceof Error ? err.message : 'No se pudo iniciar el simulacro en agente real', 'error');
      } finally {
        setBusyAction(null);
      }
      return;
    }

    setBusyAction('start');
    try {
      const host = customHost.trim() || selectedScenario.default_host;
      const sess = await startDrillSession({
        scenario_id: selectedScenario.id,
        mode: runMode,
        speed,
        host_id: host,
        target_type: 'sim',
      });
      setActiveSession(sess);
      setSelectedStepIdx('all');
      setInspectorTab('telemetry');
      setSessions(prev => [sess, ...prev.filter(s => s.id !== sess.id)].slice(0, 50));
      onNotify(
        runMode === 'realtime'
          ? `Simulacro "${selectedScenario.title}" iniciado en tiempo real (${sess.host_id})`
          : `Simulacro "${selectedScenario.title}" listo en modo paso a paso (${sess.host_id})`,
        'info'
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'No se pudo iniciar el simulacro', 'error');
    } finally {
      setBusyAction(null);
    }
  };

  const handleCleanupSandbox = async () => {
    if (!activeSession || activeSession.target_type !== 'agent' || !isAdmin) return;
    setBusyAction('cleanup-sb');
    try {
      const res = await cleanupDrillSandbox(activeSession.id);
      onNotify(res.message || 'Sandbox temporal limpiado en el agente', 'success');
      const updated = await fetchDrillSession(activeSession.id);
      setActiveSession(updated);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error limpiando sandbox en agente', 'error');
    } finally {
      setBusyAction(null);
    }
  };

  const handleStep = async () => {
    if (!activeSession || !canExecute) return;
    setBusyAction('step');
    try {
      const updated = await stepDrillSession(activeSession.id);
      setActiveSession(updated);
      setSessions(prev => prev.map(s => s.id === updated.id ? updated : s));
      if (updated.current_step > 0) {
        setSelectedStepIdx(updated.current_step - 1);
      }
      if (updated.status === 'completed') {
        onNotify(
          updated.passed
            ? `Simulacro completado: PASS (${updated.alerts_triggered} alertas, ${updated.predictive_hits?.length || 0} hits predictivos)`
            : `Simulacro completado: FAIL`,
          updated.passed ? 'success' : 'warning'
        );
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error avanzando paso', 'error');
    } finally {
      setBusyAction(null);
    }
  };

  const handlePause = async () => {
    if (!activeSession || !canExecute) return;
    setBusyAction('pause');
    try {
      const updated = await pauseDrillSession(activeSession.id);
      setActiveSession(updated);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error pausando simulacro', 'error');
    } finally {
      setBusyAction(null);
    }
  };

  const handleResume = async () => {
    if (!activeSession || !canExecute) return;
    setBusyAction('resume');
    try {
      const updated = await resumeDrillSession(activeSession.id);
      setActiveSession(updated);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error reanudando simulacro', 'error');
    } finally {
      setBusyAction(null);
    }
  };

  const handleStop = async () => {
    if (!activeSession || !canExecute) return;
    setBusyAction('stop');
    try {
      const updated = await stopDrillSession(activeSession.id);
      setActiveSession(updated);
      onNotify('Simulacro detenido', 'warning');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error deteniendo simulacro', 'error');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRespond = async (actionType: string) => {
    if (!activeSession || !canExecute) return;
    setBusyAction(`resp-${actionType}`);
    try {
      const { session: updated, action } = await respondDrillSession(activeSession.id, {
        action_type: actionType,
        target: activeSession.host_id,
      });
      setActiveSession(updated);
      setSessions(prev => prev.map(s => s.id === updated.id ? updated : s));
      onNotify(`${action.label}: completado en ${activeSession.host_id}`, 'success');
      setInspectorTab('response');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error aplicando acción de respuesta', 'error');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunBatch = async () => {
    if (!isAdmin) return;
    setRunningBatch(true);
    try {
      const res = await runDrillBatch('all');
      setBatchResult(res);
      onNotify(
        `Batería completa finalizada: ${res.passed}/${res.total_scenarios} PASS • ${res.total_alerts} alertas reales`,
        res.failed === 0 ? 'success' : 'warning'
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error ejecutando batería completa', 'error');
    } finally {
      setRunningBatch(false);
    }
  };

  const handleCleanup = async () => {
    if (!isAdmin) return;
    if (!confirm('¿Limpiar todos los eventos, alertas e historial de sesiones de los hosts simulados SIM-*?')) return;
    setBusyAction('cleanup');
    try {
      const res = await cleanupDrillData();
      onNotify(
        `Limpieza completada: ${res.events_cleared} eventos, ${res.alerts_cleared} alertas y ${res.sessions_removed} sesiones eliminadas`,
        'success'
      );
      setActiveSession(null);
      setBatchResult(null);
      const sessRes = await fetchDrillSessions().catch(() => ({ sessions: [], count: 0 }));
      setSessions(sessRes.sessions || []);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error limpiando datos SIM-*', 'error');
    } finally {
      setBusyAction(null);
    }
  };

  // Current visible telemetry, alerts, predictive hits based on selected step
  const sessionMatchesSelected = activeSession && selectedScenario && activeSession.scenario_id === selectedScenario.id;
  const displaySession = sessionMatchesSelected ? activeSession : activeSession;

  const visibleSteps: DrillStepExecution[] = useMemo(() => {
    if (!displaySession) return [];
    if (selectedStepIdx === 'all') return displaySession.steps;
    return displaySession.steps.filter(s => s.index === selectedStepIdx);
  }, [displaySession, selectedStepIdx]);

  const visibleTelemetry: Array<DrillTelemetryItem & { stepIndex: number; stepPhase: string }> = useMemo(() => {
    const items: Array<DrillTelemetryItem & { stepIndex: number; stepPhase: string }> = [];
    for (const st of visibleSteps) {
      for (const t of st.telemetry || []) {
        items.push({ ...t, stepIndex: st.index, stepPhase: st.phase });
      }
    }
    return items;
  }, [visibleSteps]);

  const visibleAlerts = useMemo(() => {
    return visibleSteps.flatMap(st => (st.alerts || []).map(a => ({ ...a, stepIndex: st.index })));
  }, [visibleSteps]);

  const visiblePredictive = useMemo(() => {
    return visibleSteps.flatMap(st => (st.predictive_hits || []).map(h => ({ hit: h, stepIndex: st.index, title: st.title })));
  }, [visibleSteps]);

  // Pipeline phase progress calculation for the live animated visualizer
  const activeStageSet = useMemo(() => {
    const s = new Set<string>();
    if (!displaySession) return s;
    const focusStep =
      selectedStepIdx !== 'all'
        ? displaySession.steps.find(st => st.index === selectedStepIdx)
        : displaySession.steps.find(st => st.status === 'emitting' || st.status === 'analyzing') ||
          [...displaySession.steps].reverse().find(st => st.status !== 'pending');
    if (!focusStep) return s;
    if (focusStep.status === 'emitting') {
      s.add('telemetry_captured');
    } else if (focusStep.status === 'analyzing') {
      s.add('telemetry_captured');
      s.add('normalized');
      s.add('scored');
    } else {
      for (const stg of focusStep.pipeline_stages || []) {
        if (stg === 'clean_verified') {
          s.add('alert_published');
        } else {
          s.add(stg);
        }
      }
    }
    return s;
  }, [displaySession, selectedStepIdx]);

  const latestScenarioResult = (scId: string): { passed: boolean; alerts: number } | null => {
    if (batchResult) {
      const b = batchResult.results.find(r => r.scenario_id === scId);
      if (b) return { passed: b.passed, alerts: b.alerts_triggered };
    }
    const s = sessions.find(x => x.scenario_id === scId && x.status === 'completed');
    if (s) return { passed: s.passed, alerts: s.alerts_triggered };
    return null;
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-24 text-slate-400 gap-3">
        <Loader2 className="w-8 h-8 animate-spin text-emerald-500" />
        <p className="text-sm">Cargando Centro de Simulacros Interactivos...</p>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <FlaskConical className="w-7 h-7 text-emerald-400" />
            <h2 className="text-2xl font-bold text-white">Centro de Simulacros Interactivos</h2>
            <span className={`px-2.5 py-0.5 text-[11px] rounded-full border font-medium ${
              wsConnected
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                : 'bg-amber-500/15 text-amber-300 border-amber-500/30'
            }`}>
              {wsConnected ? '● Telemetría en tiempo real' : '○ Polling en vivo'}
            </span>
          </div>
          <p className="text-sm text-slate-400 mt-1">
            Laboratorio seguro en hosts aislados <code className="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300 text-xs">SIM-*</code>.
            Observa en directo cómo Sentinel captura la telemetría, evalúa cada motor y dispara alertas reales de todo tipo de amenaza.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {isAdmin && (
            <>
              <button
                onClick={handleRunBatch}
                disabled={runningBatch}
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium flex items-center gap-2 disabled:opacity-50"
              >
                {runningBatch ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
                {runningBatch ? 'Ejecutando batería...' : `Batería completa (${scenarios.length})`}
              </button>
              <button
                onClick={handleCleanup}
                disabled={busyAction === 'cleanup'}
                className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-red-900/50 text-slate-300 hover:text-red-200 border border-slate-700 text-sm flex items-center gap-1.5 disabled:opacity-50"
                title="Eliminar eventos y alertas generados en hosts SIM-*"
              >
                <Trash2 className="w-4 h-4" />
                Limpiar SIM-*
              </button>
            </>
          )}
          <button
            onClick={loadInitial}
            className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300"
            title="Refrescar catálogo y sesiones"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-3">
          <div className="text-xs text-slate-400">Amenazas en catálogo</div>
          <div className="text-2xl font-bold text-white mt-1">{kpiStats.totalScenarios}</div>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-3">
          <div className="text-xs text-slate-400">Categorías cubiertas</div>
          <div className="text-2xl font-bold text-cyan-400 mt-1">{kpiStats.categoriesCount}</div>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-3">
          <div className="text-xs text-slate-400">Simulacros ejecutados</div>
          <div className="text-2xl font-bold text-purple-400 mt-1">{kpiStats.executedCount}</div>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-3">
          <div className="text-xs text-slate-400">Tasa de detección</div>
          <div className="text-2xl font-bold text-emerald-400 mt-1">{kpiStats.passRate}%</div>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-3 col-span-2 md:col-span-1">
          <div className="text-xs text-slate-400">Alertas reales</div>
          <div className="text-2xl font-bold text-orange-400 mt-1">{kpiStats.totalAlerts}</div>
        </div>
      </div>

      {/* Batch Summary Banner */}
      {batchResult && (
        <div className={`rounded-xl border p-4 space-y-3 ${
          batchResult.failed === 0
            ? 'bg-emerald-950/30 border-emerald-700/60'
            : 'bg-amber-950/30 border-amber-700/60'
        }`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {batchResult.failed === 0
                ? <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                : <AlertTriangle className="w-5 h-5 text-amber-400" />}
              <span className="font-semibold text-white">
                Batería completa: {batchResult.passed}/{batchResult.total_scenarios} PASS
              </span>
              <span className="text-xs text-slate-300">
                • {batchResult.total_alerts} alertas reales disparadas
              </span>
            </div>
            <button
              onClick={() => setBatchResult(null)}
              className="text-xs text-slate-400 hover:text-white"
            >
              Ocultar resumen
            </button>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {batchResult.results.map(r => (
              <button
                key={r.scenario_id}
                onClick={() => {
                  const sc = scenarios.find(x => x.id === r.scenario_id);
                  if (sc) handleSelectScenario(sc);
                }}
                className={`px-2 py-1 rounded text-[11px] border flex items-center gap-1.5 ${
                  r.passed
                    ? 'bg-emerald-900/40 border-emerald-600/40 text-emerald-200 hover:bg-emerald-900/70'
                    : 'bg-red-900/40 border-red-600/40 text-red-200 hover:bg-red-900/70'
                }`}
              >
                <span>{r.passed ? '✓' : '✗'}</span>
                <span>{r.scenario_id}</span>
                <span className="opacity-75">({r.alerts_triggered})</span>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Main 2-column Interactive Lab */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left Column: Threat Catalog */}
        <div className="xl:col-span-4 space-y-3">
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-3 space-y-3">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
                placeholder="Buscar amenaza, MITRE, YARA, phishing..."
                className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto pr-1">
              <button
                onClick={() => setSelectedCategory('all')}
                className={`px-2.5 py-1 rounded-full text-[11px] border transition-colors ${
                  selectedCategory === 'all'
                    ? 'bg-emerald-600 border-emerald-500 text-white'
                    : 'bg-slate-950 border-slate-700 text-slate-300 hover:border-slate-500'
                }`}
              >
                Todas ({scenarios.length})
              </button>
              {categories.map(cat => (
                <button
                  key={cat.id}
                  onClick={() => setSelectedCategory(cat.id)}
                  className={`px-2.5 py-1 rounded-full text-[11px] border transition-colors ${
                    selectedCategory === cat.id
                      ? 'bg-emerald-600 border-emerald-500 text-white'
                      : 'bg-slate-950 border-slate-700 text-slate-300 hover:border-slate-500'
                  }`}
                >
                  {cat.label} ({cat.count})
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-2 max-h-[700px] overflow-y-auto pr-1">
            {filteredScenarios.length === 0 ? (
              <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6 text-center text-sm text-slate-400">
                No hay simulacros que coincidan con el filtro.
              </div>
            ) : (
              filteredScenarios.map(sc => {
                const Icon = categoryIcon(sc.category);
                const selected = sc.id === selectedScenario?.id;
                const prev = latestScenarioResult(sc.id);
                return (
                  <button
                    key={sc.id}
                    onClick={() => handleSelectScenario(sc)}
                    className={`w-full text-left rounded-xl p-3 border transition-all ${
                      selected
                        ? 'bg-slate-800/90 border-emerald-500/70 shadow-sm shadow-emerald-900/30'
                        : 'bg-slate-900/70 border-slate-800 hover:border-slate-600'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-start gap-2.5 min-w-0">
                        <div className={`p-1.5 rounded-lg shrink-0 ${selected ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-800 text-slate-400'}`}>
                          <Icon className="w-4 h-4" />
                        </div>
                        <div className="min-w-0">
                          <div className="text-sm font-semibold text-white leading-snug">{sc.title}</div>
                          <div className="text-[11px] text-cyan-400 mt-0.5 font-mono truncate">{sc.mitre} • {sc.target_os}</div>
                        </div>
                      </div>
                      <div className="flex flex-col items-end gap-1 shrink-0">
                        <span className={`px-1.5 py-0.5 text-[10px] rounded border uppercase font-semibold ${SEVERITY_BADGE[sc.severity] || SEVERITY_BADGE.medium}`}>
                          {sc.severity}
                        </span>
                        {prev && (
                          <span className={`px-1.5 py-0.5 text-[10px] rounded font-bold ${
                            prev.passed ? 'bg-emerald-900/60 text-emerald-300' : 'bg-red-900/60 text-red-300'
                          }`}>
                            {prev.passed ? `PASS (${prev.alerts})` : 'FAIL'}
                          </span>
                        )}
                      </div>
                    </div>
                    <p className="text-xs text-slate-400 mt-2 line-clamp-2">{sc.description}</p>
                    <div className="flex flex-wrap items-center justify-between gap-1.5 mt-2">
                      <div className="flex flex-wrap gap-1">
                        {sc.engines_tested.slice(0, 3).map(eng => (
                          <span key={eng} className="px-1.5 py-0.5 rounded bg-slate-950 border border-slate-700/80 text-[10px] text-slate-300 font-mono">
                            {eng}
                          </span>
                        ))}
                      </div>
                      <span className="text-[10px] text-slate-500">{sc.steps.length} pasos</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right Column: Live Interactive Console */}
        <div className="xl:col-span-8 space-y-4">
          {!selectedScenario ? (
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-10 text-center text-slate-400">
              Selecciona una amenaza del catálogo para comenzar.
            </div>
          ) : (
            <>
              {/* Control Bar */}
              <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`px-2 py-0.5 text-[10px] rounded border uppercase font-semibold ${SEVERITY_BADGE[selectedScenario.severity] || SEVERITY_BADGE.medium}`}>
                        {selectedScenario.severity}
                      </span>
                      <span className="text-xs text-cyan-300 font-mono">{selectedScenario.mitre}</span>
                      <span className="text-xs text-slate-500">• {selectedScenario.category_label}</span>
                    </div>
                    <h3 className="text-xl font-bold text-white mt-1">{selectedScenario.title}</h3>
                    <p className="text-xs text-slate-400 mt-1 max-w-3xl">{selectedScenario.description}</p>
                  </div>
                  {displaySession && (
                    <div className="flex flex-col items-end gap-1">
                      <span className={`px-2.5 py-1 rounded-lg text-xs font-bold border uppercase ${
                        displaySession.status === 'running'
                          ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40 animate-pulse'
                          : displaySession.status === 'completed'
                          ? (displaySession.passed
                              ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                              : 'bg-red-500/20 text-red-300 border-red-500/40')
                          : displaySession.status === 'paused'
                          ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                          : 'bg-slate-700 text-slate-300 border-slate-600'
                      }`}>
                        {displaySession.status === 'running' ? '● Ejecutando en vivo' :
                         displaySession.status === 'completed' ? (displaySession.passed ? '✓ Completado · PASS' : '✗ Completado · FAIL') :
                         displaySession.status === 'paused' ? '⏸ Pausado' : '⏹ Detenido'}
                      </span>
                      {displaySession.contained && (
                        <span className="px-2 py-0.5 rounded bg-emerald-900/50 border border-emerald-500/40 text-emerald-300 text-[10px] font-bold">
                          🛡 AMENAZA CONTENIDA
                        </span>
                      )}
                    </div>
                  )}
                </div>

                {/* Target selector (SIM-* vs Real Agent) */}
                <div className="pt-2 border-t border-slate-800 space-y-3">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => { setTargetType('sim'); setRealAgentConfirmed(false); }}
                      className={`px-3 py-2 rounded-lg text-xs font-semibold border flex items-center justify-center gap-2 transition-colors ${
                        targetType === 'sim'
                          ? 'bg-emerald-600/20 border-emerald-500 text-emerald-200'
                          : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-600'
                      }`}
                    >
                      <FlaskConical className="w-3.5 h-3.5" />
                      Entorno Aislado (SIM-*)
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setTargetType('agent');
                        if (!selectedAgentId && onlineAgents.length > 0) {
                          setSelectedAgentId(onlineAgents[0].hostId);
                        }
                      }}
                      className={`px-3 py-2 rounded-lg text-xs font-semibold border flex items-center justify-center gap-2 transition-colors ${
                        targetType === 'agent'
                          ? 'bg-orange-600/20 border-orange-500 text-orange-200'
                          : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-600'
                      }`}
                    >
                      <Server className="w-3.5 h-3.5" />
                      Agente Real ({onlineAgents.length} online)
                    </button>
                  </div>

                  {targetType === 'agent' && (
                    <div className="bg-orange-950/20 border border-orange-500/40 rounded-lg p-3 space-y-2.5 text-xs">
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        <div>
                          <label className="block text-[11px] text-orange-200/80 mb-1">Equipo objetivo (online)</label>
                          <select
                            value={selectedAgentId}
                            onChange={e => setSelectedAgentId(e.target.value)}
                            disabled={onlineAgents.length === 0}
                            className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
                          >
                            {onlineAgents.length === 0 ? (
                              <option value="">Sin agentes online</option>
                            ) : (
                              onlineAgents.map(a => (
                                <option key={a.hostId} value={a.hostId}>
                                  {a.hostname} ({a.os}) · {a.ip || a.hostId} · v{a.version || 'dev'}
                                </option>
                              ))
                            )}
                          </select>
                        </div>
                        <div>
                          <label className="block text-[11px] text-orange-200/80 mb-1">Política de prevención durante simulacro</label>
                          <select
                            value={containmentMode}
                            onChange={e => setContainmentMode(e.target.value as 'observe_only' | 'sandbox_containment')}
                            className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
                          >
                            <option value="observe_only">Solo observación (Seguro — sin auto-contención)</option>
                            <option value="sandbox_containment">Probar contención real en sandbox (cuarentena / kill PID)</option>
                          </select>
                        </div>
                      </div>
                      <label className="flex items-start gap-2 text-[11px] text-orange-100 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={realAgentConfirmed}
                          onChange={e => setRealAgentConfirmed(e.target.checked)}
                          disabled={!isAdmin}
                          className="mt-0.5 rounded border-orange-500/60"
                        />
                        <span>
                          Confirmo ejecutar probes <b>inocuos y reversibles</b> dentro del sandbox temporal{' '}
                          <code className="text-cyan-300">sentinel-drill-*</code> de este equipo real. No se ejecutarán comandos destructivos ni se aislará el host.
                        </span>
                      </label>
                      {!isAdmin && (
                        <div className="text-[11px] text-red-300">Solo los administradores pueden lanzar simulacros sobre agentes reales.</div>
                      )}
                    </div>
                  )}
                </div>

                {/* Config + Action Controls */}
                <div className="grid grid-cols-1 md:grid-cols-12 gap-3 pt-2 border-t border-slate-800 items-end">
                  <div className="md:col-span-4">
                    <label className="block text-[11px] text-slate-400 mb-1">Modo de ejecución</label>
                    <div className="grid grid-cols-2 gap-1 bg-slate-950 p-1 rounded-lg border border-slate-800">
                      <button
                        type="button"
                        onClick={() => setRunMode('realtime')}
                        className={`py-1.5 rounded text-xs font-medium transition-colors ${
                          runMode === 'realtime' ? 'bg-emerald-600 text-white' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        Tiempo real
                      </button>
                      <button
                        type="button"
                        onClick={() => setRunMode('step')}
                        className={`py-1.5 rounded text-xs font-medium transition-colors ${
                          runMode === 'step' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        Paso a paso
                      </button>
                    </div>
                  </div>

                  <div className="md:col-span-3">
                    <label className="block text-[11px] text-slate-400 mb-1">Velocidad (en vivo)</label>
                    <select
                      value={speed}
                      onChange={e => setSpeed(e.target.value as 'slow' | 'normal' | 'fast')}
                      disabled={runMode !== 'realtime'}
                      className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white disabled:opacity-50"
                    >
                      <option value="slow">Lento (2.2s / paso)</option>
                      <option value="normal">Normal (1.2s / paso)</option>
                      <option value="fast">Rápido (0.5s / paso)</option>
                    </select>
                  </div>

                  <div className="md:col-span-5">
                    <label className="block text-[11px] text-slate-400 mb-1">Host simulado (solo modo SIM-*)</label>
                    <input
                      type="text"
                      value={customHost}
                      onChange={e => setCustomHost(e.target.value)}
                      disabled={targetType === 'agent'}
                      placeholder={selectedScenario.default_host}
                      className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-cyan-300 font-mono placeholder-slate-600 disabled:opacity-40"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {canExecute ? (
                    <>
                      <button
                        onClick={handleStart}
                        disabled={
                          busyAction !== null ||
                          (targetType === 'agent' && (!isAdmin || !realAgentConfirmed || onlineAgents.length === 0))
                        }
                        className={`px-4 py-2 rounded-lg text-white text-xs font-semibold flex items-center gap-1.5 disabled:opacity-50 ${
                          targetType === 'agent' ? 'bg-orange-600 hover:bg-orange-500' : 'bg-emerald-600 hover:bg-emerald-500'
                        }`}
                      >
                        {busyAction === 'start' ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                        {targetType === 'agent'
                          ? 'Lanzar en Agente Real'
                          : displaySession && displaySession.scenario_id === selectedScenario.id
                          ? 'Reiniciar Simulacro'
                          : 'Iniciar Simulacro'}
                      </button>

                      {displaySession && (displaySession.status === 'paused' || displaySession.status === 'running') &&
                        displaySession.current_step < displaySession.total_steps && (
                        <button
                          onClick={handleStep}
                          disabled={busyAction !== null}
                          className="px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold flex items-center gap-1.5 disabled:opacity-50"
                        >
                          <SkipForward className="w-3.5 h-3.5" />
                          Siguiente paso ({displaySession.current_step + 1}/{displaySession.total_steps})
                        </button>
                      )}

                      {displaySession && displaySession.status === 'running' && (
                        <button
                          onClick={handlePause}
                          disabled={busyAction !== null}
                          className="px-3 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-medium flex items-center gap-1.5"
                        >
                          <Pause className="w-3.5 h-3.5" />
                          Pausar
                        </button>
                      )}

                      {displaySession && displaySession.status === 'paused' && displaySession.current_step < displaySession.total_steps && (
                        <button
                          onClick={handleResume}
                          disabled={busyAction !== null}
                          className="px-3 py-2 rounded-lg bg-slate-700 hover:bg-slate-600 text-white text-xs font-medium flex items-center gap-1.5"
                        >
                          <Play className="w-3.5 h-3.5" />
                          Auto-avanzar
                        </button>
                      )}

                      {displaySession && (displaySession.status === 'running' || displaySession.status === 'paused') && (
                        <button
                          onClick={handleStop}
                          disabled={busyAction !== null}
                          className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-red-900/60 border border-slate-700 text-red-300 text-xs font-medium flex items-center gap-1.5"
                        >
                          <Square className="w-3.5 h-3.5" />
                          Detener
                        </button>
                      )}
                    </>
                  ) : (
                    <div className="text-xs text-amber-300 bg-amber-950/30 border border-amber-700/40 rounded-lg px-3 py-2 flex items-center gap-2">
                      <Eye className="w-4 h-4 shrink-0" />
                      Tu rol de solo lectura permite explorar el catálogo y ver resultados, pero no iniciar simulacros.
                    </div>
                  )}

                  {displaySession && (
                    <div className="ml-auto flex flex-wrap items-center gap-3 text-xs text-slate-400">
                      <span>Host: <code className="text-cyan-300">{displaySession.host_id}</code></span>
                      <span>Eventos: <b className="text-white">{displaySession.events_sent}</b></span>
                      <span>Alertas: <b className="text-orange-400">{displaySession.alerts_triggered}</b></span>
                      <span>Max Score: <b className={displaySession.max_score >= 80 ? 'text-red-400' : displaySession.max_score >= 50 ? 'text-amber-400' : 'text-emerald-400'}>{displaySession.max_score}</b></span>
                    </div>
                  )}
                </div>
              </div>

              {/* Real Agent Sandbox Banner */}
              {displaySession && displaySession.target_type === 'agent' && (
                <div className="bg-orange-950/25 border border-orange-500/40 rounded-xl p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="space-y-0.5 min-w-0">
                    <div className="font-semibold text-orange-200 flex items-center gap-2">
                      <Server className="w-4 h-4 text-orange-400" />
                      AGENTE REAL EN VIVO · {displaySession.agent_hostname || displaySession.host_id} ({displaySession.agent_os || 'os'})
                      <span className="px-1.5 py-0.5 rounded bg-orange-500/20 border border-orange-500/40 text-[10px]">
                        {displaySession.containment_mode === 'sandbox_containment' ? 'CONTENCIÓN SANDBOX' : 'SOLO OBSERVACIÓN'}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-300 font-mono truncate">
                      {displaySession.sandbox_dir ? `Sandbox: ${displaySession.sandbox_dir}` : 'Sandbox temporal pendiente...'}
                      {displaySession.sandbox_pid ? ` · Dummy PID: ${displaySession.sandbox_pid}` : ''}
                    </div>
                  </div>
                  {isAdmin && (
                    <button
                      onClick={handleCleanupSandbox}
                      disabled={busyAction === 'cleanup-sb'}
                      className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-red-900/50 border border-slate-700 text-slate-200 text-xs flex items-center gap-1.5 shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      Limpiar Sandbox
                    </button>
                  )}
                </div>
              )}

              {/* Animated Pipeline Visualizer */}
              <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-slate-300 uppercase tracking-wide flex items-center gap-1.5">
                    <Activity className="w-4 h-4 text-emerald-400" />
                    Pipeline de Detección en Vivo
                  </div>
                  {displaySession && displaySession.engines_fired && displaySession.engines_fired.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {displaySession.engines_fired.map(eng => (
                        <span key={eng} className="px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-[10px] font-mono">
                          ✓ {eng}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
                  {PIPELINE_PHASES.map((ph, idx) => {
                    const active = activeStageSet.has(ph.id);
                    const pulsing = displaySession?.status === 'running' && active && idx < 4;
                    return (
                      <div
                        key={ph.id}
                        className={`rounded-lg px-2.5 py-2 border text-center transition-all ${
                          active
                            ? 'bg-emerald-500/15 border-emerald-500/50 text-emerald-200 shadow-sm shadow-emerald-900/40'
                            : 'bg-slate-950/70 border-slate-800 text-slate-500'
                        } ${pulsing ? 'animate-pulse' : ''}`}
                      >
                        <div className="text-[11px] font-semibold leading-tight">{ph.label}</div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Interactive Kill-Chain Timeline */}
              <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-slate-300 uppercase tracking-wide flex items-center gap-1.5">
                    <Radar className="w-4 h-4 text-cyan-400" />
                    Secuencia Kill-Chain Interactiva
                  </div>
                  {displaySession && (
                    <button
                      onClick={() => setSelectedStepIdx('all')}
                      className={`text-[11px] px-2 py-0.5 rounded border ${
                        selectedStepIdx === 'all'
                          ? 'bg-cyan-600/30 border-cyan-500 text-cyan-200'
                          : 'bg-slate-950 border-slate-700 text-slate-400 hover:text-white'
                      }`}
                    >
                      Ver todos los pasos
                    </button>
                  )}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  {(displaySession && displaySession.scenario_id === selectedScenario.id
                    ? displaySession.steps
                    : selectedScenario.steps.map(st => ({
                        ...st,
                        status: 'pending' as const,
                      }))
                  ).map((st) => {
                    const stepObj = st as DrillStepExecution;
                    const isFocused = selectedStepIdx === stepObj.index;
                    const alertCount = stepObj.alerts?.length || 0;
                    const predCount = stepObj.predictive_hits?.length || 0;
                    return (
                      <button
                        key={stepObj.index}
                        onClick={() => setSelectedStepIdx(isFocused ? 'all' : stepObj.index)}
                        className={`text-left rounded-lg p-3 border transition-all ${
                          isFocused
                            ? 'bg-slate-800 border-cyan-400'
                            : stepObj.status === 'detected'
                            ? 'bg-red-950/20 border-red-500/40 hover:border-red-400'
                            : stepObj.status === 'clean'
                            ? 'bg-emerald-950/20 border-emerald-500/40 hover:border-emerald-400'
                            : stepObj.status === 'emitting' || stepObj.status === 'analyzing'
                            ? 'bg-cyan-950/30 border-cyan-400/70 animate-pulse'
                            : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold">
                              Paso {stepObj.index + 1} · {stepObj.phase}
                            </div>
                            <div className="text-xs font-semibold text-white mt-0.5">{stepObj.title}</div>
                          </div>
                          <div className="flex items-center gap-1 shrink-0">
                            {stepObj.status === 'detected' && (
                              <span className="px-1.5 py-0.5 rounded bg-red-600/80 text-white text-[10px] font-bold">
                                {alertCount > 0 ? `${alertCount} alerta${alertCount > 1 ? 's' : ''}` : `${predCount} hit`}
                              </span>
                            )}
                            {stepObj.status === 'clean' && (
                              <span className="px-1.5 py-0.5 rounded bg-emerald-600/70 text-white text-[10px] font-bold">
                                limpio
                              </span>
                            )}
                            {(stepObj.status === 'emitting' || stepObj.status === 'analyzing') && (
                              <Loader2 className="w-3.5 h-3.5 text-cyan-400 animate-spin" />
                            )}
                            {stepObj.status === 'pending' && (
                              <span className="text-[10px] text-slate-500">pendiente</span>
                            )}
                          </div>
                        </div>
                        <p className="text-[11px] text-slate-400 mt-1 line-clamp-2">{stepObj.description}</p>
                        {stepObj.error && (
                          <div className="mt-1.5 text-[10px] text-red-300 bg-red-950/40 border border-red-800/40 rounded px-2 py-1">
                            {stepObj.error}
                          </div>
                        )}
                        {stepObj.agent_probe?.safe_equivalence_note && (
                          <div className="mt-1.5 text-[10px] text-cyan-300/90 truncate" title={stepObj.agent_probe.safe_equivalence_note}>
                            🛡 {stepObj.agent_probe.safe_equivalence_note}
                          </div>
                        )}
                        <div className="flex flex-wrap items-center justify-between gap-1 mt-2 text-[10px] font-mono">
                          <span className={`px-1.5 py-0.5 rounded border uppercase ${TELEMETRY_BADGE[stepObj.telemetry_type] || TELEMETRY_BADGE.hash}`}>
                            {stepObj.telemetry_type}
                          </span>
                          <span className="text-slate-500">{stepObj.expected_engine}{stepObj.duration_ms ? ` · ${stepObj.duration_ms}ms` : ''}</span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Inspector Tabs (Telemetry / Alerts / Predictive / Response) */}
              <div className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden">
                <div className="flex flex-wrap border-b border-slate-800 bg-slate-950/60">
                  {[
                    { id: 'telemetry', label: `Telemetría en vivo (${visibleTelemetry.length})`, icon: Terminal },
                    { id: 'alerts', label: `Alertas reales (${visibleAlerts.length})`, icon: AlertTriangle },
                    { id: 'predictive', label: `Predictivo & AI SOC (${visiblePredictive.length})`, icon: Radar },
                    { id: 'response', label: `Respuesta SOC (${displaySession?.response_actions?.length || 0})`, icon: ShieldCheck },
                  ].map(tab => {
                    const Icon = tab.icon;
                    const active = inspectorTab === tab.id;
                    return (
                      <button
                        key={tab.id}
                        onClick={() => setInspectorTab(tab.id as InspectorTab)}
                        className={`px-4 py-2.5 text-xs font-medium flex items-center gap-1.5 border-b-2 transition-colors ${
                          active
                            ? 'border-emerald-500 text-white bg-slate-900'
                            : 'border-transparent text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        <Icon className="w-3.5 h-3.5" />
                        {tab.label}
                      </button>
                    );
                  })}
                </div>

                <div className="p-4 max-h-[460px] overflow-y-auto">
                  {/* TAB: TELEMETRY */}
                  {inspectorTab === 'telemetry' && (
                    <div className="space-y-2.5">
                      {visibleTelemetry.length === 0 ? (
                        <div className="text-center py-8 text-xs text-slate-400">
                          {displaySession
                            ? 'Aún no se ha emitido telemetría en los pasos seleccionados. Pulsa "Siguiente paso" o espera al siguiente tick.'
                            : 'Pulsa "Iniciar Simulacro" para capturar y visualizar la telemetría real en tiempo real.'}
                        </div>
                      ) : (
                        visibleTelemetry.map(item => {
                          const isExpanded = Boolean(expandedJson[item.event_id]);
                          const scoreColor =
                            item.pipeline_score >= 80 ? 'bg-red-500' :
                            item.pipeline_score >= 50 ? 'bg-amber-500' :
                            item.pipeline_score >= 25 ? 'bg-cyan-500' : 'bg-emerald-500';
                          return (
                            <div key={item.event_id} className="bg-slate-950/70 border border-slate-800 rounded-lg p-3 space-y-2">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold uppercase ${TELEMETRY_BADGE[item.telemetry_type] || TELEMETRY_BADGE.hash}`}>
                                    {item.telemetry_type}
                                  </span>
                                  <span className="text-[11px] text-slate-400">Paso {item.stepIndex + 1}</span>
                                  <span className="text-xs font-medium text-white">{item.summary}</span>
                                </div>
                                <div className="flex items-center gap-2">
                                  <span className="text-[10px] font-mono text-slate-500">{item.host_id}</span>
                                  <button
                                    onClick={() => setExpandedJson(prev => ({ ...prev, [item.event_id]: !prev[item.event_id] }))}
                                    className="text-[10px] text-cyan-400 hover:text-cyan-300 flex items-center gap-0.5"
                                  >
                                    {isExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                                    JSON
                                  </button>
                                </div>
                              </div>

                              {/* Pipeline Score Bar */}
                              <div className="flex items-center gap-2">
                                <span className="text-[10px] text-slate-400 w-24 shrink-0">Score: <b className="text-white">{item.pipeline_score}</b>/100</span>
                                <div className="flex-1 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                                  <div className={`h-full ${scoreColor} transition-all duration-300`} style={{ width: `${Math.min(100, Math.max(2, item.pipeline_score))}%` }} />
                                </div>
                              </div>

                              {item.score_factors && item.score_factors.length > 0 && (
                                <div className="flex flex-wrap gap-1">
                                  {item.score_factors.map(f => (
                                    <span key={f} className="px-1.5 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-300 text-[10px] font-mono">
                                      {f}
                                    </span>
                                  ))}
                                </div>
                              )}

                              {item.fields && !isExpanded && (
                                <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-300 font-mono">
                                  {Boolean(item.fields.parent_name || item.fields.process_name) && (
                                    <span>
                                      <span className="text-slate-500">proc:</span>{' '}
                                      {item.fields.parent_name ? `${String(item.fields.parent_name)} -> ` : ''}
                                      {String(item.fields.process_name || '')}
                                    </span>
                                  )}
                                  {Boolean(item.fields.pid) && (
                                    <span><span className="text-slate-500">pid:</span> {String(item.fields.pid)}</span>
                                  )}
                                  {Boolean(item.fields.remote) && (
                                    <span><span className="text-slate-500">remote:</span> {String(item.fields.remote)}</span>
                                  )}
                                  {Boolean(item.fields.command_line) && (
                                    <span className="w-full text-slate-400 break-all">
                                      <span className="text-slate-500">cmd:</span> {String(item.fields.command_line)}
                                    </span>
                                  )}
                                  {Boolean(item.fields.file_path) && (
                                    <span className="w-full text-slate-400 break-all">
                                      <span className="text-slate-500">path:</span> {String(item.fields.file_path)}
                                    </span>
                                  )}
                                  {Boolean(item.fields.sha256) && (
                                    <span className="w-full text-slate-500 break-all">
                                      sha256: {String(item.fields.sha256)}
                                    </span>
                                  )}
                                </div>
                              )}

                              {isExpanded && (
                                <pre className="text-[10px] bg-black/50 border border-slate-800 rounded p-2.5 overflow-x-auto text-emerald-300 font-mono">
                                  {JSON.stringify(item, null, 2)}
                                </pre>
                              )}
                            </div>
                          );
                        })
                      )}
                    </div>
                  )}

                  {/* TAB: ALERTS */}
                  {inspectorTab === 'alerts' && (
                    <div className="space-y-2.5">
                      {visibleAlerts.length === 0 ? (
                        <div className="text-center py-8 text-xs text-slate-400">
                          Sin alertas reales disparadas aún para los pasos seleccionados.
                        </div>
                      ) : (
                        <>
                          {displaySession && onViewHostAlerts && (
                            <div className="flex justify-end">
                              <button
                                onClick={() => onViewHostAlerts(displaySession.host_id)}
                                className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
                              >
                                <ExternalLink className="w-3.5 h-3.5" />
                                Ver alertas de {displaySession.host_id} en Alertas
                              </button>
                            </div>
                          )}
                          {visibleAlerts.map(a => (
                            <div key={a.id} className="bg-slate-950/70 border border-red-900/50 rounded-lg p-3 space-y-1.5">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold uppercase ${SEVERITY_BADGE[a.severity] || SEVERITY_BADGE.medium}`}>
                                    {a.severity}
                                  </span>
                                  <span className="text-xs font-semibold text-white">{a.rule_title}</span>
                                </div>
                                <span className="text-[11px] font-mono text-amber-300">Score {a.score}</span>
                              </div>
                              <p className="text-xs text-slate-400">{a.description}</p>
                              <div className="flex flex-wrap gap-1.5 text-[10px] font-mono">
                                <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300">{a.rule_id}</span>
                                <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-emerald-300">engine: {a.engine}</span>
                                <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300">method: {a.detection_method}</span>
                              </div>
                            </div>
                          ))}
                        </>
                      )}
                    </div>
                  )}

                  {/* TAB: PREDICTIVE & AI SOC */}
                  {inspectorTab === 'predictive' && (
                    <div className="space-y-2">
                      {visiblePredictive.length === 0 ? (
                        <div className="text-center py-8 text-xs text-slate-400">
                          Sin detecciones predictivas registradas para los pasos seleccionados.
                        </div>
                      ) : (
                        visiblePredictive.map((p, idx) => (
                          <div key={`${p.hit}-${idx}`} className="bg-slate-950/70 border border-purple-800/40 rounded-lg p-3 flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2 text-xs text-purple-200 font-mono">
                              <Globe className="w-4 h-4 text-purple-400 shrink-0" />
                              <span>{p.hit}</span>
                            </div>
                            <span className="text-[10px] text-slate-400 shrink-0">Paso {p.stepIndex + 1}</span>
                          </div>
                        ))
                      )}
                    </div>
                  )}

                  {/* TAB: INTERACTIVE SOC RESPONSE */}
                  {inspectorTab === 'response' && (
                    <div className="space-y-4">
                      {!displaySession ? (
                        <div className="text-center py-8 text-xs text-slate-400">
                          Inicia un simulacro para practicar acciones de contención e investigación AI SOC.
                        </div>
                      ) : (
                        <>
                          <div className="text-xs text-slate-400">
                            {displaySession.target_type === 'agent' && displaySession.containment_mode === 'sandbox_containment'
                              ? <>Modo <b>Contención Real en Sandbox</b> sobre <code className="text-orange-300">{displaySession.agent_hostname || displaySession.host_id}</code>: <b>Cuarentena Archivo</b> y <b>Terminar Proceso</b> ejecutan acciones gRPC reales únicamente sobre artefactos del sandbox temporal.</>
                              : <>Practica la respuesta ante incidentes de forma 100% segura sobre <code className="text-cyan-300">{displaySession.host_id}</code>. Ningún equipo real se verá afectado.</>}
                          </div>
                          <div className="flex flex-wrap gap-2">
                            {RESPONSE_BUTTONS.map(btn => {
                              const Icon = btn.icon;
                              const isRec = selectedScenario.recommended_actions.includes(btn.id);
                              const isRealAction =
                                displaySession.target_type === 'agent' &&
                                displaySession.containment_mode === 'sandbox_containment' &&
                                ((btn.id === 'quarantine_file' && Boolean(displaySession.sandbox_file_path)) ||
                                  (btn.id === 'terminate_process' && Boolean(displaySession.sandbox_pid)));
                              return (
                                <button
                                  key={btn.id}
                                  onClick={() => handleRespond(btn.id)}
                                  disabled={!canExecute || busyAction !== null}
                                  className={`px-3 py-2 rounded-lg text-xs text-white font-medium flex items-center gap-1.5 disabled:opacity-40 transition-colors ${btn.color} ${
                                    isRec ? 'ring-2 ring-white/25' : ''
                                  }`}
                                >
                                  {busyAction === `resp-${btn.id}`
                                    ? <Loader2 className="w-3.5 h-3.5 animate-spin" />
                                    : <Icon className="w-3.5 h-3.5" />}
                                  <span>{btn.label}</span>
                                  {isRealAction && (
                                    <span className="ml-1 px-1 py-0.2 rounded bg-black/40 text-[9px] font-bold uppercase">
                                      REAL
                                    </span>
                                  )}
                                </button>
                              );
                            })}
                          </div>

                          <div className="space-y-2 pt-2 border-t border-slate-800">
                            <div className="text-[11px] font-semibold uppercase text-slate-400">Bitácora de respuestas</div>
                            {(!displaySession.response_actions || displaySession.response_actions.length === 0) ? (
                              <div className="text-xs text-slate-500">Aún no se ha ejecutado ninguna acción de respuesta.</div>
                            ) : (
                              [...displaySession.response_actions].reverse().map(act => (
                                <div key={act.id} className="bg-slate-950/70 border border-slate-800 rounded-lg p-3 space-y-1">
                                  <div className="flex items-center justify-between gap-2 text-xs">
                                    <span className="font-semibold text-emerald-300">✓ {act.label}</span>
                                    <span className="text-[10px] text-slate-500 font-mono">{act.actor}</span>
                                  </div>
                                  <p className="text-xs text-slate-300 whitespace-pre-wrap">{act.details}</p>
                                </div>
                              ))
                            )}
                          </div>
                        </>
                      )}
                    </div>
                  )}
                </div>
              </div>

              {/* Recent Sessions Selector */}
              {sessions.length > 0 && (
                <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-3 space-y-2">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase flex items-center gap-1.5">
                    <RotateCcw className="w-3.5 h-3.5" />
                    Sesiones recientes ({sessions.length})
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {sessions.slice(0, 8).map(s => (
                      <button
                        key={s.id}
                        onClick={() => {
                          setActiveSession(s);
                          setSelectedScenarioId(s.scenario_id);
                          setSelectedStepIdx('all');
                        }}
                        className={`px-2.5 py-1 rounded-lg text-[11px] border flex items-center gap-1.5 transition-colors ${
                          activeSession?.id === s.id
                            ? 'bg-emerald-900/40 border-emerald-500/60 text-emerald-200'
                            : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-white'
                        }`}
                      >
                        <span className={`w-1.5 h-1.5 rounded-full ${
                          s.status === 'running' ? 'bg-cyan-400 animate-pulse' :
                          s.status === 'completed' ? (s.passed ? 'bg-emerald-400' : 'bg-red-400') :
                          'bg-amber-400'
                        }`} />
                        <span>{s.scenario_id}</span>
                        <span className="text-slate-500">({s.alerts_triggered})</span>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
