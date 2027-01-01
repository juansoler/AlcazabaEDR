"use client";

import React, { useState, useEffect, useRef } from 'react';
import {
  Shield, ShieldCheck, Activity, AlertTriangle, Server, History, Settings,
  RefreshCw, ChevronDown, XCircle, LayoutDashboard, FileLock, Rocket, Volume2, VolumeX,
  Package, Cpu, CalendarClock, Globe, Download, Bell, Users, LogOut, KeyRound, Loader2, FlaskConical
} from 'lucide-react';
import type {
  ActionBackendStatus, ActionResult, Agent, Alert, AllowlistEntry, AuthSession, DashboardStats, DrillSession, HostGroup,
  Notification, PendingActionRequest, PreventionMode, QuarantineRecord, SecurityEvent, SetupStatus, SystemStatus,
  SystemUpdateStatus, UserAccount
} from '@/lib/types';
import {
  apiFetch, clearAuthToken, fetchCurrentUser, fetchSetupStatus, getAlertsWebSocketUrl, getAuthToken,
  loadRuntimeConfig, logoutSession, normalizeAgent, normalizeAllowlist, normalizeEvent,
  normalizeQuarantine, normalizeStats, normalizeSystemStatus, onUnauthorized
} from '@/lib/api';
import { COLORS, SEVERITY_ORDER, formatActionFeedback } from '@/lib/utils';
import { ConfirmActionModal } from '@/components/modals/ConfirmActionModal';
import { DashboardView } from '@/components/DashboardView';
import { AlertsView } from '@/components/AlertsView';
import { AgentsView } from '@/components/AgentsView';
import { EventsView } from '@/components/EventsView';
import { QuarantineView } from '@/components/QuarantineView';
import { DeployView } from '@/components/DeployView';
import { SettingsView } from '@/components/SettingsView';
import { SoftwareView } from '@/components/SoftwareView';
import { FleetResourcesView } from '@/components/FleetResourcesView';
import { MaintenanceWindowsView } from '@/components/MaintenanceWindowsView';
import { WebEmailProtectionView } from '@/components/WebEmailProtectionView';
import { VirtualPatchingView } from '@/components/VirtualPatchingView';
import { PredictiveDefenseView } from '@/components/PredictiveDefenseView';
import { ApexCommandView } from '@/components/ApexCommandView';
import { AppControlView } from '@/components/AppControlView';
import { DrillsView } from '@/components/DrillsView';
import { WazuhIntegrationView } from '@/components/WazuhIntegrationView';
import { AlertDetailModal } from '@/components/modals/AlertDetailModal';
import { EventDetailModal } from '@/components/modals/EventDetailModal';
import { ConsoleModal } from '@/components/modals/ConsoleModal';
import { EndpointManageModal } from '@/components/modals/EndpointManageModal';
import { UpdateModal } from '@/components/modals/UpdateModal';
import { NotificationsModal } from '@/components/modals/NotificationsModal';
import { SetupWizard } from '@/components/SetupWizard';
import { LoginView } from '@/components/LoginView';
import { UsersView } from '@/components/UsersView';
import { ChangePasswordModal } from '@/components/modals/ChangePasswordModal';

export default function SentinelDashboard() {
  // Estado de autenticación y asistente inicial
  const [authState, setAuthState] = useState<'loading' | 'setup' | 'login' | 'authenticated'>('loading');
  const [setupStatus, setSetupStatus] = useState<SetupStatus | null>(null);
  const [currentUser, setCurrentUser] = useState<UserAccount | null>(null);
  const [organizationName, setOrganizationName] = useState<string>('Sentinel EDR');
  const [showChangePasswordModal, setShowChangePasswordModal] = useState(false);

  // Estado de navegación
  const [activeTab, setActiveTab] = useState<'dashboard' | 'alerts' | 'agents' | 'apps' | 'appcontrol' | 'fleet' | 'preavisos' | 'protection' | 'vpatch' | 'predictive' | 'apex' | 'drills' | 'wazuh' | 'events' | 'quarantine' | 'deploy' | 'users' | 'settings'>('dashboard');
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [latestDrillUpdate, setLatestDrillUpdate] = useState<DrillSession | null>(null);

  // Estado de datos
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);
  const [updateStatus, setUpdateStatus] = useState<SystemUpdateStatus | null>(null);
  const [showUpdateModal, setShowUpdateModal] = useState(false);
  const [dismissedUpdateBanner, setDismissedUpdateBanner] = useState(false);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [groups, setGroups] = useState<HostGroup[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [quarantine, setQuarantine] = useState<QuarantineRecord[]>([]);
  const [allowlist, setAllowlist] = useState<AllowlistEntry[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [soundEnabled, setSoundEnabled] = useState(true);
  const soundEnabledRef = useRef(true);
  soundEnabledRef.current = soundEnabled;

  // Estado de selección
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [consoleAgent, setConsoleAgent] = useState<Agent | null>(null);
  const [manageAgent, setManageAgent] = useState<Agent | null>(null);
  const [pendingAction, setPendingAction] = useState<PendingActionRequest | null>(null);

  // Estado de filtros
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [hostFilter, setHostFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');

  // Estado de notificaciones
  const [notifications, setNotifications] = useState<Notification[]>([]);
  const [showNotificationsModal, setShowNotificationsModal] = useState(false);
  const [selectedNotificationId, setSelectedNotificationId] = useState<number | null>(null);
  const notificationIdRef = useRef(0);

  // Estado de acciones
  const [actionInProgress, setActionInProgress] = useState<string | null>(null);

  // Refrescar datos
  const [lastUpdate, setLastUpdate] = useState<Date | null>(null);
  const [isAutoRefreshing, setIsAutoRefreshing] = useState(true);
  const [mounted, setMounted] = useState(false);
  const [configReady, setConfigReady] = useState(false);

  // ============================================
  // EFECTOS
  // ============================================

  useEffect(() => {
    loadRuntimeConfig().finally(() => setConfigReady(true));
  }, []);

  useEffect(() => {
    onUnauthorized(() => {
      setCurrentUser(null);
      setAuthState('login');
    });
    return () => onUnauthorized(null);
  }, []);

  useEffect(() => {
    if (!configReady) return;
    let cancelled = false;

    const bootstrapAuth = async () => {
      try {
        const status = await fetchSetupStatus();
        if (cancelled) return;
        setSetupStatus(status);
        if (status.organization_name) {
          setOrganizationName(status.organization_name);
        }
        if (status.needs_setup) {
          clearAuthToken();
          setCurrentUser(null);
          setAuthState('setup');
          return;
        }
        if (getAuthToken()) {
          try {
            const me = await fetchCurrentUser();
            if (cancelled) return;
            setCurrentUser(me.user);
            if (me.organization_name) {
              setOrganizationName(me.organization_name);
            }
            setAuthState('authenticated');
            return;
          } catch {
            clearAuthToken();
          }
        }
        setCurrentUser(null);
        setAuthState('login');
      } catch {
        if (!cancelled) {
          setAuthState('login');
        }
      }
    };

    bootstrapAuth();
    return () => {
      cancelled = true;
    };
  }, [configReady]);

  useEffect(() => {
    if (!configReady || authState !== 'authenticated') return;
    fetchAllData();
  }, [configReady, authState]);

  useEffect(() => {
    if (configReady && authState === 'authenticated' && isAutoRefreshing) {
      const interval = setInterval(fetchAllData, 3000);
      return () => clearInterval(interval);
    }
  }, [configReady, authState, isAutoRefreshing]);

  useEffect(() => {
    setMounted(true);
  }, []);

  const playAlertBeep = () => {
    if (!soundEnabledRef.current || typeof window === 'undefined') return;
    try {
      const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.value = 880;
      gain.gain.value = 0.08;
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.16);
    } catch {
      // ignore audio context restrictions
    }
  };

  useEffect(() => {
    if (!configReady || authState !== 'authenticated') return;
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let closed = false;

    const connect = () => {
      try {
        ws = new WebSocket(getAlertsWebSocketUrl());
        ws.onopen = () => setWsConnected(true);
        ws.onclose = () => {
          setWsConnected(false);
          if (!closed) {
            reconnectTimer = setTimeout(connect, 4000);
          }
        };
        ws.onerror = () => {
          setWsConnected(false);
        };
        ws.onmessage = (ev) => {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'alert' && msg.payload) {
              const incoming = msg.payload as Alert;
              setAlerts(prev => {
                if (prev.some(a => a.id === incoming.id)) return prev;
                return [incoming, ...prev].slice(0, 250);
              });
              if (incoming.severity === 'critical' || incoming.severity === 'high') {
                addNotification(`Nueva alerta ${incoming.severity.toUpperCase()}: ${incoming.ruleTitle}`, 'error');
                playAlertBeep();
              } else if ((incoming.ruleId || '').startsWith('ssh/')) {
                addNotification(`Aviso SSH: ${incoming.ruleTitle}`, 'warning');
                playAlertBeep();
              }
            } else if (msg.type === 'event' && msg.payload) {
              const kind = msg.payload.kind;
              if (kind === 'alert_updated') {
                setAlerts(prev =>
                  prev.map(a =>
                    a.id === msg.payload.alert_id
                      ? { ...a, status: msg.payload.status, resolution: msg.payload.resolution }
                      : a
                  )
                );
              } else if (kind === 'agent_updated') {
                fetchAgents();
              } else if (kind === 'quarantine_updated') {
                fetchQuarantine();
              } else if (kind === 'policy_updated') {
                fetchSystemStatus();
              } else if (kind === 'update_available') {
                setDismissedUpdateBanner(false);
                fetchUpdateStatus();
                addNotification('Hay una nueva versión o actualización de firmas disponible', 'info');
              } else if (kind === 'update_status' || kind === 'signatures_updated') {
                fetchUpdateStatus();
                if (kind === 'signatures_updated') {
                  fetchSystemStatus();
                }
              } else if (kind === 'fleet_job_updated') {
                if (msg.payload.status === 'completed' || msg.payload.status === 'failed' || msg.payload.status === 'partial') {
                  addNotification(`Trabajo de software ${msg.payload.job_id}: ${msg.payload.status}`, msg.payload.status === 'completed' ? 'success' : 'warning');
                }
              } else if (kind === 'drill_session_update' && msg.payload.session) {
                setLatestDrillUpdate(msg.payload.session as DrillSession);
              }
            }
          } catch {
            // ignore malformed frame
          }
        };
      } catch {
        setWsConnected(false);
      }
    };

    connect();
    return () => {
      closed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (ws) ws.close();
    };
  }, [configReady, authState]);

  // ============================================
  // FUNCIONES DE API
  // ============================================

  const fetchAllData = async () => {
    try {
      await Promise.all([
        fetchStats(),
        fetchSystemStatus(),
        fetchUpdateStatus(),
        fetchAgents(),
        fetchGroups(),
        fetchAlerts(),
        fetchEvents(),
        fetchQuarantine(),
        fetchAllowlist(),
      ]);
      setLastUpdate(new Date());
    } catch (error) {
      console.error('Error fetching data:', error);
    }
  };

  const fetchSystemStatus = async () => {
    try {
      const response = await apiFetch('/system/status');
      if (response.ok) {
        const data = await response.json();
        setSystemStatus(normalizeSystemStatus(data));
      }
    } catch (error) {
      console.error('Error fetching system status:', error);
    }
  };

  const fetchUpdateStatus = async () => {
    try {
      const response = await apiFetch('/system/updates');
      if (response.ok) {
        const data: SystemUpdateStatus = await response.json();
        setUpdateStatus(data);
      }
    } catch {
      // ignore transient errors
    }
  };

  const handleCheckUpdates = async () => {
    const response = await apiFetch('/system/updates/check', { method: 'POST' });
    if (response.ok) {
      const data: SystemUpdateStatus = await response.json();
      setUpdateStatus(data);
      if (data.update_available || data.signatures_update_available) {
        setDismissedUpdateBanner(false);
      }
    } else {
      throw new Error('check failed');
    }
  };

  const handleTriggerServerUpdate = async () => {
    const response = await apiFetch('/system/update', { method: 'POST' });
    const data = await response.json();
    if (data.data) setUpdateStatus(data.data);
    return data;
  };

  const handleUpdateSignatures = async () => {
    const response = await apiFetch('/system/signatures/update', { method: 'POST' });
    const data = await response.json();
    if (data.data) setUpdateStatus(data.data);
    await fetchSystemStatus();
    return data;
  };

  const fetchStats = async () => {
    try {
      const response = await apiFetch('/stats');
      if (response.ok) {
        const data = await response.json();
        setStats(normalizeStats(data));
      }
    } catch (error) {
      console.error('Error fetching stats:', error);
    }
  };

  const fetchAgents = async () => {
    try {
      const response = await apiFetch('/agents');
      if (response.ok) {
        const data = await response.json();
        const normalized: Agent[] = (data.agents || []).map(normalizeAgent);
        normalized.sort((a, b) => {
          const nameCmp = a.hostname.localeCompare(b.hostname, undefined, { sensitivity: 'base' });
          if (nameCmp !== 0) return nameCmp;
          return a.hostId.localeCompare(b.hostId);
        });
        setAgents(normalized);
      }
    } catch (error) {
      console.error('Error fetching agents:', error);
    }
  };

  const fetchGroups = async () => {
    try {
      const response = await apiFetch('/fleet/groups');
      if (response.ok) {
        const data = await response.json();
        setGroups(data.groups || []);
      }
    } catch (error) {
      console.error('Error fetching groups:', error);
    }
  };

  const fetchAlerts = async () => {
    try {
      const response = await apiFetch('/alerts?limit=250');
      if (response.ok) {
        const data = await response.json();
        const nextAlerts: Alert[] = data.alerts || [];
        setAlerts(nextAlerts);
        setSelectedAlert(prev => prev ? nextAlerts.find(a => a.id === prev.id) || prev : null);
      }
    } catch (error) {
      console.error('Error fetching alerts:', error);
    }
  };

  const fetchEvents = async () => {
    try {
      const response = await apiFetch('/events?limit=50');
      if (response.ok) {
        const data = await response.json();
        setEvents((data.events || []).map(normalizeEvent));
      }
    } catch (error) {
      console.error('Error fetching events:', error);
    }
  };

  const fetchQuarantine = async () => {
    try {
      const response = await apiFetch('/quarantine');
      if (response.ok) {
        const data = await response.json();
        setQuarantine((data.quarantine || []).map(normalizeQuarantine));
      }
    } catch (error) {
      console.error('Error fetching quarantine:', error);
    }
  };

  const fetchAllowlist = async () => {
    try {
      const response = await apiFetch('/allowlist');
      if (response.ok) {
        const data = await response.json();
        setAllowlist((data.allowlist || []).map(normalizeAllowlist));
      }
    } catch (error) {
      console.error('Error fetching allowlist:', error);
    }
  };

  // ============================================
  // FUNCIONES DE ACCIONES
  // ============================================

  const executeResponseAction = async (
    alertId: string,
    actionType: string,
    targetId: string,
    targetType: string,
    hostId?: string,
    opts?: { confirmed?: boolean; dryRun?: boolean; quarantineImage?: boolean; notAfter?: number }
  ): Promise<ActionResult> => {
    const key = `${actionType}-${targetId}`;
    setActionInProgress(key);
    try {
      let path = `/alerts/${alertId}/action`;
      if (hostId) {
        path += `?host_id=${encodeURIComponent(hostId)}`;
      }

      const response = await apiFetch(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action_type: actionType,
          target_id: targetId,
          target_type: targetType,
          reason: 'Manual action by operator',
          // Sin opciones explícitas la petición es solo una simulación: una
          // acción real en un endpoint necesita siempre la confirmación del
          // operador (ConfirmActionModal).
          confirmed: opts?.confirmed ?? false,
          dry_run: opts?.dryRun ?? true,
          quarantine_image: opts?.quarantineImage ?? false,
          not_after: opts?.notAfter,
        })
      });

      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        const errMsg = data.error || data.message || 'Error ejecutando acción';
        addNotification(errMsg, 'error');
        return { status: 'error', message: errMsg };
      }

      const backendStatus = (data.status || 'failed') as ActionBackendStatus;
      const friendlyMsg = formatActionFeedback(backendStatus, data.message);

      if (backendStatus === 'completed') {
        addNotification(friendlyMsg, 'success');
        await fetchAlerts();
      } else if (backendStatus === 'sent') {
        addNotification(friendlyMsg, 'info');
      } else if (backendStatus === 'dry_run' || backendStatus === 'pending_approval') {
        addNotification(friendlyMsg, 'warning');
      } else {
        addNotification(friendlyMsg, 'error');
      }

      return {
        status: backendStatus,
        message: friendlyMsg,
        actionId: data.action_id,
        hostId: data.host_id,
      };
    } catch (error) {
      const errorMessage = `Error de red al ejecutar acción: ${error}`;
      addNotification(errorMessage, 'error');
      return { status: 'error', message: errorMessage };
    } finally {
      setActionInProgress(null);
    }
  };

  const updateAlertStatus = async (
    alertIds: string[],
    status: 'resolved' | 'dismissed' | 'new',
    resolution = ''
  ) => {
    if (alertIds.length === 0) return;
    try {
      const response = alertIds.length === 1
        ? await apiFetch(`/alerts/${alertIds[0]}/status`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ status, resolution }),
          })
        : await apiFetch('/alerts/bulk-status', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ alert_ids: alertIds, status, resolution }),
          });
      if (response.ok) {
        addNotification(
          alertIds.length === 1 ? 'Estado de alerta actualizado' : `${alertIds.length} alertas actualizadas`,
          'success'
        );
        await fetchAlerts();
      } else {
        addNotification('No se pudo actualizar el estado de la alerta', 'error');
      }
    } catch (error) {
      addNotification(`Error actualizando alerta: ${error}`, 'error');
    }
  };

  const isolateHost = async (hostId: string) => {
    setActionInProgress(`isolate-${hostId}`);
    try {
      const response = await apiFetch(`/agents/${hostId}/isolate`, { method: 'POST' });
      const data = await response.json().catch(() => ({}));
      if (response.ok && data.status === 'completed') {
        addNotification(`Host ${hostId} aislado de la red`, 'success');
        await fetchAgents();
      } else {
        addNotification(data.message || data.error || `Estado aislamiento: ${data.status}`, 'warning');
      }
    } catch (error) {
      addNotification(`Error aislando host: ${error}`, 'error');
    } finally {
      setActionInProgress(null);
    }
  };

  const unisolateHost = async (hostId: string) => {
    setActionInProgress(`unisolate-${hostId}`);
    try {
      const response = await apiFetch(`/agents/${hostId}/unisolate`, { method: 'POST' });
      const data = await response.json().catch(() => ({}));
      if (response.ok && data.status === 'completed') {
        addNotification(`Aislamiento eliminado en ${hostId}`, 'success');
        await fetchAgents();
      } else {
        addNotification(data.message || data.error || `Estado: ${data.status}`, 'warning');
      }
    } catch (error) {
      addNotification(`Error quitando aislamiento: ${error}`, 'error');
    } finally {
      setActionInProgress(null);
    }
  };

  const forceUpdateAgent = async (hostId: string) => {
    setActionInProgress(`update-${hostId}`);
    try {
      const response = await apiFetch(`/agents/${hostId}/update`, { method: 'POST' });
      const data = await response.json().catch(() => ({}));
      if (response.ok && data.status === 'completed') {
        addNotification(`Actualización aplicada en ${hostId}: ${data.message}`, 'success');
        await fetchAgents();
      } else {
        addNotification(data.message || data.error || `No se pudo actualizar (${data.status})`, 'warning');
      }
    } catch (error) {
      addNotification(`Error forzando actualización: ${error}`, 'error');
    } finally {
      setActionInProgress(null);
    }
  };

  const syncAgentRules = async (hostId: string) => {
    setActionInProgress(`rules-${hostId}`);
    try {
      const response = await apiFetch(`/agents/${hostId}/sync-rules`, { method: 'POST' });
      const data = await response.json().catch(() => ({}));
      if (response.ok && data.status === 'completed') {
        addNotification(`Firmas YARA sincronizadas en ${hostId}: ${data.message}`, 'success');
        await fetchAgents();
      } else {
        addNotification(data.message || data.error || `No se pudieron sincronizar firmas (${data.status})`, 'warning');
      }
    } catch (error) {
      addNotification(`Error sincronizando firmas: ${error}`, 'error');
    } finally {
      setActionInProgress(null);
    }
  };

  const removeFromAllowlist = async (entryId: string) => {
    try {
      const response = await apiFetch(`/allowlist/${entryId}`, { method: 'DELETE' });
      if (response.ok) {
        addNotification('Elemento eliminado de la lista blanca', 'success');
        fetchAllowlist();
      }
    } catch (error) {
      addNotification(`Error eliminando de lista blanca: ${error}`, 'error');
    }
  };

  const updatePreventionMode = async (mode: PreventionMode) => {
    setActionInProgress('prevention-policy');
    try {
      const response = await apiFetch('/policy/prevention', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      });
      const data = await response.json().catch(() => ({}));
      if (response.ok) {
        const label =
          mode === 'smart_quarantine'
            ? 'Auto-Cuarentena Inteligente'
            : mode === 'strict_containment'
            ? 'Contención Estricta'
            : 'Solo Detectar';
        addNotification(`Política actualizada: ${label}`, 'success');
        await fetchSystemStatus();
      } else {
        addNotification(data.error || 'No se pudo actualizar la política', 'error');
      }
    } catch (error) {
      addNotification(`Error actualizando política: ${error}`, 'error');
    } finally {
      setActionInProgress(null);
    }
  };

  const restoreFromQuarantine = async (quarantineId: string, targetPath: string) => {
    setActionInProgress(`restore-${quarantineId}`);
    try {
      const response = await apiFetch(`/quarantine/${quarantineId}/restore`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target_path: targetPath })
      });
      const data = await response.json().catch(() => ({}));
      if (response.ok) {
        addNotification(`Archivo restaurado: ${targetPath}`, 'success');
        fetchQuarantine();
      } else {
        addNotification(data.error || 'No se pudo restaurar el archivo', 'error');
      }
    } finally {
      setActionInProgress(null);
    }
  };

  const deleteFromQuarantine = async (quarantineId: string) => {
    if (!confirm('¿Estás seguro de eliminar este archivo permanentemente?')) return;

    setActionInProgress(`delete-${quarantineId}`);
    try {
      const response = await apiFetch(`/quarantine/${quarantineId}`, {
        method: 'DELETE'
      });
      const data = await response.json().catch(() => ({}));
      if (response.ok) {
        addNotification('Archivo eliminado permanentemente', 'success');
        fetchQuarantine();
      } else {
        addNotification(data.error || 'No se pudo eliminar el archivo', 'error');
      }
    } finally {
      setActionInProgress(null);
    }
  };

  const addToAllowlist = async (entryType: string, value: string, reason: string) => {
    try {
      const response = await apiFetch('/allowlist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ entry_type: entryType, value, reason })
      });

      if (response.ok) {
        addNotification(`Agregado a allowlist: ${value}`, 'success');
        fetchAllowlist();
      }
    } catch (error) {
      addNotification(`Error agregando a allowlist: ${error}`, 'error');
    }
  };

  // ============================================
  // UTILIDADES
  // ============================================

  const addNotification = (message: string, type: 'success' | 'error' | 'warning' | 'info') => {
    notificationIdRef.current += 1;
    const notification: Notification = {
      id: Date.now() * 1000 + (notificationIdRef.current % 1000),
      message,
      type,
      timestamp: Date.now()
    };
    setNotifications(prev => [...prev.slice(-99), notification]);
  };

  const removeNotification = (id: number) => {
    setNotifications(prev => prev.filter(n => n.id !== id));
  };

  const clearNotifications = () => {
    setNotifications([]);
    setSelectedNotificationId(null);
  };

  const openNotifications = (id: number | null = null) => {
    setSelectedNotificationId(id);
    setShowNotificationsModal(true);
  };

  // ============================================
  // FILTROS
  // ============================================

  const filteredAlerts = alerts.filter(alert => {
    if (severityFilter !== 'all' && alert.severity !== severityFilter) return false;
    if (hostFilter !== 'all' && alert.hostId !== hostFilter) return false;
    if (searchQuery) {
      const query = searchQuery.toLowerCase();
      return (
        alert.ruleTitle.toLowerCase().includes(query) ||
        alert.description.toLowerCase().includes(query) ||
        alert.hostId.toLowerCase().includes(query)
      );
    }
    return true;
  });

  const sortedAlerts = [...filteredAlerts].sort((a, b) => {
    const severityDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (severityDiff !== 0) return severityDiff;
    return b.timestamp - a.timestamp;
  });

  const alertStats = {
    critical: alerts.filter(a => a.severity === 'critical').length,
    high: alerts.filter(a => a.severity === 'high').length,
    medium: alerts.filter(a => a.severity === 'medium').length,
    low: alerts.filter(a => a.severity === 'low').length,
  };

  const urgentActiveCount = alerts.filter(
    a => (a.severity === 'critical' || a.severity === 'high') && (!a.status || a.status === 'new')
  ).length;

  const pieData = [
    { name: 'Critical', value: alertStats.critical, color: COLORS.critical },
    { name: 'High', value: alertStats.high, color: COLORS.high },
    { name: 'Medium', value: alertStats.medium, color: COLORS.medium },
    { name: 'Low', value: alertStats.low, color: COLORS.low },
  ];

  const handleAuthSuccess = (session: AuthSession) => {
    setCurrentUser(session.user);
    if (session.setup?.organization_name) {
      setOrganizationName(session.setup.organization_name);
    }
    setAuthState('authenticated');
    setActiveTab('dashboard');
  };

  const handleLogout = async () => {
    await logoutSession();
    setCurrentUser(null);
    setAuthState('login');
  };

  // ============================================
  // RENDER
  // ============================================

  if (authState === 'loading') {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-200 flex items-center justify-center">
        <div className="flex flex-col items-center gap-3">
          <Loader2 className="w-8 h-8 text-emerald-500 animate-spin" />
          <p className="text-sm text-slate-400">Cargando Sentinel EDR...</p>
        </div>
      </div>
    );
  }

  if (authState === 'setup' && setupStatus) {
    return <SetupWizard status={setupStatus} onComplete={handleAuthSuccess} />;
  }

  if (authState !== 'authenticated' || !currentUser) {
    return <LoginView organizationName={organizationName} onLogin={handleAuthSuccess} />;
  }

  const roleBadgeLabel =
    currentUser.role === 'admin'
      ? 'Admin'
      : currentUser.role === 'analyst'
      ? 'Analista'
      : 'Solo lectura';

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans">
      {/* Header */}
      <header className="bg-slate-900 border-b border-slate-700 px-4 py-3 flex items-center justify-between sticky top-0 z-50">
        <div className="flex items-center gap-3">
          <Shield className="w-8 h-8 text-emerald-500" />
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-bold text-white">Sentinel EDR</h1>
              <button
                onClick={() => {
                  if (!updateStatus) {
                    fetchUpdateStatus();
                  }
                  setShowUpdateModal(true);
                }}
                title="Comprobar actualizaciones y firmas"
                className={`px-2 py-0.5 text-xs font-mono border rounded transition-colors flex items-center gap-1.5 ${
                  updateStatus && (updateStatus.update_available || updateStatus.signatures_update_available)
                    ? 'bg-emerald-500/30 text-emerald-200 border-emerald-400/60 hover:bg-emerald-500/40'
                    : 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30 hover:bg-emerald-500/30'
                }`}
              >
                {systemStatus?.serverVersion || stats?.serverVersion || process.env.NEXT_PUBLIC_UI_VERSION || 'dev'}
                {updateStatus && (updateStatus.update_available || updateStatus.signatures_update_available) && (
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-300 animate-pulse" />
                )}
              </button>
              <span className={`px-2 py-0.5 text-[11px] rounded-full border ${
                wsConnected
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                  : 'bg-amber-500/15 text-amber-300 border-amber-500/30'
              }`}>
                {wsConnected ? '● En vivo' : '○ Polling'}
              </span>
            </div>
            <p className="text-xs text-slate-400">
              {organizationName && organizationName !== 'Sentinel EDR'
                ? organizationName
                : 'Endpoint Detection & Response'}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2 px-3 py-1.5 bg-slate-800 rounded-lg">
            <Activity className="w-4 h-4 text-emerald-500" />
            <span className="text-sm">
              {stats?.agentsConnected || 0} agentes activos
            </span>
          </div>

          <div className="flex items-center gap-2 px-3 py-1.5 bg-slate-800 rounded-lg">
            <AlertTriangle className="w-4 h-4 text-orange-500" />
            <span className="text-sm">
              {stats?.alertsGenerated || 0} alertas
            </span>
          </div>

          <button
            onClick={() => openNotifications(null)}
            className="relative p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 transition-colors"
            title="Ver todas las notificaciones"
            aria-label="Ver todas las notificaciones"
          >
            <Bell className="w-5 h-5" />
            {notifications.length > 0 && (
              <span className="absolute -top-1 -right-1 min-w-[18px] h-[18px] px-1 rounded-full bg-emerald-600 text-white text-[10px] font-semibold flex items-center justify-center">
                {notifications.length > 99 ? '99+' : notifications.length}
              </span>
            )}
          </button>

          <button
            onClick={() => setSoundEnabled(!soundEnabled)}
            className={`p-2 rounded-lg transition-colors ${soundEnabled ? 'bg-slate-800 text-emerald-400' : 'bg-slate-800 text-slate-500'}`}
            title={soundEnabled ? 'Sonido de alertas activado' : 'Sonido silenciado'}
          >
            {soundEnabled ? <Volume2 className="w-5 h-5" /> : <VolumeX className="w-5 h-5" />}
          </button>

          <button
            onClick={() => setIsAutoRefreshing(!isAutoRefreshing)}
            className={`p-2 rounded-lg transition-colors ${
              isAutoRefreshing ? 'bg-emerald-600' : 'bg-slate-700'
            }`}
            title={isAutoRefreshing ? 'Auto-refresco activado' : 'Auto-refresco pausado'}
          >
            <RefreshCw className={`w-5 h-5 ${isAutoRefreshing ? 'animate-spin' : ''}`} />
          </button>

          <button
            onClick={fetchAllData}
            className="p-2 bg-slate-700 rounded-lg hover:bg-slate-600 transition-colors"
            title="Refrescar ahora"
          >
            <RefreshCw className="w-5 h-5" />
          </button>

          {mounted && lastUpdate && (
            <span className="text-xs text-slate-500 hidden xl:inline">
              Actualizado: {lastUpdate.toLocaleTimeString()}
            </span>
          )}

          <div className="flex items-center gap-2 pl-2 border-l border-slate-700">
            <div className="hidden md:flex flex-col items-end leading-tight">
              <span className="text-xs font-medium text-slate-200">{currentUser.display_name || currentUser.username}</span>
              <span className={`text-[10px] px-1.5 py-0.2 rounded border ${
                currentUser.role === 'admin'
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                  : currentUser.role === 'analyst'
                  ? 'bg-blue-500/15 text-blue-300 border-blue-500/30'
                  : 'bg-slate-800 text-slate-300 border-slate-600'
              }`}>
                {roleBadgeLabel}
              </span>
            </div>
            <button
              onClick={() => setShowChangePasswordModal(true)}
              className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 transition-colors"
              title="Cambiar mi contraseña"
              aria-label="Cambiar mi contraseña"
            >
              <KeyRound className="w-4 h-4" />
            </button>
            <button
              onClick={handleLogout}
              className="p-2 rounded-lg bg-slate-800 hover:bg-red-900/50 text-slate-300 hover:text-red-300 transition-colors"
              title="Cerrar sesión"
              aria-label="Cerrar sesión"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </header>

      <div className="flex">
        {/* Sidebar */}
        <aside className={`${sidebarOpen ? 'w-64' : 'w-16'} bg-slate-900 border-r border-slate-700 transition-all duration-300 flex flex-col`}>
          <button
            onClick={() => setSidebarOpen(!sidebarOpen)}
            className="p-4 hover:bg-slate-800 transition-colors flex items-center justify-center"
          >
            {sidebarOpen ? <ChevronDown className="w-5 h-5 rotate-90" /> : <ChevronDown className="w-5 h-5 -rotate-90" />}
          </button>

          <nav className="flex-1 px-2 space-y-1">
            {[
              { id: 'dashboard', icon: LayoutDashboard, label: 'Dashboard' },
              { id: 'alerts', icon: AlertTriangle, label: 'Alertas' },
              { id: 'agents', icon: Server, label: 'Agentes' },
              { id: 'apps', icon: Package, label: 'Gestión de Apps' },
              { id: 'fleet', icon: Cpu, label: 'Grupos y Recursos' },
              { id: 'preavisos', icon: CalendarClock, label: 'Preavisos y UEBA' },
              { id: 'protection', icon: Globe, label: 'Web y Correo' },
              { id: 'vpatch', icon: ShieldCheck, label: 'Escudo CVE' },
              { id: 'predictive', icon: Activity, label: 'Defensa Predictiva' },
              { id: 'apex', icon: ShieldCheck, label: 'Apex Command v2' },
              { id: 'appcontrol', icon: Shield, label: 'Control de Apps' },
              { id: 'drills', icon: FlaskConical, label: 'Simulacros' },
              { id: 'wazuh', icon: Shield, label: 'Wazuh SIEM/XDR' },
              { id: 'events', icon: History, label: 'Eventos' },
              { id: 'quarantine', icon: FileLock, label: 'Cuarentena' },
              { id: 'deploy', icon: Rocket, label: 'Desplegar' },
              ...(currentUser.role === 'admin' ? [{ id: 'users', icon: Users, label: 'Usuarios' }] : []),
              { id: 'settings', icon: Settings, label: 'Configuración' },
            ].map(item => (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id as typeof activeTab)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg transition-colors ${
                  activeTab === item.id
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-400 hover:bg-slate-800 hover:text-white'
                }`}
              >
                <item.icon className="w-5 h-5" />
                {sidebarOpen && <span className="text-sm font-medium flex-1 text-left">{item.label}</span>}
                {sidebarOpen && item.id === 'alerts' && urgentActiveCount > 0 && (
                  <span className="px-2 py-0.5 text-xs font-semibold rounded-full bg-red-600 text-white">
                    {urgentActiveCount}
                  </span>
                )}
              </button>
            ))}
          </nav>

          {/* Notifications Panel */}
          <div className="border-t border-slate-700 p-2">
            {sidebarOpen ? (
              <div className="flex items-center justify-between mb-2 px-1">
                <button
                  onClick={() => openNotifications(null)}
                  className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white transition-colors"
                  title="Abrir panel de notificaciones"
                >
                  <Bell className="w-3.5 h-3.5" />
                  <span>Notificaciones</span>
                  {notifications.length > 0 && (
                    <span className="px-1.5 py-0.2 rounded-full bg-slate-800 text-slate-300 text-[10px] font-mono">
                      {notifications.length}
                    </span>
                  )}
                </button>
                <button
                  onClick={() => openNotifications(null)}
                  className="text-[11px] text-emerald-400 hover:text-emerald-300 transition-colors"
                >
                  Ver todas
                </button>
              </div>
            ) : (
              <button
                onClick={() => openNotifications(null)}
                className="relative w-full py-2 flex items-center justify-center rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
                title="Ver todas las notificaciones"
                aria-label="Ver todas las notificaciones"
              >
                <Bell className="w-4 h-4" />
                {notifications.length > 0 && (
                  <span className="absolute top-1 right-2 min-w-[16px] h-4 px-1 rounded-full bg-emerald-600 text-white text-[9px] font-semibold flex items-center justify-center">
                    {notifications.length > 99 ? '99+' : notifications.length}
                  </span>
                )}
              </button>
            )}
            {sidebarOpen && (
              <div className="max-h-48 overflow-y-auto space-y-1">
                {notifications.length === 0 ? (
                  <div className="px-2 py-2 text-[11px] text-slate-500">
                    Sin notificaciones
                  </div>
                ) : (
                  [...notifications].slice(-5).reverse().map(notification => (
                    <div
                      key={notification.id}
                      onClick={() => openNotifications(notification.id)}
                      title={`${notification.message}\n(Haz clic para ver completa)`}
                      className={`px-2 py-1.5 rounded text-xs flex items-start gap-2 cursor-pointer transition-opacity hover:opacity-90 ${
                        notification.type === 'success' ? 'bg-green-900/30 text-green-400' :
                        notification.type === 'error' ? 'bg-red-900/30 text-red-400' :
                        notification.type === 'warning' ? 'bg-yellow-900/30 text-yellow-400' :
                        'bg-blue-900/30 text-blue-400'
                      }`}
                    >
                      <span className="flex-1 min-w-0 line-clamp-2 break-words">{notification.message}</span>
                      <button
                        onClick={e => {
                          e.stopPropagation();
                          removeNotification(notification.id);
                        }}
                        className="opacity-50 hover:opacity-100 shrink-0 mt-0.5"
                        aria-label="Descartar notificación"
                      >
                        <XCircle className="w-3 h-3" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        </aside>

        {/* Main Content */}
        <main className="flex-1 p-6 overflow-auto">
          {/* Update / Signatures Banner */}
          {updateStatus && (updateStatus.update_available || updateStatus.signatures_update_available) && !dismissedUpdateBanner && (
            <div className="mb-4 px-4 py-3 rounded-xl bg-emerald-900/35 border border-emerald-600/60 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3 text-sm text-emerald-100">
                <Download className="w-5 h-5 text-emerald-400 shrink-0" />
                <div>
                  <span className="font-semibold">
                    {updateStatus.update_available
                      ? `Nueva versión disponible: ${updateStatus.latest_version}`
                      : 'Nuevas firmas y reglas disponibles'}
                  </span>
                  <span className="text-emerald-200/80 ml-2 text-xs">
                    {updateStatus.update_available && updateStatus.signatures_update_available
                      ? `Versión actual ${updateStatus.current_version} · También hay nuevas firmas (${updateStatus.latest_rules_sha}).`
                      : updateStatus.update_available
                      ? `Versión actual ${updateStatus.current_version}. Al actualizar el servidor, los agentes se auto-actualizan.`
                      : `Commit ${updateStatus.latest_rules_sha}${updateStatus.latest_rules_message ? `: ${updateStatus.latest_rules_message}` : ''}`}
                  </span>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setShowUpdateModal(true)}
                  className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium"
                >
                  Ver y actualizar
                </button>
                <button
                  onClick={() => setDismissedUpdateBanner(true)}
                  className="p-1 text-emerald-300/70 hover:text-white"
                  title="Ocultar aviso"
                >
                  <XCircle className="w-4 h-4" />
                </button>
              </div>
            </div>
          )}

          {/* DASHBOARD */}
          {activeTab === 'dashboard' && (
            <DashboardView
              stats={stats}
              systemStatus={systemStatus}
              agents={agents}
              alerts={alerts}
              pieData={pieData}
              onAlertClick={setSelectedAlert}
              onQuickAction={setPendingAction}
              onViewAll={() => setActiveTab('alerts')}
              onGoToAgents={() => setActiveTab('agents')}
            />
          )}

          {/* ALERTS */}
          {activeTab === 'alerts' && (
            <AlertsView
              alerts={sortedAlerts}
              agents={agents}
              onAlertClick={setSelectedAlert}
              onQuickAction={setPendingAction}
              onUpdateStatus={updateAlertStatus}
              severityFilter={severityFilter}
              setSeverityFilter={setSeverityFilter}
              hostFilter={hostFilter}
              setHostFilter={setHostFilter}
              searchQuery={searchQuery}
              setSearchQuery={setSearchQuery}
              alertStats={alertStats}
            />
          )}

          {/* AGENTS */}
          {activeTab === 'agents' && (
            <AgentsView
              agents={agents}
              groups={groups}
              serverVersion={systemStatus?.serverVersion || stats?.serverVersion}
              onAgentClick={setConsoleAgent}
              onManageAgent={setManageAgent}
              onIsolate={isolateHost}
              onUnisolate={unisolateHost}
              onForceUpdate={forceUpdateAgent}
              onSyncRules={syncAgentRules}
              onViewAlerts={(hostId) => {
                setHostFilter(hostId);
                setActiveTab('alerts');
              }}
              actionInProgress={actionInProgress}
            />
          )}

          {/* APPS */}
          {activeTab === 'apps' && (
            <SoftwareView
              agents={agents}
              groups={groups}
              onNotify={addNotification}
            />
          )}

          {/* FLEET GROUPS & RESOURCES */}
          {activeTab === 'fleet' && (
            <FleetResourcesView
              agents={agents}
              groups={groups}
              onGroupsChanged={() => {
                fetchGroups();
                fetchAgents();
              }}
              onManageAgent={setManageAgent}
              onGoToApps={() => setActiveTab('apps')}
              onNotify={addNotification}
            />
          )}

          {/* EVENTS */}
          {activeTab === 'events' && (
            <EventsView
              events={events}
              onEventClick={setSelectedEvent}
            />
          )}

          {/* QUARANTINE */}
          {activeTab === 'quarantine' && (
            <QuarantineView
              quarantine={quarantine}
              allowlist={allowlist}
              onRestore={restoreFromQuarantine}
              onDelete={deleteFromQuarantine}
              onAddToAllowlist={addToAllowlist}
              onRemoveFromAllowlist={removeFromAllowlist}
              actionInProgress={actionInProgress}
            />
          )}

          {/* DEPLOY */}
          {activeTab === 'deploy' && (
            <DeployView agents={agents} />
          )}

          {/* PREAVISOS Y UEBA */}
          {activeTab === 'preavisos' && (
            <MaintenanceWindowsView agents={agents} />
          )}

          {/* WEB & EMAIL PROTECTION */}
          {activeTab === 'protection' && (
            <WebEmailProtectionView onNotify={addNotification} />
          )}

          {/* VIRTUAL PATCHING / CVE SHIELD */}
          {activeTab === 'vpatch' && (
            <VirtualPatchingView agents={agents} onNotify={addNotification} />
          )}

          {activeTab === 'predictive' && (
            <PredictiveDefenseView agents={agents} onOpenDrills={() => setActiveTab('drills')} />
          )}
          {activeTab === 'apex' && (
            <ApexCommandView />
          )}
          {activeTab === 'appcontrol' && (
            <AppControlView agents={agents} />
          )}

          {activeTab === 'drills' && (
            <DrillsView
              agents={agents}
              currentUser={currentUser}
              wsConnected={wsConnected}
              latestDrillUpdate={latestDrillUpdate}
              onNotify={addNotification}
              onViewHostAlerts={(hId) => {
                setHostFilter(hId);
                setActiveTab('alerts');
              }}
            />
          )}

          {activeTab === 'wazuh' && (
            <WazuhIntegrationView agents={agents} currentUser={currentUser} onNotify={addNotification} />
          )}

          {/* USERS */}
          {activeTab === 'users' && currentUser.role === 'admin' && (
            <UsersView currentUser={currentUser} onNotify={addNotification} />
          )}

          {/* SETTINGS */}
          {activeTab === 'settings' && (
            <SettingsView
              stats={stats}
              systemStatus={systemStatus}
              alerts={alerts}
              onRefresh={fetchAllData}
              onUpdatePreventionMode={updatePreventionMode}
              actionInProgress={actionInProgress}
            />
          )}
        </main>
      </div>

      {/* Alert Detail Modal */}
      {selectedAlert && (
        <AlertDetailModal
          alert={selectedAlert}
          onClose={() => setSelectedAlert(null)}
          onRequestAction={setPendingAction}
          onUpdateStatus={updateAlertStatus}
          onAllowlistUpdated={fetchAllowlist}
          actionInProgress={actionInProgress}
        />
      )}

      {/* Confirm Action Modal */}
      {pendingAction && (
        <ConfirmActionModal
          request={pendingAction}
          agent={agents.find(a => a.hostId === pendingAction.hostId)}
          onClose={() => setPendingAction(null)}
          onConfirm={(opts) =>
            executeResponseAction(
              pendingAction.alertId,
              pendingAction.actionType,
              pendingAction.targetId,
              pendingAction.targetType,
              pendingAction.hostId,
              { ...opts, notAfter: pendingAction.notAfter }
            )
          }
        />
      )}

      {/* Event Detail Modal */}
      {selectedEvent && (
        <EventDetailModal
          event={selectedEvent}
          onClose={() => setSelectedEvent(null)}
          onRequestAction={setPendingAction}
        />
      )}

      {/* Console Modal */}
      {consoleAgent && (
        <ConsoleModal
          agent={consoleAgent}
          onClose={() => setConsoleAgent(null)}
        />
      )}

      {/* Endpoint Manage Modal */}
      {manageAgent && (
        <EndpointManageModal
          agent={manageAgent}
          onClose={() => setManageAgent(null)}
          onQuickAction={setPendingAction}
          onNotify={addNotification}
        />
      )}

      {/* Update & Signatures Modal */}
      {showUpdateModal && updateStatus && (
        <UpdateModal
          status={updateStatus}
          onClose={() => setShowUpdateModal(false)}
          onCheckNow={handleCheckUpdates}
          onUpdateServer={handleTriggerServerUpdate}
          onUpdateSignatures={handleUpdateSignatures}
        />
      )}

      {/* Notifications Modal */}
      {showNotificationsModal && (
        <NotificationsModal
          notifications={notifications}
          initialSelectedId={selectedNotificationId}
          onClose={() => setShowNotificationsModal(false)}
          onRemove={removeNotification}
          onClearAll={clearNotifications}
        />
      )}

      {/* Change Own Password Modal */}
      {showChangePasswordModal && (
        <ChangePasswordModal
          onClose={() => setShowChangePasswordModal(false)}
          onChanged={(session) => {
            setCurrentUser(session.user);
            setShowChangePasswordModal(false);
            addNotification('Tu contraseña se ha actualizado correctamente', 'success');
          }}
        />
      )}
    </div>
  );
}
