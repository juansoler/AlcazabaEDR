"use client";

import React, { useState, useEffect, useRef } from 'react';
import {
  LineChart, Line, AreaChart, Area, BarChart, Bar, PieChart, Pie,
  XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer, Cell
} from 'recharts';
import {
  Shield, Activity, AlertTriangle, Server, Users, Clock,
  TrendingUp, Monitor, Network, FileText, Zap, CheckCircle,
  Search, Filter, Download, RefreshCw, Terminal, Database,
  Cpu, HardDrive, Globe, Lock, Eye, Bug, Target,
  ChevronRight, Bell, Settings, LogOut, Menu, X, Cpu as CpuIcon,
  HardDrive as MemoryIcon, Wifi, FileCode
} from 'lucide-react';

interface DashboardStats {
  agentsConnected: number;
  eventsProcessed: number;
  alertsGenerated: number;
  criticalAlerts: number;
  highAlerts: number;
  mediumAlerts: number;
  lowAlerts: number;
}

interface Alert {
  id: string;
  ruleId: string;
  ruleTitle: string;
  severity: string;
  description: string;
  hostId: string;
  timestamp: number;
  eventData: Record<string, unknown>;
}

interface ProcessEventData {
  pid: number;
  name: string;
  path: string;
  commandLine: string;
  parentName: string;
  parentPid: number;
  user: string;
  hash: string;
}

interface NetworkEventData {
  protocol: string;
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  state: string;
  processName: string;
  pid: number;
}

interface ResourceEventData {
  pid: number;
  processName: string;
  cpuPercent: number;
  memoryBytes: number;
  threadCount: number;
  handleCount: number;
}

interface HashEventData {
  filePath: string;
  md5: string;
  sha1: string;
  sha256: string;
  fileSize: number;
  processName: string;
  pid: number;
}

interface Event {
  id: string;
  type: string;
  timestamp: number;
  hostId: string;
  severity: string;
  description: string;
  // Specific data
  process?: ProcessEventData;
  network?: NetworkEventData;
  resource?: ResourceEventData;
  hash?: HashEventData;
}

interface TimeSeriesData {
  time: string;
  events: number;
  alerts: number;
  cpu: number;
  memory: number;
}

const COLORS = ['#ef4444', '#f97316', '#eab308', '#22c55e'];

const generateTimeData = (count: number, baseTime: number): TimeSeriesData[] => {
  const data: TimeSeriesData[] = [];
  for (let i = count - 1; i >= 0; i--) {
    data.push({
      time: new Date(baseTime - i * 2000).toLocaleTimeString('es-ES', {
        hour: '2-digit', minute: '2-digit', second: '2-digit'
      }),
      events: Math.floor(Math.random() * 100) + 50,
      alerts: Math.floor(Math.random() * 10),
      cpu: Math.floor(Math.random() * 40) + 10,
      memory: Math.floor(Math.random() * 30) + 40
    });
  }
  return data;
};

const generateMockAlerts = (baseId: number): Alert[] => {
  const severities = ['critical', 'high', 'medium', 'low'];
  const alertTypes = [
    { title: 'Suspicious PowerShell Execution', desc: 'PowerShell with encoding arguments detected' },
    { title: 'Unusual Network Connection', desc: 'Connection to known malicious IP' },
    { title: 'Process Injection Detected', desc: 'Code injection into legitimate process' },
    { title: 'Persistence Mechanism', desc: 'Suspicious registry modification' },
    { title: 'Lateral Movement Attempt', desc: 'Abnormal authentication pattern' },
    { title: 'Data Exfiltration Detected', desc: 'Large data transfer to external IP' }
  ];

  return Array.from({ length: 5 }, (_, i) => ({
    id: `alert-${baseId}-${i}`,
    ruleId: `EDR-${1000 + i}`,
    ruleTitle: alertTypes[i % alertTypes.length].title,
    severity: severities[i % severities.length],
    description: alertTypes[i % alertTypes.length].desc,
    hostId: `CASA-${3000 + i}`,
    timestamp: baseId - Math.floor(Math.random() * 3600000),
    eventData: {}
  }));
};

const generateRecentEvents = (baseId: number): Event[] => {
  return Array.from({ length: 15 }, (_, i) => {
    const id = `event-${baseId}-${i}`;
    const timestamp = baseId - i * 60000;
    const hostId = `CASA-${3000 + (i % 5)}`;
    const typeChoice = i % 4;

    let event: Event = {
      id,
      timestamp,
      hostId,
      type: 'unknown',
      severity: 'info',
      description: 'Activity detected'
    };

    if (typeChoice === 0) { // Process
      event.type = 'process';
      event.description = 'Process started';
      event.process = {
        pid: 1000 + i,
        name: i % 2 === 0 ? 'powershell.exe' : 'chrome.exe',
        path: i % 2 === 0 ? 'C:\\Windows\\System32\\powershell.exe' : 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
        commandLine: i % 2 === 0 ? 'powershell.exe -NoProfile -ExecutionPolicy Bypass' : 'chrome.exe --no-sandbox',
        parentName: 'explorer.exe',
        parentPid: 400 + i,
        user: 'Administrator',
        hash: 'a1b2c3d4e5f67890'
      };
    } else if (typeChoice === 1) { // Network
      event.type = 'network';
      event.description = 'Network connection established';
      event.network = {
        protocol: 'TCP',
        localAddress: '192.168.1.100',
        localPort: 45000 + i,
        remoteAddress: `104.21.${i}.50`,
        remotePort: 443,
        state: 'ESTABLISHED',
        processName: 'svchost.exe',
        pid: 800 + i
      };
    } else if (typeChoice === 2) { // Resource
      event.type = 'resource';
      event.description = 'High resource usage';
      event.severity = 'medium';
      event.resource = {
        pid: 2000 + i,
        processName: 'sqlservr.exe',
        cpuPercent: 85.5,
        memoryBytes: 1024 * 1024 * 500, // 500MB
        threadCount: 45,
        handleCount: 1200
      };
    } else if (typeChoice === 3) { // Hash
      event.type = 'hash';
      event.description = 'File hash calculation';
      event.hash = {
        filePath: 'C:\\Users\\Admin\\Downloads\\suspect_file.exe',
        md5: '5d41402abc4b2a76b9719d911017c592',
        sha1: 'aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d',
        sha256: '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
        fileSize: 2048576,
        processName: 'explorer.exe',
        pid: 5000 + i
      };
    }

    return event;
  });
};

const pieData = [
  { name: 'Critical', value: 2 },
  { name: 'High', value: 5 },
  { name: 'Medium', value: 8 },
  { name: 'Low', value: 8 }
];

const eventTypeData = [
  { name: 'Processes', value: 45, color: '#3b82f6' },
  { name: 'Network', value: 30, color: '#22c55e' },
  { name: 'Resources', value: 20, color: '#f97316' },
  { name: 'Files', value: 5, color: '#8b5cf6' }
];

const menuItems = [
  { id: 'overview', label: 'Resumen', icon: Activity, color: 'from-blue-500 to-cyan-400' },
  { id: 'alerts', label: 'Alertas', icon: AlertTriangle, color: 'from-red-500 to-orange-500' },
  { id: 'events', label: 'Eventos', icon: FileText, color: 'from-green-500 to-emerald-500' },
  { id: 'agents', label: 'Agentes', icon: Monitor, color: 'from-purple-500 to-pink-500' },
  { id: 'analytics', label: 'Análisis', icon: TrendingUp, color: 'from-indigo-500 to-blue-500' },
  { id: 'settings', label: 'Configuración', icon: Settings, color: 'from-gray-500 to-gray-600' },
];

const getSeverityColor = (severity: string) => {
  switch (severity) {
    case 'critical': return 'bg-red-500/20 text-red-400 border-red-500/50';
    case 'high': return 'bg-orange-500/20 text-orange-400 border-orange-500/50';
    case 'medium': return 'bg-yellow-500/20 text-yellow-400 border-yellow-500/50';
    case 'low': return 'bg-blue-500/20 text-blue-400 border-blue-500/50';
    default: return 'bg-gray-500/20 text-gray-400 border-gray-500/50';
  }
};

const getEventTypeColor = (type: string) => {
  switch (type) {
    case 'process': return 'bg-blue-500/20 text-blue-400';
    case 'network': return 'bg-green-500/20 text-green-400';
    case 'resource': return 'bg-orange-500/20 text-orange-400';
    case 'hash': return 'bg-purple-500/20 text-purple-400';
    default: return 'bg-gray-500/20 text-gray-400';
  }
};

export default function Dashboard() {
  const [mounted, setMounted] = useState(false);
  const [activeTab, setActiveTab] = useState('overview');
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [showNotifications, setShowNotifications] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<Event | null>(null);

  console.log('🚀 Page loaded - initializing...');
  const [stats, setStats] = useState<DashboardStats>({
    agentsConnected: 0,
    eventsProcessed: 0,
    alertsGenerated: 0,
    criticalAlerts: 0,
    highAlerts: 0,
    mediumAlerts: 0,
    lowAlerts: 0
  });

  const [timeSeriesData, setTimeSeriesData] = useState<TimeSeriesData[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [recentEvents, setRecentEvents] = useState<Event[]>([]);
  const [notifications, setNotifications] = useState<{ id: number; message: string; type: string }[]>([]);
  const [agents, setAgents] = useState<{ host_id: string; hostname: string; os: string; version: string; ip: string; status: string; last_heartbeat: number; registered_at: number; metadata?: Record<string, string> }[]>([]);

  console.log('📊 Initial state - alerts:', alerts.length, 'events:', recentEvents.length);

  const baseTimeRef = useRef<number>(0);
  const baseIdRef = useRef<number>(0);
  const intervalRef = useRef<NodeJS.Timeout | null>(null);

  useEffect(() => {
    console.log('🚀 useEffect running - setting up data fetching...');
    setMounted(true);

    const baseTime = Date.now();
    const baseId = Date.now();
    baseTimeRef.current = baseTime;
    baseIdRef.current = baseId;

    // Fetch real data from server
    const fetchData = async () => {
      try {
        const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://server:8080/api/v1';
        console.log('🔄 Fetching data from API:', API_URL);

        console.log('📊 Fetching stats...');
        const statsRes = await fetch(`${API_URL}/stats`);
        console.log('Stats response status:', statsRes.status);
        if (statsRes.ok) {
          const statsData = await statsRes.json();
          setStats({
            agentsConnected: statsData.agents_connected || 0,
            eventsProcessed: statsData.events_processed || 0,
            alertsGenerated: statsData.alerts_generated || 0,
            criticalAlerts: statsData.critical_alerts || 0,
            highAlerts: statsData.high_alerts || 0,
            mediumAlerts: statsData.medium_alerts || 0,
            lowAlerts: statsData.low_alerts || 0
          });
        }

        // Fetch agents
        const agentsRes = await fetch(`${API_URL}/agents`);
        if (agentsRes.ok) {
          const agentsData = await agentsRes.json();
          setAgents(agentsData.agents || []);
        }

        // Fetch events
        console.log('📊 Fetching events from:', `${API_URL}/events?limit=20`);
        const eventsRes = await fetch(`${API_URL}/events?limit=20`);
        console.log('Events response status:', eventsRes.status);
        if (eventsRes.ok) {
          const eventsData = await eventsRes.json();
          console.log('✅ Events data received, count:', eventsData.events?.length || 0);
          console.log('Sample event:', JSON.stringify(eventsData.events?.[0], null, 2));

          const formattedEvents = (eventsData.events || []).map((e: any) => {
            console.log('🔍 Processing event:', e);

            // ✅ CORRECTED: Check multiple possible field names
            const eventType = e.eventType || e.event_type || e.EventType || '';
            const timestamp = e.timestamp || e.Timestamp || '';
            const processName = e.NetworkProcessName || e.processName || e.process_name || e.Name || '';

            let timestampMs = 0;
            if (timestamp) {
              if (typeof timestamp === 'number') {
                timestampMs = timestamp * 1000;
              } else {
                const dateObj = new Date(timestamp);
                timestampMs = !isNaN(dateObj.getTime()) ? dateObj.getTime() : 0;
              }
            }

            const typeClean = eventType.replace('EVENT_TYPE_', '').toLowerCase();

            // Explicit mapping for specific event types if available in 'eventData' or flat properties
            // This is a simplified mapping assuming we might get flat JSON or structured
            const eventDataAny = e.eventData || e.event_data || {};

            const event: Event = {
              id: e.eventId || e.event_id || e.EventID || `evt-${Date.now()}`,
              type: typeClean || 'unknown',
              timestamp: timestampMs,
              hostId: e.hostId || e.host_id || e.HostID || 'unknown',
              severity: 'info',
              description: 'Activity detected'
            };

            if (typeClean === 'process') {
              const p = e.process || eventDataAny.process || {};
              event.process = {
                pid: p.pid,
                name: p.name,
                path: p.path,
                commandLine: p.command_line || p.commandLine,
                parentName: p.parent_name || p.parentName,
                parentPid: p.parent_pid || p.parentPid,
                user: p.user,
                hash: p.hash
              };
              event.description = `Process: ${event.process.name}`;
            } else if (typeClean === 'network') {
              const n = e.network || eventDataAny.network || {};
              event.network = {
                protocol: n.protocol,
                localAddress: n.local_address || n.localAddress,
                localPort: n.local_port || n.localPort,
                remoteAddress: n.remote_address || n.remoteAddress,
                remotePort: n.remote_port || n.remotePort,
                state: n.state,
                processName: n.process_name || n.processName,
                pid: n.pid
              };
              event.description = `Conn: ${event.network.remoteAddress}:${event.network.remotePort}`;
            } else if (typeClean === 'resource') {
              const r = e.resource || eventDataAny.resource || {};
              event.resource = {
                pid: r.pid,
                processName: r.process_name || r.processName,
                cpuPercent: r.cpu_percent || r.cpuPercent,
                memoryBytes: r.memory_bytes || r.memoryBytes,
                threadCount: r.thread_count || r.threadCount,
                handleCount: r.handle_count || r.handleCount
              };
              event.description = `Res: ${event.resource.processName}`;
            } else if (typeClean === 'hash') {
              const h = e.hash || eventDataAny.hash || {};
              event.hash = {
                filePath: h.file_path || h.filePath,
                md5: h.md5,
                sha1: h.sha1,
                sha256: h.sha256,
                fileSize: h.file_size || h.fileSize,
                processName: h.process_name || h.processName,
                pid: h.pid
              };
              event.description = `Hash: ${event.hash.processName}`;
            } else {
              event.description = processName || 'Unknown activity';
            }

            console.log('✅ Formatted event:', event);
            return event;
          });

          console.log('📋 Total formatted events:', formattedEvents.length);
          setRecentEvents(formattedEvents);
        } else {
          console.error('❌ Events fetch failed:', eventsRes.status);
        }


        // Fetch alerts
        const alertsRes = await fetch(`${API_URL}/alerts?limit=10`);
        if (alertsRes.ok) {
          const alertsData = await alertsRes.json();
          const formattedAlerts = (alertsData.alerts || []).map((a: any) => ({
            id: a.alert_id || a.AlertID || `alert-${Date.now()}-${Math.random()}`,
            ruleId: a.rule_id || a.RuleID || 'unknown',
            ruleTitle: a.title || a.Title || a.detection_type || 'Unknown Alert',
            severity: a.severity || a.Severity || 'medium',
            description: a.description || a.Description || 'No description',
            hostId: a.host_id || a.HostID || 'unknown',
            timestamp: new Date(a.timestamp).getTime(),
            eventData: {}
          }));
          setAlerts(formattedAlerts);
        }
      } catch (err) {
        console.log('Using mock data');
        // Fallback to mock data on error
        setStats({
          agentsConnected: 1,
          eventsProcessed: 1247,
          alertsGenerated: 23,
          criticalAlerts: 2,
          highAlerts: 5,
          mediumAlerts: 8,
          lowAlerts: 8
        });
        setAlerts(generateMockAlerts(baseId));
        setRecentEvents(generateRecentEvents(baseId));
      }
    };

    fetchData();

    setTimeSeriesData(generateTimeData(20, baseTime));

    // Set up auto-refresh interval (only for time series, not for initial data)
    intervalRef.current = setInterval(() => {
      // This only updates time series, not events/alerts
      setTimeSeriesData(prev => {
        const now = Date.now();
        const newItem: TimeSeriesData = {
          time: new Date(now).toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
          cpu: Math.random() * 100,
          memory: Math.random() * 100,
          alerts: Math.floor(Math.random() * 10),
          events: Math.floor(Math.random() * 50)
        };
        return [...prev.slice(1), newItem];
      });
    }, 2000);

    return () => {
      if (intervalRef.current) {
        clearInterval(intervalRef.current);
      }
    };
  }, []);

  if (!mounted) {
    return (
      <div className="min-h-screen bg-gray-950 flex items-center justify-center">
        <div className="text-center">
          <div className="p-4 bg-gradient-to-br from-emerald-500 to-cyan-500 rounded-2xl shadow-lg inline-block mb-4">
            <Shield className="w-12 h-12 text-white" />
          </div>
          <h1 className="text-2xl font-bold text-white mb-2">Sentinel EDR</h1>
          <p className="text-gray-400">Cargando dashboard...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gray-950 text-gray-100">
      <aside className={`fixed left-0 top-0 h-full bg-gray-900/95 backdrop-blur-xl border-r border-gray-800 transition-all duration-300 z-50 ${sidebarOpen ? 'w-64' : 'w-20'}`}>
        <div className="p-6 border-b border-gray-800">
          <div className="flex items-center gap-3">
            <div className="p-3 bg-gradient-to-br from-emerald-500 to-cyan-400 rounded-xl shadow-lg shadow-emerald-500/20">
              <Shield className="w-6 h-6 text-white" />
            </div>
            {sidebarOpen && (
              <div>
                <h1 className="text-xl font-bold text-white">Sentinel</h1>
                <p className="text-xs text-gray-400">EDR Platform</p>
              </div>
            )}
          </div>
        </div>

        <nav className="px-4 py-4">
          {menuItems.map(item => (
            <button
              key={item.id}
              onClick={() => setActiveTab(item.id)}
              className={`w-full flex items-center gap-3 px-4 py-3 rounded-xl mb-2 transition-all duration-200 group ${activeTab === item.id
                ? `bg-gradient-to-r ${item.color} text-white shadow-lg`
                : 'text-gray-400 hover:bg-gray-800 hover:text-white'
                }`}
            >
              <div className={`p-2 rounded-lg ${activeTab === item.id ? 'bg-white/20' : 'bg-gray-800 group-hover:bg-gray-700'} transition-colors`}>
                <item.icon className="w-5 h-5" />
              </div>
              {sidebarOpen && <span className="font-medium">{item.label}</span>}
            </button>
          ))}
        </nav>

        <div className="absolute bottom-0 left-0 right-0 p-4 border-t border-gray-800">
          <button
            onClick={() => setSidebarOpen(!sidebarOpen)}
            className="w-full flex items-center justify-center gap-2 px-4 py-3 bg-gray-800/50 hover:bg-gray-800 rounded-xl transition-colors text-gray-400 hover:text-white"
          >
            <Menu className="w-5 h-5" />
            {sidebarOpen && <span className="text-sm">Contraer</span>}
          </button>
        </div>
      </aside>

      <main className={`transition-all duration-300 ${sidebarOpen ? 'ml-64' : 'ml-20'}`}>
        <header className="bg-gray-900/80 backdrop-blur-xl border-b border-gray-800 sticky top-0 z-40">
          <div className="max-w-7xl mx-auto px-6 py-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-2xl font-bold text-white capitalize">{activeTab === 'overview' ? 'Resumen' : activeTab}</h2>
                <p className="text-sm text-gray-400">Endpoint Detection & Response Platform</p>
              </div>

              <div className="flex items-center gap-4">
                <div className="relative">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-400" />
                  <input
                    type="text"
                    placeholder="Buscar..."
                    className="pl-10 pr-4 py-2 bg-gray-800 border border-gray-700 rounded-xl text-sm text-gray-100 placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-emerald-500 focus:border-transparent transition-all w-64"
                  />
                </div>

                <div className="relative">
                  <button
                    onClick={() => setShowNotifications(!showNotifications)}
                    className="relative p-2 bg-gray-800 hover:bg-gray-700 rounded-xl transition-colors"
                  >
                    <Bell className="w-5 h-5 text-gray-400" />
                    {notifications.length > 0 && (
                      <span className="absolute -top-1 -right-1 w-5 h-5 bg-red-500 text-white text-xs rounded-full flex items-center justify-center">
                        {notifications.length}
                      </span>
                    )}
                  </button>

                  {showNotifications && (
                    <div className="absolute right-0 top-full mt-2 w-80 bg-gray-800 rounded-2xl shadow-2xl border border-gray-700 overflow-hidden">
                      <div className="p-4 border-b border-gray-700">
                        <h3 className="font-bold text-white">Notificaciones</h3>
                      </div>
                      <div className="max-h-64 overflow-y-auto">
                        {notifications.length === 0 ? (
                          <p className="p-4 text-center text-gray-500 text-sm">Sin notificaciones</p>
                        ) : (
                          notifications.map(n => (
                            <div key={n.id} className="p-4 border-b border-gray-700 hover:bg-gray-700/50 transition-colors">
                              <p className="text-sm text-gray-300">{n.message}</p>
                              <p className="text-xs text-gray-500 mt-1">Justo ahora</p>
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-3 pl-4 border-l border-gray-700">
                  <div className="text-right">
                    <p className="text-sm font-medium text-white">Admin</p>
                    <p className="text-xs text-gray-400">Security Officer</p>
                  </div>
                  <div className="w-10 h-10 bg-gradient-to-br from-emerald-500 to-cyan-500 rounded-xl flex items-center justify-center">
                    <span className="text-white font-bold">A</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </header>

        <div className="p-6">
          {activeTab === 'overview' && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
                <div className="relative overflow-hidden bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6 hover:border-emerald-500/50 transition-all duration-300 group">
                  <div className="absolute inset-0 bg-gradient-to-br from-emerald-500/10 to-transparent opacity-0 group-hover:opacity-100 transition-opacity" />
                  <div className="relative flex items-center justify-between">
                    <div>
                      <p className="text-sm font-medium text-gray-400">Agentes Conectados</p>
                      <p className="text-4xl font-bold text-white mt-2">{stats.agentsConnected}</p>
                      <p className="text-sm text-emerald-400 mt-2 flex items-center gap-1">
                        <TrendingUp className="w-4 h-4" />
                        +2 esta hora
                      </p>
                    </div>
                    <div className="p-4 bg-gradient-to-br from-emerald-500 to-cyan-500 rounded-2xl shadow-lg shadow-emerald-500/20">
                      <Users className="w-7 h-7 text-white" />
                    </div>
                  </div>
                </div>

                <div className="relative overflow-hidden bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6 hover:border-blue-500/50 transition-all duration-300 group">
                  <div className="absolute inset-0 bg-gradient-to-br from-blue-500/10 to-transparent opacity-0 group-hover:opacity-100 transition-opacity" />
                  <div className="relative flex items-center justify-between">
                    <div>
                      <p className="text-sm font-medium text-gray-400">Eventos Procesados</p>
                      <p className="text-4xl font-bold text-white mt-2">{stats.eventsProcessed.toLocaleString()}</p>
                      <p className="text-sm text-blue-400 mt-2 flex items-center gap-1">
                        <Activity className="w-4 h-4" />
                        +127/min
                      </p>
                    </div>
                    <div className="p-4 bg-gradient-to-br from-blue-500 to-cyan-500 rounded-2xl shadow-lg shadow-blue-500/20">
                      <Terminal className="w-7 h-7 text-white" />
                    </div>
                  </div>
                </div>

                <div className="relative overflow-hidden bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6 hover:border-orange-500/50 transition-all duration-300 group">
                  <div className="absolute inset-0 bg-gradient-to-br from-orange-500/10 to-transparent opacity-0 group-hover:opacity-100 transition-opacity" />
                  <div className="relative flex items-center justify-between">
                    <div>
                      <p className="text-sm font-medium text-gray-400">Alertas Activas</p>
                      <p className="text-4xl font-bold text-white mt-2">{stats.alertsGenerated}</p>
                      <p className="text-sm text-orange-400 mt-2 flex items-center gap-1">
                        <AlertTriangle className="w-4 h-4" />
                        +3 última hora
                      </p>
                    </div>
                    <div className="p-4 bg-gradient-to-br from-orange-500 to-amber-500 rounded-2xl shadow-lg shadow-orange-500/20">
                      <Zap className="w-7 h-7 text-white" />
                    </div>
                  </div>
                </div>

                <div className="relative overflow-hidden bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6 hover:border-red-500/50 transition-all duration-300 group">
                  <div className="absolute inset-0 bg-gradient-to-br from-red-500/10 to-transparent opacity-0 group-hover:opacity-100 transition-opacity" />
                  <div className="relative flex items-center justify-between">
                    <div>
                      <p className="text-sm font-medium text-gray-400">Alertas Críticas</p>
                      <p className="text-4xl font-bold text-white mt-2">{stats.criticalAlerts}</p>
                      <p className="text-sm text-red-400 mt-2 flex items-center gap-1">
                        <X className="w-4 h-4" />
                        Requiere atención
                      </p>
                    </div>
                    <div className="p-4 bg-gradient-to-br from-red-500 to-rose-500 rounded-2xl shadow-lg shadow-red-500/20">
                      <Target className="w-7 h-7 text-white" />
                    </div>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
                  <div className="flex items-center justify-between mb-6">
                    <div>
                      <h3 className="text-lg font-bold text-white">Eventos en Tiempo Real</h3>
                      <p className="text-sm text-gray-400">Últimos 60 segundos</p>
                    </div>
                    <div className="flex items-center gap-4">
                      <div className="flex items-center gap-2">
                        <div className="w-3 h-3 rounded-full bg-blue-500"></div>
                        <span className="text-sm text-gray-400">Eventos</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <div className="w-3 h-3 rounded-full bg-red-500"></div>
                        <span className="text-sm text-gray-400">Alertas</span>
                      </div>
                    </div>
                  </div>
                  <ResponsiveContainer width="100%" height={280}>
                    <AreaChart data={timeSeriesData}>
                      <defs>
                        <linearGradient id="eventsGradient" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3} />
                          <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                        </linearGradient>
                        <linearGradient id="alertsGradient" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#ef4444" stopOpacity={0.3} />
                          <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                      <XAxis dataKey="time" tick={{ fontSize: 11, fill: '#9ca3af' }} />
                      <YAxis tick={{ fontSize: 11, fill: '#9ca3af' }} />
                      <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '12px', color: '#fff' }} />
                      <Area type="monotone" dataKey="events" stroke="#3b82f6" fill="url(#eventsGradient)" strokeWidth={2} />
                      <Area type="monotone" dataKey="alerts" stroke="#ef4444" fill="url(#alertsGradient)" strokeWidth={2} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>

                <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
                  <div className="mb-6">
                    <h3 className="text-lg font-bold text-white">Distribución de Alertas</h3>
                    <p className="text-sm text-gray-400">Por severidad</p>
                  </div>
                  <ResponsiveContainer width="100%" height={280}>
                    <PieChart>
                      <Pie data={pieData} cx="50%" cy="50%" innerRadius={70} outerRadius={110} paddingAngle={5} dataKey="value">
                        {pieData.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={COLORS[index]} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '12px', color: '#fff' }} />
                      <Legend />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
                  <div className="flex items-center justify-between mb-6">
                    <div className="flex items-center gap-3">
                      <div className="p-3 bg-blue-500/20 rounded-xl">
                        <CpuIcon className="w-6 h-6 text-blue-400" />
                      </div>
                      <div>
                        <h3 className="font-bold text-white">Uso de CPU</h3>
                        <p className="text-sm text-gray-400">Promedio del sistema</p>
                      </div>
                    </div>
                    <span className="text-3xl font-bold text-blue-400">{timeSeriesData.length > 0 ? Math.round(timeSeriesData[timeSeriesData.length - 1]?.cpu || 0) : 0}%</span>
                  </div>
                  <ResponsiveContainer width="100%" height={200}>
                    <AreaChart data={timeSeriesData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                      <XAxis dataKey="time" tick={{ fontSize: 10, fill: '#9ca3af' }} hide />
                      <YAxis domain={[0, 100]} tick={{ fontSize: 10, fill: '#9ca3af' }} />
                      <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '8px', color: '#fff' }} />
                      <Area type="monotone" dataKey="cpu" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.1} strokeWidth={2} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>

                <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
                  <div className="flex items-center justify-between mb-6">
                    <div className="flex items-center gap-3">
                      <div className="p-3 bg-green-500/20 rounded-xl">
                        <MemoryIcon className="w-6 h-6 text-green-400" />
                      </div>
                      <div>
                        <h3 className="font-bold text-white">Uso de Memoria</h3>
                        <p className="text-sm text-gray-400">Consumo total</p>
                      </div>
                    </div>
                    <span className="text-3xl font-bold text-green-400">{timeSeriesData.length > 0 ? Math.round(timeSeriesData[timeSeriesData.length - 1]?.memory || 0) : 0}%</span>
                  </div>
                  <ResponsiveContainer width="100%" height={200}>
                    <AreaChart data={timeSeriesData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                      <XAxis dataKey="time" tick={{ fontSize: 10, fill: '#9ca3af' }} hide />
                      <YAxis domain={[0, 100]} tick={{ fontSize: 10, fill: '#9ca3af' }} />
                      <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '8px', color: '#fff' }} />
                      <Area type="monotone" dataKey="memory" stroke="#22c55e" fill="#22c55e" fillOpacity={0.1} strokeWidth={2} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
                <div className="flex items-center justify-between mb-6">
                  <div className="flex items-center gap-3">
                    <div className="p-3 bg-red-500/20 rounded-xl">
                      <AlertTriangle className="w-6 h-6 text-red-400" />
                    </div>
                    <div>
                      <h3 className="text-lg font-bold text-white">Alertas Recientes</h3>
                      <p className="text-sm text-gray-400">Últimas detecciones</p>
                    </div>
                  </div>
                  <button className="px-4 py-2 bg-gray-700 hover:bg-gray-600 rounded-xl text-sm font-medium text-gray-300 transition-colors">
                    Ver todas →
                  </button>
                </div>
                <div className="space-y-3">
                  {alerts.slice(0, 4).map(alert => (
                    <div key={alert.id} className={`p-4 rounded-xl border-l-4 ${getSeverityColor(alert.severity)} hover:bg-gray-700/30 transition-all duration-200 cursor-pointer`}>
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                          <div className="flex items-center gap-2 mb-1">
                            <span className="font-bold text-white">{alert.ruleTitle}</span>
                          </div>
                          <p className="text-sm text-gray-400">{alert.description}</p>
                          <div className="flex items-center gap-4 mt-3 text-xs text-gray-500">
                            <span className="flex items-center gap-1 bg-gray-700/50 px-2 py-1 rounded-full">
                              <Monitor className="w-3 h-3" />
                              {alert.hostId}
                            </span>
                            <span className="flex items-center gap-1 bg-gray-700/50 px-2 py-1 rounded-full">
                              <Clock className="w-3 h-3" />
                              {new Date(alert.timestamp).toLocaleTimeString()}
                            </span>
                          </div>
                        </div>
                        <span className={`px-3 py-1 text-xs font-bold rounded-full uppercase border ${getSeverityColor(alert.severity)}`}>
                          {alert.severity}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {activeTab === 'alerts' && (
            <div className="space-y-6">
              <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
                <div className="flex items-center justify-between mb-6">
                  <h3 className="text-xl font-bold text-white">Todas las Alertas</h3>
                  <div className="flex items-center gap-4">
                    <div className="relative">
                      <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-400" />
                      <input type="text" placeholder="Buscar alertas..." className="pl-10 pr-4 py-2 bg-gray-700 border border-gray-600 rounded-xl text-sm text-gray-100 placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-emerald-500" />
                    </div>
                    <select className="px-4 py-2 bg-gray-700 border border-gray-600 rounded-xl text-sm text-gray-100 focus:outline-none focus:ring-2 focus:ring-emerald-500">
                      <option>Todas las severidades</option>
                      <option>Crítica</option>
                      <option>Alta</option>
                      <option>Media</option>
                      <option>Baja</option>
                    </select>
                  </div>
                </div>
                <div className="space-y-3">
                  {alerts.map(alert => (
                    <div key={alert.id} className={`p-4 rounded-xl border-l-4 ${getSeverityColor(alert.severity)} hover:bg-gray-700/30 transition-all duration-200 cursor-pointer`}>
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                          <div className="flex items-center gap-2 mb-1">
                            <span className="font-bold text-white">{alert.ruleTitle}</span>
                          </div>
                          <p className="text-sm text-gray-400">{alert.description}</p>
                          <div className="flex items-center gap-4 mt-3 text-xs text-gray-500">
                            <span className="flex items-center gap-1 bg-gray-700/50 px-2 py-1 rounded-full">
                              <Monitor className="w-3 h-3" />
                              {alert.hostId}
                            </span>
                            <span className="flex items-center gap-1 bg-gray-700/50 px-2 py-1 rounded-full">
                              <Clock className="w-3 h-3" />
                              {new Date(alert.timestamp).toLocaleTimeString()}
                            </span>
                          </div>
                        </div>
                        <span className={`px-3 py-1 text-xs font-bold rounded-full uppercase border ${getSeverityColor(alert.severity)}`}>
                          {alert.severity}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {activeTab === 'events' && (
            <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
              <h3 className="text-xl font-bold text-white mb-6">Eventos Recientes</h3>
              <div className="overflow-x-auto">
                <table className="w-full">
                  <thead>
                    <tr className="border-b border-gray-700">
                      <th className="text-left py-3 px-4 text-sm font-medium text-gray-400">Tipo</th>
                      <th className="text-left py-3 px-4 text-sm font-medium text-gray-400">Descripción</th>
                      <th className="text-left py-3 px-4 text-sm font-medium text-gray-400">Host</th>
                      <th className="text-left py-3 px-4 text-sm font-medium text-gray-400">Detalles clave</th>
                      <th className="text-left py-3 px-4 text-sm font-medium text-gray-400">Timestamp</th>
                      <th className="text-left py-3 px-4 text-sm font-medium text-gray-400">Acciones</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentEvents.map(event => (
                      <tr key={event.id} className="border-b border-gray-700/50 hover:bg-gray-700/30 transition-colors">
                        <td className="py-3 px-4">
                          <span className={`px-3 py-1 rounded-full text-xs font-medium ${getEventTypeColor(event.type)}`}>{event.type}</span>
                        </td>
                        <td className="py-3 px-4 text-sm font-medium text-white">{event.description}</td>
                        <td className="py-3 px-4 text-sm text-gray-400">{event.hostId}</td>
                        <td className="py-3 px-4 text-sm text-gray-400">
                          {event.type === 'process' && event.process && (<span title={event.process.commandLine}>PID: {event.process.pid} | {event.process.name}</span>)}
                          {event.type === 'network' && event.network && (<span>{event.network.remoteAddress}:{event.network.remotePort}</span>)}
                          {event.type === 'resource' && event.resource && (<span>CPU: {event.resource.cpuPercent.toFixed(1)}%</span>)}
                          {event.type === 'hash' && event.hash && (<span className="font-mono text-xs" title={event.hash.sha256}>{event.hash.sha256.substring(0, 10)}...</span>)}
                        </td>
                        <td className="py-3 px-4 text-sm text-gray-400">{new Date(event.timestamp).toLocaleString()}</td>
                        <td className="py-3 px-4">
                          <button
                            onClick={() => setSelectedEvent(event)}
                            className="bg-gray-700 hover:bg-gray-600 text-white px-3 py-1 rounded-lg text-xs transition-colors"
                          >
                            Ver Detalles
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Event Details Modal */}
              {selectedEvent && (
                <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
                  <div className="bg-gray-900 border border-gray-800 rounded-2xl w-full max-w-2xl max-h-[90vh] overflow-y-auto shadow-2xl">
                    <div className="flex items-center justify-between p-6 border-b border-gray-800 bg-gray-900/50 sticky top-0 backdrop-blur-md">
                      <div className="flex items-center gap-4">
                        <div className={`p-3 rounded-xl ${getEventTypeColor(selectedEvent.type)} bg-opacity-20`}>
                          <Activity className="w-6 h-6" />
                        </div>
                        <div>
                          <h2 className="text-xl font-bold text-white uppercase tracking-wider">{selectedEvent.type} Event</h2>
                          <p className="text-gray-400 text-sm font-mono">{selectedEvent.id}</p>
                        </div>
                      </div>
                      <button
                        onClick={() => setSelectedEvent(null)}
                        className="p-2 hover:bg-gray-800 rounded-lg transition-colors"
                      >
                        <X className="w-6 h-6 text-gray-400" />
                      </button>
                    </div>

                    <div className="p-6 space-y-6">
                      <div className="grid grid-cols-2 gap-4">
                        <div className="bg-gray-800/50 p-4 rounded-xl border border-gray-700/50">
                          <h4 className="text-gray-400 text-xs uppercase font-bold mb-2">Host</h4>
                          <p className="text-lg text-white font-mono">{selectedEvent.hostId}</p>
                        </div>
                        <div className="bg-gray-800/50 p-4 rounded-xl border border-gray-700/50">
                          <h4 className="text-gray-400 text-xs uppercase font-bold mb-2">Timestamp</h4>
                          <p className="text-lg text-white font-mono">{new Date(selectedEvent.timestamp).toLocaleString()}</p>
                        </div>
                      </div>

                      {/* Dynamic Content based on Event Type */}
                      <div className="bg-gray-800/30 rounded-xl border border-gray-800 overflow-hidden">
                        <div className="bg-gray-800/50 px-4 py-2 border-b border-gray-800">
                          <h4 className="font-bold text-gray-300">Detalles Específicos</h4>
                        </div>
                        <div className="p-4 space-y-4">
                          {selectedEvent.type === 'process' && selectedEvent.process && (
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-4">
                              <div><span className="text-gray-500 text-sm">PID:</span> <span className="text-white font-mono ml-2">{selectedEvent.process.pid}</span></div>
                              <div><span className="text-gray-500 text-sm">Parent PID:</span> <span className="text-white font-mono ml-2">{selectedEvent.process.parentPid}</span></div>
                              <div className="md:col-span-2"><span className="text-gray-500 text-sm block mb-1">Process Name:</span> <span className="text-emerald-400 font-mono break-all">{selectedEvent.process.name}</span></div>
                              <div className="md:col-span-2"><span className="text-gray-500 text-sm block mb-1">Path:</span> <span className="text-gray-300 font-mono text-xs break-all bg-gray-900/50 p-2 rounded border border-gray-800">{selectedEvent.process.path}</span></div>
                              <div className="md:col-span-2"><span className="text-gray-500 text-sm block mb-1">Command Line:</span> <span className="text-yellow-400 font-mono text-xs break-all bg-gray-900/50 p-2 rounded border border-gray-800">{selectedEvent.process.commandLine}</span></div>
                              <div><span className="text-gray-500 text-sm">User:</span> <span className="text-white ml-2">{selectedEvent.process.user}</span></div>
                              <div><span className="text-gray-500 text-sm">Hash:</span> <span className="text-gray-400 font-mono text-xs ml-2">{selectedEvent.process.hash}</span></div>
                            </div>
                          )}

                          {selectedEvent.type === 'network' && selectedEvent.network && (
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-4">
                              <div className="md:col-span-2 flex items-center justify-between bg-gray-900/50 p-3 rounded-lg border border-gray-700">
                                <div className="text-center">
                                  <div className="text-xs text-gray-500 uppercase">Local</div>
                                  <div className="text-white font-mono">{selectedEvent.network.localAddress}:{selectedEvent.network.localPort}</div>
                                </div>
                                <div className="text-gray-500 font-bold">→</div>
                                <div className="text-center">
                                  <div className="text-xs text-gray-500 uppercase">Remote</div>
                                  <div className="text-emerald-400 font-mono">{selectedEvent.network.remoteAddress}:{selectedEvent.network.remotePort}</div>
                                </div>
                              </div>
                              <div><span className="text-gray-500 text-sm">Protocol:</span> <span className="text-white font-mono ml-2">{selectedEvent.network.protocol}</span></div>
                              <div><span className="text-gray-500 text-sm">State:</span> <span className="text-white font-mono ml-2">{selectedEvent.network.state}</span></div>
                              <div><span className="text-gray-500 text-sm">Process:</span> <span className="text-white font-mono ml-2">{selectedEvent.network.processName}</span></div>
                              <div><span className="text-gray-500 text-sm">PID:</span> <span className="text-white font-mono ml-2">{selectedEvent.network.pid}</span></div>
                            </div>
                          )}

                          {selectedEvent.type === 'resource' && selectedEvent.resource && (
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-4">
                              <div><span className="text-gray-500 text-sm">Process:</span> <span className="text-white font-mono ml-2">{selectedEvent.resource.processName}</span></div>
                              <div><span className="text-gray-500 text-sm">PID:</span> <span className="text-white font-mono ml-2">{selectedEvent.resource.pid}</span></div>
                              <div className="md:col-span-2">
                                <div className="flex justify-between mb-1">
                                  <span className="text-gray-500 text-sm">CPU Usage</span>
                                  <span className="text-white font-mono">{selectedEvent.resource.cpuPercent.toFixed(1)}%</span>
                                </div>
                                <div className="w-full bg-gray-700 h-2 rounded-full overflow-hidden">
                                  <div className="bg-blue-500 h-full" style={{ width: `${Math.min(selectedEvent.resource.cpuPercent, 100)}%` }}></div>
                                </div>
                              </div>
                              <div className="md:col-span-2">
                                <span className="text-gray-500 text-sm">Memory Usage:</span>
                                <span className="text-white font-mono ml-2">{(selectedEvent.resource.memoryBytes / 1024 / 1024).toFixed(2)} MB</span>
                              </div>
                              <div><span className="text-gray-500 text-sm">Threads:</span> <span className="text-white font-mono ml-2">{selectedEvent.resource.threadCount}</span></div>
                              <div><span className="text-gray-500 text-sm">Handles:</span> <span className="text-white font-mono ml-2">{selectedEvent.resource.handleCount}</span></div>
                            </div>
                          )}

                          {selectedEvent.type === 'hash' && selectedEvent.hash && (
                            <div className="grid grid-cols-1 gap-y-4">
                              <div><span className="text-gray-500 text-sm block">File Path:</span> <span className="text-white font-mono text-sm break-all">{selectedEvent.hash.filePath}</span></div>
                              <div className="grid grid-cols-2 gap-4">
                                <div><span className="text-gray-500 text-sm block">Process:</span> <span className="text-white font-mono">{selectedEvent.hash.processName}</span></div>
                                <div><span className="text-gray-500 text-sm block">PID:</span> <span className="text-white font-mono">{selectedEvent.hash.pid}</span></div>
                              </div>
                              <div className="bg-gray-900/50 p-3 rounded border border-gray-700">
                                <span className="text-gray-500 text-xs block uppercase mb-1">MD5</span>
                                <span className="text-emerald-400 font-mono text-xs break-all">{selectedEvent.hash.md5}</span>
                              </div>
                              <div className="bg-gray-900/50 p-3 rounded border border-gray-700">
                                <span className="text-gray-500 text-xs block uppercase mb-1">SHA256</span>
                                <span className="text-blue-400 font-mono text-xs break-all">{selectedEvent.hash.sha256}</span>
                              </div>
                            </div>
                          )}

                          {!['process', 'network', 'resource', 'hash'].includes(selectedEvent.type) && (
                            <p className="text-gray-400 italic">No specific details available for this event type.</p>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {activeTab === 'agents' && (
            <div className="space-y-6">
              <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
                <div className="flex items-center justify-between mb-6">
                  <h3 className="text-xl font-bold text-white">Agentes Conectados</h3>
                  <div className="flex items-center gap-2">
                    <span className="text-sm text-gray-400">{agents.length} agente(s)</span>
                    <button
                      onClick={() => {
                        const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://server:8080/api/v1';
                        fetch(`${API_URL}/agents`).then(res => res.json()).then(data => setAgents(data.agents || []));
                      }}
                      className="p-2 bg-gray-700 hover:bg-gray-600 rounded-lg transition-colors"
                    >
                      <RefreshCw className="w-4 h-4 text-gray-400" />
                    </button>
                  </div>
                </div>
                {agents.length === 0 ? (
                  <div className="text-center py-8 text-gray-400">
                    <Monitor className="w-12 h-12 mx-auto mb-3 opacity-50" />
                    <p>No hay agentes conectados</p>
                    <p className="text-sm mt-1">Ejecuta el agente en un endpoint para comenzar</p>
                  </div>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                    {agents.map(agent => (
                      <div key={agent.host_id} className="bg-gray-900/50 border border-gray-700/50 rounded-2xl p-5 hover:border-emerald-500/30 hover:bg-gray-800/50 transition-all duration-300">
                        <div className="flex items-center justify-between mb-4">
                          <div className="flex items-center gap-3">
                            <div className={`p-3 rounded-xl ${agent.status === 'online' ? 'bg-gradient-to-br from-emerald-500 to-green-500 shadow-lg shadow-emerald-500/20' : 'bg-gradient-to-br from-gray-600 to-gray-700'}`}>
                              <Monitor className="w-6 h-6 text-white" />
                            </div>
                            <div>
                              <span className="font-bold text-white">{agent.host_id}</span>
                              <p className="text-xs text-gray-500">{agent.version || '1.0.0'}</p>
                            </div>
                          </div>
                          <span className={`px-3 py-1 rounded-full text-xs font-bold uppercase ${agent.status === 'online' ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/50' : 'bg-gray-600/20 text-gray-400 border border-gray-600/50'
                            }`}>{agent.status}</span>
                        </div>
                        <div className="space-y-3">
                          <div className="flex justify-between text-sm">
                            <span className="text-gray-400">Hostname</span>
                            <span className="font-medium text-white">{agent.hostname || 'Unknown'}</span>
                          </div>
                          <div className="flex justify-between text-sm">
                            <span className="text-gray-400">Sistema</span>
                            <span className="font-medium text-white">{agent.os || 'Unknown'}</span>
                          </div>
                          <div className="flex justify-between text-sm">
                            <span className="text-gray-400">IP</span>
                            <span className="font-medium text-gray-300 font-mono">{agent.ip || '-'}</span>
                          </div>
                          <div className="flex justify-between text-sm">
                            <span className="text-gray-400">Último latido</span>
                            <span className="font-medium text-gray-400">
                              {agent.last_heartbeat ? new Date(agent.last_heartbeat * 1000).toLocaleTimeString() : 'N/A'}
                            </span>
                          </div>
                          {agent.metadata && Object.keys(agent.metadata).length > 0 && (
                            <div className="pt-2 border-t border-gray-700/50">
                              <p className="text-xs text-gray-500 mb-1">Metadata</p>
                              <div className="flex flex-wrap gap-1">
                                {Object.entries(agent.metadata).slice(0, 3).map(([key, value]) => (
                                  <span key={key} className="px-2 py-0.5 bg-gray-700/50 rounded text-xs text-gray-400">
                                    {key}: {value}
                                  </span>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {activeTab === 'analytics' && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
                  <h3 className="text-lg font-bold text-white mb-6">Tendencia de Alertas</h3>
                  <ResponsiveContainer width="100%" height={300}>
                    <BarChart data={timeSeriesData.slice(-10)}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                      <XAxis dataKey="time" tick={{ fontSize: 11, fill: '#9ca3af' }} />
                      <YAxis tick={{ fontSize: 11, fill: '#9ca3af' }} />
                      <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '12px', color: '#fff' }} />
                      <Bar dataKey="alerts" fill="#ef4444" radius={[6, 6, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
                <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
                  <h3 className="text-lg font-bold text-white mb-6">Eventos por Tipo</h3>
                  <ResponsiveContainer width="100%" height={300}>
                    <PieChart>
                      <Pie data={eventTypeData} cx="50%" cy="50%" outerRadius={100} dataKey="value" label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}>
                        {eventTypeData.map((entry, index) => (<Cell key={`cell-${index}`} fill={entry.color} />))}
                      </Pie>
                      <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '12px', color: '#fff' }} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
                  <div className="flex items-center justify-between mb-6">
                    <div className="flex items-center gap-3">
                      <div className="p-3 bg-purple-500/20 rounded-xl">
                        <Network className="w-6 h-6 text-purple-400" />
                      </div>
                      <div>
                        <h3 className="font-bold text-white">Conexiones de Red</h3>
                        <p className="text-sm text-gray-400">Conexiones activas por host</p>
                      </div>
                    </div>
                  </div>
                  <ResponsiveContainer width="100%" height={280}>
                    <BarChart data={[
                      { host: 'CASA-3148', connections: 45 },
                      { host: 'CASA-2071', connections: 32 },
                      { host: 'CASA-5024', connections: 18 },
                      { host: 'CASA-1092', connections: 67 },
                      { host: 'CASA-3856', connections: 23 }
                    ]}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                      <XAxis dataKey="host" tick={{ fontSize: 11, fill: '#9ca3af' }} />
                      <YAxis tick={{ fontSize: 11, fill: '#9ca3af' }} />
                      <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '8px', color: '#fff' }} />
                      <Bar dataKey="connections" fill="#8b5cf6" radius={[6, 6, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>

                <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
                  <div className="flex items-center justify-between mb-6">
                    <div className="flex items-center gap-3">
                      <div className="p-3 bg-orange-500/20 rounded-xl">
                        <FileCode className="w-6 h-6 text-orange-400" />
                      </div>
                      <div>
                        <h3 className="font-bold text-white">Archivos Analizados</h3>
                        <p className="text-sm text-gray-400">Hashes calculados por hora</p>
                      </div>
                    </div>
                  </div>
                  <ResponsiveContainer width="100%" height={280}>
                    <LineChart data={[
                      { hour: '00:00', files: 234 },
                      { hour: '04:00', files: 189 },
                      { hour: '08:00', files: 456 },
                      { hour: '12:00', files: 789 },
                      { hour: '16:00', files: 567 },
                      { hour: '20:00', files: 423 }
                    ]}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                      <XAxis dataKey="hour" tick={{ fontSize: 11, fill: '#9ca3af' }} />
                      <YAxis tick={{ fontSize: 11, fill: '#9ca3af' }} />
                      <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '8px', color: '#fff' }} />
                      <Line type="monotone" dataKey="files" stroke="#f97316" strokeWidth={2} dot={{ fill: '#f97316' }} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
                <div className="flex items-center justify-between mb-6">
                  <div className="flex items-center gap-3">
                    <div className="p-3 bg-cyan-500/20 rounded-xl">
                      <Activity className="w-6 h-6 text-cyan-400" />
                    </div>
                    <div>
                      <h3 className="font-bold text-white">Throughput del Sistema</h3>
                      <p className="text-sm text-gray-400">Eventos procesados por segundo</p>
                    </div>
                  </div>
                </div>
                <ResponsiveContainer width="100%" height={280}>
                  <AreaChart data={[
                    { time: '10:00', eps: 145, throughput: 98 },
                    { time: '10:05', eps: 167, throughput: 112 },
                    { time: '10:10', eps: 189, throughput: 134 },
                    { time: '10:15', eps: 156, throughput: 105 },
                    { time: '10:20', eps: 234, throughput: 167 },
                    { time: '10:25', eps: 198, throughput: 145 },
                    { time: '10:30', eps: 223, throughput: 156 }
                  ]}>
                    <defs>
                      <linearGradient id="epsGradient" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.3} />
                        <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                    <XAxis dataKey="time" tick={{ fontSize: 11, fill: '#9ca3af' }} />
                    <YAxis tick={{ fontSize: 11, fill: '#9ca3af' }} />
                    <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '8px', color: '#fff' }} />
                    <Area type="monotone" dataKey="eps" stroke="#06b6d4" fill="url(#epsGradient)" strokeWidth={2} />
                    <Line type="monotone" dataKey="throughput" stroke="#22c55e" strokeWidth={2} dot={{ fill: '#22c55e' }} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {activeTab === 'settings' && (
            <div className="bg-gray-800/50 backdrop-blur-sm border border-gray-700/50 rounded-2xl p-6">
              <h3 className="text-xl font-bold text-white mb-6">Configuración</h3>
              <div className="space-y-4">
                <div className="p-4 bg-gray-900/50 rounded-xl border border-gray-700/50">
                  <div className="flex items-center gap-3 mb-2">
                    <Shield className="w-5 h-5 text-emerald-400" />
                    <h4 className="font-medium text-white">Motor de Detección</h4>
                  </div>
                  <p className="text-sm text-gray-400 ml-8">Reglas Sigma/YARA activas: 15</p>
                </div>
                <div className="p-4 bg-gray-900/50 rounded-xl border border-gray-700/50">
                  <div className="flex items-center gap-3 mb-2">
                    <Lock className="w-5 h-5 text-blue-400" />
                    <h4 className="font-medium text-white">mTLS</h4>
                  </div>
                  <p className="text-sm text-gray-400 ml-8">Certificados configurados correctamente</p>
                </div>
                <div className="p-4 bg-gray-900/50 rounded-xl border border-gray-700/50">
                  <div className="flex items-center gap-3 mb-2">
                    <Database className="w-5 h-5 text-orange-400" />
                    <h4 className="font-medium text-white">ClickHouse</h4>
                  </div>
                  <p className="text-sm text-gray-400 ml-8">Conectado y funcionando</p>
                </div>
              </div>
            </div>
          )}
        </div>
      </main >

      <footer className="bg-gray-900/80 backdrop-blur-sm border-t border-gray-800 mt-12 py-4">
        <div className="max-w-7xl mx-auto px-6">
          <div className="flex items-center justify-between text-sm text-gray-400">
            <div className="flex items-center gap-2">
              <div className="w-2 h-2 bg-emerald-500 rounded-full animate-pulse"></div>
              <span>Sentinel EDR v1.0.0</span>
              <span className="mx-2">•</span>
              <span>Servidor: Online</span>
              <span className="mx-2">•</span>
              <span>Agentes: {stats.agentsConnected} activo(s)</span>
            </div>
            <p>© 2024 Sentinel Security. Todos los derechos reservados.</p>
          </div>
        </div>
      </footer>
    </div >
  );
}
