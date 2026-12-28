"use client";

import React, { useEffect, useState } from 'react';
import {
  Bell, Check, CheckCircle2, Copy, Info, Trash2, AlertTriangle, X, XCircle
} from 'lucide-react';
import type { Notification } from '@/lib/types';

interface NotificationsModalProps {
  notifications: Notification[];
  initialSelectedId?: number | null;
  onClose: () => void;
  onRemove: (id: number) => void;
  onClearAll: () => void;
}

type NotificationFilter = 'all' | Notification['type'];

const TYPE_STYLES: Record<
  Notification['type'],
  {
    label: string;
    container: string;
    badge: string;
    icon: React.ComponentType<{ className?: string }>;
    iconClass: string;
  }
> = {
  error: {
    label: 'Error',
    container: 'bg-red-950/35 border-red-800/60',
    badge: 'bg-red-900/60 text-red-300 border-red-700/60',
    icon: XCircle,
    iconClass: 'text-red-400',
  },
  warning: {
    label: 'Advertencia',
    container: 'bg-amber-950/35 border-amber-800/60',
    badge: 'bg-amber-900/60 text-amber-300 border-amber-700/60',
    icon: AlertTriangle,
    iconClass: 'text-amber-400',
  },
  success: {
    label: 'Éxito',
    container: 'bg-emerald-950/35 border-emerald-800/60',
    badge: 'bg-emerald-900/60 text-emerald-300 border-emerald-700/60',
    icon: CheckCircle2,
    iconClass: 'text-emerald-400',
  },
  info: {
    label: 'Info',
    container: 'bg-blue-950/35 border-blue-800/60',
    badge: 'bg-blue-900/60 text-blue-300 border-blue-700/60',
    icon: Info,
    iconClass: 'text-blue-400',
  },
};

export function NotificationsModal({
  notifications,
  initialSelectedId = null,
  onClose,
  onRemove,
  onClearAll,
}: NotificationsModalProps) {
  const [filter, setFilter] = useState<NotificationFilter>('all');
  const [copiedId, setCopiedId] = useState<number | null>(null);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  const counts = {
    all: notifications.length,
    error: notifications.filter(n => n.type === 'error').length,
    warning: notifications.filter(n => n.type === 'warning').length,
    success: notifications.filter(n => n.type === 'success').length,
    info: notifications.filter(n => n.type === 'info').length,
  };

  const ordered = [...notifications]
    .filter(n => filter === 'all' || n.type === filter)
    .sort((a, b) => b.timestamp - a.timestamp || b.id - a.id);

  const handleCopy = async (notification: Notification) => {
    try {
      await navigator.clipboard.writeText(notification.message);
      setCopiedId(notification.id);
      setTimeout(() => setCopiedId(prev => (prev === notification.id ? null : prev)), 2000);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="bg-slate-800 border border-slate-700 rounded-xl w-full max-w-2xl max-h-[85vh] shadow-2xl flex flex-col overflow-hidden"
        onClick={e => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-700 bg-slate-900/60 shrink-0">
          <div className="flex items-center gap-2.5">
            <Bell className="w-5 h-5 text-emerald-400" />
            <div>
              <h2 className="text-base font-semibold text-white">Notificaciones</h2>
              <p className="text-xs text-slate-400">
                {notifications.length === 0
                  ? 'Sin notificaciones registradas'
                  : `${notifications.length} ${notifications.length === 1 ? 'notificación' : 'notificaciones'} en el historial`}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {notifications.length > 0 && (
              <button
                onClick={onClearAll}
                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-700 hover:bg-red-900/60 hover:text-red-200 text-xs text-slate-200 transition-colors"
                title="Eliminar todas las notificaciones"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Limpiar todas
              </button>
            )}
            <button
              onClick={onClose}
              className="p-1.5 rounded-lg hover:bg-slate-700 text-slate-400 hover:text-white transition-colors"
              aria-label="Cerrar notificaciones"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Filters */}
        <div className="px-5 py-3 border-b border-slate-700/80 bg-slate-900/30 flex flex-wrap items-center gap-2 shrink-0">
          {([
            { id: 'all', label: 'Todas', count: counts.all },
            { id: 'error', label: 'Errores', count: counts.error },
            { id: 'warning', label: 'Advertencias', count: counts.warning },
            { id: 'success', label: 'Éxito', count: counts.success },
            { id: 'info', label: 'Info', count: counts.info },
          ] as const).map(item => (
            <button
              key={item.id}
              onClick={() => setFilter(item.id)}
              className={`px-2.5 py-1 rounded-full text-xs border transition-colors flex items-center gap-1.5 ${
                filter === item.id
                  ? 'bg-emerald-600/25 text-emerald-200 border-emerald-500/50'
                  : 'bg-slate-800 text-slate-400 border-slate-700 hover:text-slate-200 hover:bg-slate-700/70'
              }`}
            >
              <span>{item.label}</span>
              <span className="px-1.5 py-0.2 rounded-full bg-slate-900/70 text-[10px] font-mono">
                {item.count}
              </span>
            </button>
          ))}
        </div>

        {/* List */}
        <div className="flex-1 overflow-y-auto p-4 space-y-2.5">
          {ordered.length === 0 ? (
            <div className="py-12 text-center text-slate-400">
              <Bell className="w-8 h-8 mx-auto mb-2 opacity-30" />
              <p className="text-sm">
                {notifications.length === 0
                  ? 'No hay notificaciones en este momento.'
                  : 'No hay notificaciones que coincidan con este filtro.'}
              </p>
            </div>
          ) : (
            ordered.map(notification => {
              const style = TYPE_STYLES[notification.type];
              const Icon = style.icon;
              const isHighlighted = initialSelectedId === notification.id;
              return (
                <div
                  key={notification.id}
                  className={`rounded-lg border p-3.5 transition-colors ${style.container} ${
                    isHighlighted ? 'ring-1 ring-emerald-400/70' : ''
                  }`}
                >
                  <div className="flex items-start gap-3">
                    <Icon className={`w-4 h-4 mt-0.5 shrink-0 ${style.iconClass}`} />
                    <div className="flex-1 min-w-0">
                      <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                        <span className={`px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide rounded border ${style.badge}`}>
                          {style.label}
                        </span>
                        <span className="text-[11px] font-mono text-slate-400">
                          {new Date(notification.timestamp).toLocaleString()}
                        </span>
                      </div>
                      <p className="text-sm text-slate-100 whitespace-pre-wrap break-words leading-relaxed select-text">
                        {notification.message}
                      </p>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      <button
                        onClick={() => handleCopy(notification)}
                        className="p-1.5 rounded hover:bg-slate-700/70 text-slate-400 hover:text-slate-100 transition-colors"
                        title="Copiar mensaje"
                        aria-label="Copiar mensaje"
                      >
                        {copiedId === notification.id ? (
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>
                      <button
                        onClick={() => onRemove(notification.id)}
                        className="p-1.5 rounded hover:bg-slate-700/70 text-slate-400 hover:text-red-300 transition-colors"
                        title="Descartar notificación"
                        aria-label="Descartar notificación"
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
