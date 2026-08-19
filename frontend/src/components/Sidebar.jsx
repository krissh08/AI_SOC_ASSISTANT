import React from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import {
  Shield,
  LayoutDashboard,
  FolderOpen,
  AlertTriangle,
  Database,
  BookOpen,
  TrendingUp,
  FileSpreadsheet,
  Users,
  ShieldAlert,
  Activity,
  User,
  ChevronLeft,
  ChevronRight,
  FileText,
  Cpu,
  Layers,
  Sparkles,
  X,
} from 'lucide-react';

export const Sidebar = ({ isCollapsed, isMobileOpen, onToggleCollapse, onCloseMobile }) => {
  const { hasPermission } = useAuth();
  const location = useLocation();

  const navGroups = [
    {
      title: 'MAIN',
      items: [
        { name: 'Dashboard', path: '/dashboard', icon: LayoutDashboard, perm: 'dashboard.read' },
        { name: 'Incidents', path: '/incidents', icon: FolderOpen, perm: 'incidents.read' },
        { name: 'Rule Alerts', path: '/detection', icon: AlertTriangle, perm: 'alerts.read' },
      ],
    },
    {
      title: 'INVESTIGATION',
      items: [
        { name: 'Threat Hunting', path: '/threat-hunting', icon: Shield, perm: 'threat_hunting.read' },
        { name: 'Threat Intelligence', path: '/threat-intelligence', icon: Database, perm: 'threat_intel.read' },
        { name: 'Knowledge Base', path: '/knowledge', icon: BookOpen, perm: 'knowledge.read' },
        { name: 'ML Anomalies', path: '/ml-detection', icon: Sparkles, perm: 'alerts.read' },
        { name: 'Alert Correlation', path: '/correlation', icon: Layers, perm: 'incidents.read' },
      ],
    },
    {
      title: 'ANALYTICS',
      items: [
        { name: 'SOC Analytics', path: '/analytics', icon: TrendingUp, perm: 'analytics.read' },
        { name: 'Executive Overview', path: '/executive', icon: Activity, perm: 'executive.read' },
        { name: 'Reports & Export', path: '/reports', icon: FileSpreadsheet, perm: 'reports.read' },
      ],
    },
    {
      title: 'ADMINISTRATION',
      items: [
        { name: 'Log Ingestion', path: '/ingestion', icon: FileText, perm: 'logs.read' },
        { name: 'Log Processing', path: '/processing', icon: Cpu, perm: 'processing.read' },
        { name: 'User Management', path: '/users', icon: Users, perm: 'users.read' },
        { name: 'Security Testing', path: '/security-testing', icon: ShieldAlert, perm: 'system.manage' },
        { name: 'System Health', path: '/system-health', icon: Activity, perm: 'dashboard.read' },
        { name: 'Profile & Settings', path: '/profile', icon: User, perm: null },
      ],
    },
  ];

  return (
    <aside
      className={`bg-[#0d121f] border-r border-slate-800 text-slate-300 flex flex-col transition-[width] duration-200 ease-in-out select-none z-30 font-sans h-full shrink-0 min-h-0 ${isCollapsed && !isMobileOpen ? 'w-20' : 'w-64'
        } ${isMobileOpen
          ? 'fixed inset-y-0 left-0 z-50 w-64 shadow-2xl flex'
          : 'hidden md:flex'
        }`}
    >
      {/* 1. BRANDING HEADER — Clean width responsiveness without topbar overflow */}
      <div className={`h-16 border-b border-slate-800 flex items-center shrink-0 bg-[#0d121f] z-30 w-full overflow-hidden ${isCollapsed && !isMobileOpen ? 'justify-center px-0' : 'px-3.5'
        }`}>
        <NavLink
          to="/dashboard"
          onClick={onCloseMobile}
          className={`flex items-center space-x-3 group min-w-0 ${isCollapsed && !isMobileOpen ? 'justify-center' : 'w-full'
            }`}
        >
          <div className="p-2 bg-cyan-500/10 border border-cyan-500/30 rounded-xl text-cyan-400 group-hover:border-cyan-400 transition-colors shrink-0">
            <Shield className="w-6 h-6 animate-pulse" />
          </div>
          {(!isCollapsed || isMobileOpen) && (
            <div className="min-w-0 leading-tight">
              <div className="text-sm font-bold tracking-tight text-slate-100 truncate whitespace-nowrap">
                AI SOC ASSISTANT
              </div>
              <div className="text-[11px] font-medium text-slate-400 truncate tracking-normal whitespace-nowrap">
                Security Operations Console
              </div>
            </div>
          )}
        </NavLink>

        {/* Mobile Close Button */}
        {isMobileOpen && (
          <button
            onClick={onCloseMobile}
            className="md:hidden p-1.5 rounded-lg bg-slate-800 text-slate-400 hover:text-white shrink-0 ml-auto"
          >
            <X className="w-4 h-4" />
          </button>
        )}
      </div>

      {/* 2. NAVIGATION AREA — Inter 500/600 Typography */}
      <div className="flex-1 overflow-y-auto min-h-0 py-4 px-3 space-y-6">
        {navGroups.map((group) => {
          const visibleItems = group.items.filter((item) => !item.perm || hasPermission(item.perm));
          if (visibleItems.length === 0) return null;

          return (
            <div key={group.title} className="space-y-1">
              {!isCollapsed || isMobileOpen ? (
                <h3 className="px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
                  {group.title}
                </h3>
              ) : (
                <div className="h-px bg-slate-800 my-2 mx-1" />
              )}

              <div className="space-y-1">
                {visibleItems.map((item) => {
                  const Icon = item.icon;
                  const isActive = location.pathname === item.path || (item.path !== '/' && location.pathname.startsWith(item.path + '/'));

                  return (
                    <NavLink
                      key={item.path}
                      to={item.path}
                      onClick={onCloseMobile}
                      title={isCollapsed && !isMobileOpen ? item.name : undefined}
                      className={`flex items-center space-x-3 px-3 py-2.5 rounded-xl text-sm transition-all relative ${isActive
                          ? 'bg-cyan-500/15 text-cyan-300 font-semibold border border-cyan-500/30 shadow-lg shadow-cyan-950/40'
                          : 'text-slate-400 font-medium hover:text-slate-200 hover:bg-slate-800/60'
                        } ${isCollapsed && !isMobileOpen ? 'justify-center px-0' : ''}`}
                    >
                      {isActive && (
                        <span className="absolute left-0 top-2 bottom-2 w-1 bg-cyan-400 rounded-r-full" />
                      )}
                      <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-cyan-400' : 'text-slate-400'}`} />
                      {(!isCollapsed || isMobileOpen) && <span className="truncate">{item.name}</span>}
                    </NavLink>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>

      {/* 3. BOTTOM-LEFT COLLAPSE BUTTON */}
      <div className="p-3 border-t border-slate-800 shrink-0 flex items-center justify-between bg-[#0d121f]">
        {(!isCollapsed || isMobileOpen) && (
          <div className="text-xs font-medium text-slate-500 px-2 truncate">
            v1.0.0 • SOC Platform
          </div>
        )}
        <button
          onClick={onToggleCollapse}
          className={`hidden md:flex p-2 rounded-xl bg-slate-800/80 hover:bg-slate-700 text-cyan-400 transition-colors border border-slate-700/50 ${isCollapsed && !isMobileOpen ? 'w-full justify-center' : ''
            }`}
          title={isCollapsed ? 'Expand Sidebar' : 'Collapse Sidebar'}
        >
          {isCollapsed && !isMobileOpen ? (
            <ChevronRight className="w-4 h-4" />
          ) : (
            <ChevronLeft className="w-4 h-4" />
          )}
        </button>
      </div>
    </aside>
  );
};
