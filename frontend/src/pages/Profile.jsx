import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';
import {
  User,
  Mail,
  Shield,
  Key,
  CheckCircle2,
  Clock,
  ChevronDown,
  ChevronUp,
  Search,
  Lock,
  Layers,
} from 'lucide-react';

export const Profile = () => {
  const { currentUser } = useAuth();
  const [isPermissionsOpen, setIsPermissionsOpen] = useState(true);
  const [permSearchFilter, setPermSearchFilter] = useState('');

  if (!currentUser) {
    return (
      <div className="text-center py-12 font-mono text-slate-400 text-xs">
        No active user session found.
      </div>
    );
  }

  const roleBadge = (roleName) => {
    const r = (roleName || '').toLowerCase();
    if (r === 'admin') return 'bg-red-500/20 text-red-400 border-red-500/50 font-extrabold';
    if (r === 'senior_analyst') return 'bg-amber-500/20 text-amber-400 border-amber-500/50 font-bold';
    if (r === 'analyst') return 'bg-cyan-500/20 text-cyan-400 border-cyan-500/50 font-bold';
    return 'bg-slate-800 text-slate-300 border-slate-700';
  };

  // Group permissions logically by category
  const categorizePermissions = (permissions = []) => {
    const categories = {
      'Core & Dashboard': [],
      'Incidents & SOAR': [],
      'Threat Intelligence & Hunting': [],
      'Analytics & Reporting': [],
      'Admin & System': [],
    };

    permissions.forEach((perm) => {
      if (perm.startsWith('dashboard') || perm.startsWith('logs') || perm.startsWith('processing')) {
        categories['Core & Dashboard'].push(perm);
      } else if (perm.startsWith('incidents') || perm.startsWith('cases') || perm.startsWith('response') || perm.startsWith('alerts')) {
        categories['Incidents & SOAR'].push(perm);
      } else if (perm.startsWith('threat') || perm.startsWith('rag') || perm.startsWith('knowledge') || perm.startsWith('llm')) {
        categories['Threat Intelligence & Hunting'].push(perm);
      } else if (perm.startsWith('analytics') || perm.startsWith('executive') || perm.startsWith('reports') || perm.startsWith('ai_intelligence')) {
        categories['Analytics & Reporting'].push(perm);
      } else {
        categories['Admin & System'].push(perm);
      }
    });

    return categories;
  };

  const userPerms = currentUser.permissions || [];
  const filteredPerms = userPerms.filter((p) =>
    p.toLowerCase().includes(permSearchFilter.toLowerCase().trim())
  );
  const categorized = categorizePermissions(filteredPerms);

  return (
    <div className="max-w-5xl mx-auto space-y-6 font-sans">
      {/* Top Profile Card Header */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-6">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-slate-800 pb-6">
          <div className="flex items-center space-x-4">
            <div className="p-4 bg-cyan-500/10 border border-cyan-500/30 rounded-2xl text-cyan-400">
              <User className="w-10 h-10" />
            </div>
            <div>
              <div className="flex items-center space-x-3">
                <h1 className="text-2xl font-bold text-slate-100">
                  {currentUser.full_name || currentUser.username}
                </h1>
                <span className={`px-3 py-0.5 rounded-full text-xs uppercase border ${roleBadge(currentUser.role?.name)}`}>
                  {currentUser.role?.name}
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-1">
                @{currentUser.username} • {currentUser.email}
              </p>
            </div>
          </div>

          <div className="px-3 py-1.5 bg-[#0a0d14] border border-slate-800 rounded-xl text-xs flex items-center space-x-2 text-slate-300">
            <Shield className="w-4 h-4 text-cyan-400" />
            <span>ID: #{currentUser.id}</span>
          </div>
        </div>

        {/* Account Attributes Grid */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="p-4 bg-[#0a0d14] border border-slate-800 rounded-xl space-y-1">
            <div className="text-slate-400 flex items-center space-x-1 font-bold">
              <Mail className="w-3.5 h-3.5 text-cyan-400" />
              <span>Email Address</span>
            </div>
            <div className="text-slate-200 font-bold truncate">{currentUser.email}</div>
          </div>

          <div className="p-4 bg-[#0a0d14] border border-slate-800 rounded-xl space-y-1">
            <div className="text-slate-400 flex items-center space-x-1 font-bold">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
              <span>Account Status</span>
            </div>
            <div className="text-emerald-400 font-bold uppercase">
              {currentUser.is_active ? 'Active & Verified' : 'Disabled'}
            </div>
          </div>

          <div className="p-4 bg-[#0a0d14] border border-slate-800 rounded-xl space-y-1">
            <div className="text-slate-400 flex items-center space-x-1 font-bold">
              <Clock className="w-3.5 h-3.5 text-amber-400" />
              <span>Last Login</span>
            </div>
            <div className="text-slate-200 font-bold">
              {currentUser.last_login_at ? new Date(currentUser.last_login_at).toLocaleString() : 'Active Session'}
            </div>
          </div>
        </div>
      </div>

      {/* Collapsible Refactored RBAC Permissions View */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl shadow-xl overflow-hidden">
        {/* Accordion Bar Header */}
        <button
          onClick={() => setIsPermissionsOpen(!isPermissionsOpen)}
          className="w-full p-5 bg-[#121824] hover:bg-slate-800/40 transition-colors flex items-center justify-between text-left border-b border-slate-800"
        >
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-cyan-500/10 border border-cyan-500/30 rounded-xl text-cyan-400">
              <Key className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-slate-100 tracking-wider uppercase">
                Assigned System RBAC Permissions
              </h2>
              <p className="text-xs text-slate-400">
                Total Authorized Scopes: {userPerms.length}
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-3">
            <span className="text-xs font-bold text-cyan-400 bg-cyan-500/10 px-3 py-1 rounded-full border border-cyan-500/30">
              {userPerms.length} Granted
            </span>
            {isPermissionsOpen ? <ChevronUp className="w-5 h-5 text-slate-400" /> : <ChevronDown className="w-5 h-5 text-slate-400" />}
          </div>
        </button>

        {/* Accordion Content Body */}
        {isPermissionsOpen && (
          <div className="p-6 space-y-6 bg-[#0a0d14]">
            {/* Filter Search Input */}
            <div className="flex items-center justify-between gap-4">
              <div className="relative flex-1 max-w-sm">
                <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
                <input
                  type="text"
                  value={permSearchFilter}
                  onChange={(e) => setPermSearchFilter(e.target.value)}
                  placeholder="Filter permissions..."
                  className="w-full bg-[#121824] border border-slate-800 rounded-xl pl-9 pr-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500/50"
                />
              </div>
              <span className="text-xs text-slate-500">
                Showing {filteredPerms.length} of {userPerms.length}
              </span>
            </div>

            {/* Categorized Compact Permissions List */}
            <div className="space-y-6">
              {Object.entries(categorized).map(([catTitle, perms]) => {
                if (perms.length === 0) return null;

                return (
                  <div key={catTitle} className="space-y-2">
                    <div className="text-[11px] font-bold uppercase tracking-wider text-slate-400 flex items-center space-x-2 border-b border-slate-800 pb-1">
                      <Layers className="w-3.5 h-3.5 text-cyan-400" />
                      <span>{catTitle} ({perms.length})</span>
                    </div>

                    <div className="flex flex-wrap gap-2 text-xs pt-1">
                      {perms.map((perm) => (
                        <div
                          key={perm}
                          className="px-3 py-1.5 bg-[#121824] border border-slate-800 rounded-xl flex items-center space-x-2 text-slate-300 font-mono hover:border-cyan-500/40 transition-colors"
                        >
                          <Lock className="w-3 h-3 text-cyan-400 shrink-0" />
                          <span>{perm}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                );
              })}

              {filteredPerms.length === 0 && (
                <div className="text-center py-6 text-xs text-slate-500 font-mono">
                  No permissions matching '{permSearchFilter}' found.
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
