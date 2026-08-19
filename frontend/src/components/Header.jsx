import React from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import {
  Shield,
  FileText,
  Cpu,
  FolderOpen,
  BookOpen,
  ShieldAlert,
  LayoutDashboard,
  FileSpreadsheet,
  Users,
  User,
  LogOut,
  Lock,
} from 'lucide-react';

export const Header = ({ isConnected }) => {
  const { currentUser, isAuthenticated, logout, role, hasPermission } = useAuth();
  const navigate = useNavigate();

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const roleBadge = (roleName) => {
    const r = (roleName || '').toLowerCase();
    if (r === 'admin') return 'bg-red-500/20 text-red-400 border-red-500/50';
    if (r === 'senior_analyst') return 'bg-amber-500/20 text-amber-400 border-amber-500/50';
    if (r === 'analyst') return 'bg-cyan-500/20 text-cyan-400 border-cyan-500/50';
    return 'bg-slate-800 text-slate-300 border-slate-700';
  };

  return (
    <header className="border-b border-slate-800 bg-[#0d121f]/80 backdrop-blur sticky top-0 z-50 font-sans">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
        {/* Brand Logo & Navigation */}
        <div className="flex items-center space-x-8">
          <NavLink to="/dashboard" className="flex items-center space-x-3 group">
            <div className="p-2 bg-cyan-500/10 border border-cyan-500/30 rounded-lg text-cyan-400 group-hover:border-cyan-400 transition-colors">
              <Shield className="w-6 h-6 animate-pulse" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-wider text-slate-100">
                AI SOC ASSISTANT
              </h1>
              <p className="text-xs text-slate-400 tracking-wide">
                Security Operations Center Console
              </p>
            </div>
          </NavLink>

          {/* Navigation Links */}
          {isAuthenticated && (
            <nav className="hidden xl:flex items-center space-x-1 text-xs">
              <NavLink
                to="/dashboard"
                className={({ isActive }) =>
                  `flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg transition-colors ${isActive
                    ? 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                  }`
                }
              >
                <LayoutDashboard className="w-3.5 h-3.5 text-cyan-400" />
                <span>Dashboard</span>
              </NavLink>

              <NavLink
                to="/incidents"
                className={({ isActive }) =>
                  `flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg transition-colors ${isActive
                    ? 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                  }`
                }
              >
                <FolderOpen className="w-3.5 h-3.5 text-cyan-400" />
                <span>Incidents</span>
              </NavLink>

              <NavLink
                to="/threat-hunting"
                className={({ isActive }) =>
                  `flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg transition-colors ${isActive
                    ? 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                  }`
                }
              >
                <Shield className="w-3.5 h-3.5 text-cyan-400" />
                <span>Threat Hunting</span>
              </NavLink>

              <NavLink
                to="/threat-intelligence"
                className={({ isActive }) =>
                  `flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg transition-colors ${isActive
                    ? 'bg-rose-500/15 text-rose-400 border border-rose-500/30'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                  }`
                }
              >
                <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                <span>Threat Intel</span>
              </NavLink>

              <NavLink
                to="/knowledge"
                className={({ isActive }) =>
                  `flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg transition-colors ${isActive
                    ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                  }`
                }
              >
                <BookOpen className="w-3.5 h-3.5 text-emerald-400" />
                <span>Knowledge</span>
              </NavLink>

              <NavLink
                to="/analytics"
                className={({ isActive }) =>
                  `flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg transition-colors ${isActive
                    ? 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                  }`
                }
              >
                <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                <span>Analytics</span>
              </NavLink>

              {hasPermission('executive.read') && (
                <NavLink
                  to="/executive"
                  className={({ isActive }) =>
                    `flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg transition-colors ${isActive
                      ? 'bg-amber-500/15 text-amber-400 border border-amber-500/30'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                    }`
                  }
                >
                  <FileSpreadsheet className="w-3.5 h-3.5 text-amber-400" />
                  <span>Executive</span>
                </NavLink>
              )}

              <NavLink
                to="/reports"
                className={({ isActive }) =>
                  `flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg transition-colors ${isActive
                    ? 'bg-amber-500/15 text-amber-400 border border-amber-500/30'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                  }`
                }
              >
                <FileSpreadsheet className="w-3.5 h-3.5 text-amber-400" />
                <span>Reports</span>
              </NavLink>

              {hasPermission('users.read') && (
                <NavLink
                  to="/users"
                  className={({ isActive }) =>
                    `flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg transition-colors ${isActive
                      ? 'bg-red-500/15 text-red-400 border border-red-500/30'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                    }`
                  }
                >
                  <Users className="w-3.5 h-3.5 text-red-400" />
                  <span>Users</span>
                </NavLink>
              )}

              {hasPermission('system.manage') && (
                <NavLink
                  to="/security-testing"
                  className={({ isActive }) =>
                    `flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg transition-colors ${isActive
                      ? 'bg-rose-500/15 text-rose-400 border border-rose-500/30'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                    }`
                  }
                >
                  <Shield className="w-3.5 h-3.5 text-rose-400" />
                  <span>Security Test</span>
                </NavLink>
              )}

              <NavLink
                to="/system-health"
                className={({ isActive }) =>
                  `flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg transition-colors ${isActive
                    ? 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                  }`
                }
              >
                <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                <span>Health</span>
              </NavLink>
            </nav>
          )}
        </div>

        {/* User Identity & Logout Controls */}
        <div className="flex items-center space-x-4">
          {isAuthenticated && currentUser ? (
            <div className="flex items-center space-x-3 text-xs">
              <NavLink
                to="/profile"
                className="flex items-center space-x-2 p-1.5 bg-[#0a0d14] border border-slate-800 rounded-xl hover:border-slate-700 transition-colors"
              >
                <User className="w-4 h-4 text-cyan-400" />
                <span className="font-bold text-slate-200">{currentUser.username}</span>
                <span className={`px-2 py-0.5 rounded text-[10px] uppercase border ${roleBadge(role)}`}>
                  {role}
                </span>
              </NavLink>

              <button
                onClick={handleLogout}
                className="p-2 bg-slate-800 hover:bg-red-500/20 text-slate-400 hover:text-red-400 rounded-xl transition-colors border border-slate-700"
                title="Logout Session"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          ) : (
            <NavLink
              to="/login"
              className="px-3.5 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white font-bold text-xs rounded-xl shadow transition-all border border-cyan-500/30"
            >
              Sign In
            </NavLink>
          )}
        </div>
      </div>
    </header>
  );
};
