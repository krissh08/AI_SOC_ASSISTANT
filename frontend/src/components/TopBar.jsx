import React, { useState, useRef, useEffect } from 'react';
import { useLocation, useNavigate, Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import {
  Menu,
  Search,
  Bell,
  User,
  LogOut,
  ChevronDown,
} from 'lucide-react';

export const TopBar = ({ isSidebarCollapsed, onToggleSidebar, isConnected }) => {
  const { currentUser, logout } = useAuth();
  const navigate = useNavigate();

  const [profileDropdownOpen, setProfileDropdownOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');

  const dropdownRef = useRef(null);

  // Close dropdowns on outside click
  useEffect(() => {
    const handleClickOutside = (e) => {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target)) {
        setProfileDropdownOpen(false);
        setNotificationsOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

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

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    if (searchQuery.trim()) {
      navigate(`/threat-hunting?q=${encodeURIComponent(searchQuery.trim())}`);
    }
  };

  return (
    <header className="h-16 bg-[#0d121f]/90 border-b border-slate-800 backdrop-blur sticky top-0 z-20 font-sans px-4 sm:px-6 flex items-center justify-between gap-4 w-full">
      {/* LEFT SECTION: Mobile Menu Button & Global Search Bar */}
      <div className="flex items-center space-x-3 flex-1 max-w-xl min-w-0">
        <button
          onClick={onToggleSidebar}
          className="md:hidden p-2 rounded-xl bg-slate-800/60 hover:bg-slate-700 text-slate-300 transition-colors border border-slate-700/50 shrink-0"
          title="Toggle Navigation Sidebar"
        >
          <Menu className="w-5 h-5" />
        </button>

        <form onSubmit={handleSearchSubmit} className="w-full max-w-md min-w-0">
          <div className="relative w-full">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search IPs, hashes, users, incidents..."
              className="w-full bg-[#0a0d14] border border-slate-800 rounded-xl pl-9 pr-4 py-1.5 text-sm text-slate-200 focus:outline-none focus:border-cyan-500/50 transition-colors font-normal"
            />
          </div>
        </form>
      </div>

      {/* RIGHT SECTION: Live Health Status, Notifications & Profile Dropdown */}
      <div className="flex items-center justify-end space-x-3 shrink-0" ref={dropdownRef}>
        {/* Backend Connection Indicator */}
        <div
          className="hidden sm:flex items-center space-x-1.5 px-2.5 py-1 rounded-full border text-xs font-medium shrink-0"
          title={isConnected ? 'Backend API Service Connected' : 'Backend Connection Offline'}
        >
          <span
            className={`w-2 h-2 rounded-full ${
              isConnected ? 'bg-emerald-400 animate-pulse' : 'bg-red-400'
            }`}
          />
          <span className={isConnected ? 'text-emerald-400 font-semibold' : 'text-red-400 font-semibold'}>
            {isConnected ? 'LIVE' : 'DISCONNECTED'}
          </span>
        </div>

        {/* Notifications Button */}
        <div className="relative shrink-0">
          <button
            onClick={() => setNotificationsOpen(!notificationsOpen)}
            className="p-2 rounded-xl bg-slate-800/60 hover:bg-slate-700 text-slate-300 transition-colors border border-slate-700/50 relative"
            title="System Notifications"
          >
            <Bell className="w-4 h-4" />
            <span className="absolute top-1 right-1 w-2 h-2 bg-cyan-400 rounded-full animate-ping" />
            <span className="absolute top-1 right-1 w-2 h-2 bg-cyan-400 rounded-full" />
          </button>

          {/* Notifications Dropdown */}
          {notificationsOpen && (
            <div className="absolute right-0 mt-2 w-72 bg-[#121824] border border-slate-800 rounded-2xl shadow-2xl p-4 space-y-3 z-50 text-xs font-sans">
              <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                <span className="font-semibold text-slate-100">Notifications</span>
                <span className="text-[11px] font-medium text-cyan-400 bg-cyan-500/10 px-2 py-0.5 rounded-full border border-cyan-500/30">
                  Real-time
                </span>
              </div>
              <div className="space-y-2">
                <div className="p-2.5 bg-[#0a0d14] border border-slate-800 rounded-xl space-y-1">
                  <div className="flex items-center justify-between text-slate-200 font-semibold">
                    <span>High Severity Incident</span>
                    <span className="text-[11px] text-slate-500 font-normal">Just now</span>
                  </div>
                  <p className="text-slate-400 text-xs">
                    Automatic correlation created Incident #1 with 5 correlated alerts.
                  </p>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Profile Dropdown */}
        {currentUser && (
          <div className="relative shrink-0 font-sans">
            <button
              onClick={() => setProfileDropdownOpen(!profileDropdownOpen)}
              className="flex items-center space-x-2.5 p-1.5 pr-3 rounded-xl bg-slate-800/60 hover:bg-slate-700 border border-slate-700/50 transition-colors"
            >
              <div className="w-7 h-7 bg-cyan-500/20 border border-cyan-500/40 rounded-lg flex items-center justify-center text-cyan-300 font-bold text-xs">
                {currentUser.username ? currentUser.username[0].toUpperCase() : 'U'}
              </div>
              <div className="hidden lg:block text-left">
                <div className="text-xs font-semibold text-slate-200 leading-none">
                  {currentUser.username}
                </div>
                <div className="text-[11px] font-medium text-slate-400 leading-tight">
                  {currentUser.role?.name || 'User'}
                </div>
              </div>
              <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
            </button>

            {/* Profile Dropdown Menu */}
            {profileDropdownOpen && (
              <div className="absolute right-0 mt-2 w-56 bg-[#121824] border border-slate-800 rounded-2xl shadow-2xl p-2 z-50 text-xs font-sans">
                <div className="p-3 border-b border-slate-800 space-y-1">
                  <div className="font-bold text-slate-100 truncate text-sm">
                    {currentUser.full_name || currentUser.username}
                  </div>
                  <div className="text-xs text-slate-400 truncate">@{currentUser.username}</div>
                  <span className={`inline-block px-2 py-0.5 rounded-full text-[10px] border uppercase mt-1 font-semibold ${roleBadge(currentUser.role?.name)}`}>
                    {currentUser.role?.name}
                  </span>
                </div>

                <div className="py-1">
                  <Link
                    to="/profile"
                    onClick={() => setProfileDropdownOpen(false)}
                    className="flex items-center space-x-2 px-3 py-2 text-slate-300 hover:bg-slate-800/80 rounded-xl transition-colors font-medium text-xs"
                  >
                    <User className="w-4 h-4 text-cyan-400" />
                    <span>Profile & Settings</span>
                  </Link>
                </div>

                <div className="pt-1 border-t border-slate-800">
                  <button
                    onClick={handleLogout}
                    className="w-full flex items-center space-x-2 px-3 py-2 text-rose-400 hover:bg-rose-500/10 rounded-xl transition-colors font-medium text-xs text-left"
                  >
                    <LogOut className="w-4 h-4 text-rose-400" />
                    <span>Sign Out</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </header>
  );
};
