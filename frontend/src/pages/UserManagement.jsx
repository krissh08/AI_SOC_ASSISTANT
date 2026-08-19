import React, { useState, useEffect, useCallback } from 'react';
import { fetchAllUsers, updateUserRole, updateUserStatus } from '../services/api';
import { Users, Shield, CheckCircle2, XCircle, RefreshCw, AlertTriangle, UserCheck } from 'lucide-react';

export const UserManagement = () => {
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [actionMsg, setActionMsg] = useState(null);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError(null);
    const res = await fetchAllUsers(100);
    if (res.success && res.data) {
      setUsers(res.data);
    } else {
      setError(res.error || 'Failed to load user accounts.');
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  const handleRoleChange = async (userId, newRole) => {
    setError(null);
    setActionMsg(null);
    const res = await updateUserRole(userId, newRole);
    if (res.success) {
      setActionMsg(`User role updated to '${newRole}' successfully.`);
      loadUsers();
      setTimeout(() => setActionMsg(null), 4000);
    } else {
      setError(res.error || 'Failed to update user role.');
    }
  };

  const handleStatusToggle = async (userId, currentStatus) => {
    setError(null);
    setActionMsg(null);
    const newStatus = !currentStatus;
    const res = await updateUserStatus(userId, newStatus);
    if (res.success) {
      setActionMsg(`User status updated to '${newStatus ? 'Active' : 'Disabled'}'.`);
      loadUsers();
      setTimeout(() => setActionMsg(null), 4000);
    } else {
      setError(res.error || 'Failed to update user status.');
    }
  };

  const roleBadge = (roleName) => {
    const r = (roleName || '').toLowerCase();
    if (r === 'admin') return 'bg-red-500/20 text-red-400 border-red-500/50 font-extrabold';
    if (r === 'senior_analyst') return 'bg-amber-500/20 text-amber-400 border-amber-500/50 font-bold';
    if (r === 'analyst') return 'bg-cyan-500/20 text-cyan-400 border-cyan-500/50 font-bold';
    return 'bg-slate-800 text-slate-300 border-slate-700';
  };

  return (
    <div className="space-y-8 font-sans">
      {/* Header */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-center space-x-3">
            <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400">
              <Users className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-wider text-slate-100">
                USER ACCOUNT & ROLE ADMINISTRATION
              </h1>
              <p className="text-xs text-slate-400">
                Manage Platform Users, Role Assignments & Account Status
              </p>
            </div>
          </div>

          <button
            onClick={() => loadUsers()}
            disabled={loading}
            className="p-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded-xl transition-colors border border-slate-700 flex items-center space-x-2"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Refresh Accounts</span>
          </button>
        </div>

        {actionMsg && (
          <div className="p-3 bg-emerald-500/10 border border-emerald-500/30 rounded-xl text-emerald-400 text-xs">
            {actionMsg}
          </div>
        )}

        {error && (
          <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400 text-xs flex items-center space-x-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Users Table */}
      <div className="bg-[#121824] border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
        <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center space-x-2">
          <UserCheck className="w-4 h-4 text-cyan-400" />
          <span>Registered Platform Accounts ({users.length})</span>
        </h2>

        <div className="overflow-x-auto text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px]">
                <th className="pb-3 font-bold">User ID</th>
                <th className="pb-3 font-bold">Username</th>
                <th className="pb-3 font-bold">Email</th>
                <th className="pb-3 font-bold">Role</th>
                <th className="pb-3 font-bold">Status</th>
                <th className="pb-3 font-bold">Last Login</th>
                <th className="pb-3 font-bold">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3 font-bold text-cyan-400">#USR-{u.id}</td>
                  <td className="py-3 font-bold text-slate-200">{u.username}</td>
                  <td className="py-3 text-slate-400">{u.email}</td>
                  <td className="py-3">
                    <select
                      value={u.role?.name || 'viewer'}
                      onChange={(e) => handleRoleChange(u.id, e.target.value)}
                      className={`px-2 py-1 rounded text-[11px] uppercase border bg-[#0a0d14] ${roleBadge(u.role?.name)} focus:outline-none`}
                    >
                      <option value="viewer">Viewer</option>
                      <option value="analyst">Analyst</option>
                      <option value="senior_analyst">Senior Analyst</option>
                      <option value="admin">Admin</option>
                    </select>
                  </td>
                  <td className="py-3">
                    <span className={`px-2 py-0.5 rounded text-[10px] uppercase font-bold border ${u.is_active ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' : 'bg-red-500/10 text-red-400 border-red-500/30'}`}>
                      {u.is_active ? 'Active' : 'Disabled'}
                    </span>
                  </td>
                  <td className="py-3 text-slate-400 text-[11px]">
                    {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'Never'}
                  </td>
                  <td className="py-3">
                    <button
                      onClick={() => handleStatusToggle(u.id, u.is_active)}
                      className={`px-2.5 py-1 rounded-lg text-[11px] font-bold border transition-colors ${
                        u.is_active
                          ? 'bg-red-500/15 text-red-400 border-red-500/30 hover:bg-red-500/30'
                          : 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30 hover:bg-emerald-500/30'
                      }`}
                    >
                      {u.is_active ? 'Deactivate' : 'Activate'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
