import React from 'react';
import { useNavigate } from 'react-router-dom';
import { ShieldAlert, ArrowLeft, Lock } from 'lucide-react';

export const AccessDenied = () => {
  const navigate = useNavigate();

  return (
    <div className="min-h-[70vh] flex items-center justify-center font-mono">
      <div className="bg-[#121824] border border-red-500/30 rounded-3xl max-w-lg w-full p-8 text-center space-y-6 shadow-2xl">
        <div className="inline-flex p-4 bg-red-500/10 border border-red-500/30 rounded-2xl text-red-400">
          <ShieldAlert className="w-12 h-12 animate-pulse" />
        </div>

        <div className="space-y-2">
          <h1 className="text-3xl font-extrabold text-red-400 tracking-wider">
            403 — ACCESS DENIED
          </h1>
          <p className="text-sm font-bold text-slate-200">
            You do not have permission to perform this action or access this resource.
          </p>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            Your current assigned Role and RBAC Permissions do not grant authorization for this operation. Contact your SOC Platform Administrator if you require elevated privileges.
          </p>
        </div>

        <div className="pt-2">
          <button
            onClick={() => navigate('/dashboard')}
            className="px-6 py-3 bg-cyan-600 hover:bg-cyan-500 text-white font-bold text-xs rounded-xl shadow-lg transition-all flex items-center justify-center space-x-2 mx-auto border border-cyan-500/30"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Return to Dashboard</span>
          </button>
        </div>
      </div>
    </div>
  );
};
