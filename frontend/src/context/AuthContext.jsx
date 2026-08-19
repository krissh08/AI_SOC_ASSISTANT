import React, { createContext, useContext, useState, useEffect } from 'react';
import { loginUser, logoutUser, fetchCurrentUserProfile } from '../services/api';

const AuthContext = createContext(null);

export const AuthProvider = ({ children }) => {
  const [currentUser, setCurrentUser] = useState(() => {
    const stored = localStorage.getItem('user');
    return stored ? JSON.parse(stored) : null;
  });
  const [loading, setLoading] = useState(true);

  // Initialize Auth State from localStorage or API
  useEffect(() => {
    const initAuth = async () => {
      const token = localStorage.getItem('token');
      if (token) {
        const res = await fetchCurrentUserProfile();
        if (res.success && res.data) {
          setCurrentUser(res.data);
          localStorage.setItem('user', JSON.stringify(res.data));
        } else {
          // Token invalid or expired
          localStorage.removeItem('token');
          localStorage.removeItem('user');
          setCurrentUser(null);
        }
      }
      setLoading(false);
    };
    initAuth();
  }, []);

  const login = async (usernameOrEmail, password) => {
    const res = await loginUser({ username_or_email: usernameOrEmail, password });
    if (res.success && res.data) {
      const { access_token, user } = res.data;
      localStorage.setItem('token', access_token);
      localStorage.setItem('user', JSON.stringify(user));
      setCurrentUser(user);
      return { success: true, user };
    }
    return { success: false, error: res.error || 'Authentication failed.' };
  };

  const logout = async () => {
    await logoutUser();
    localStorage.removeItem('token');
    localStorage.removeItem('user');
    setCurrentUser(null);
  };

  const hasPermission = (permissionName) => {
    if (!currentUser || !currentUser.permissions) return false;
    if (currentUser.role?.name === 'admin') return true;
    return currentUser.permissions.includes(permissionName);
  };

  const value = {
    currentUser,
    isAuthenticated: !!currentUser,
    role: currentUser?.role?.name || null,
    permissions: currentUser?.permissions || [],
    hasPermission,
    login,
    logout,
    loading,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
