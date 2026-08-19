import { useState, useEffect, useCallback } from 'react';
import { checkHealth } from '../services/api';

export const useHealthCheck = (pollIntervalMs = 10000) => {
  const [status, setStatus] = useState({
    loading: true,
    connected: false,
    data: null,
    error: null,
    lastChecked: null,
  });

  const runHealthCheck = useCallback(async () => {
    const result = await checkHealth();
    setStatus({
      loading: false,
      connected: result.connected,
      data: result.data,
      error: result.error,
      lastChecked: new Date().toLocaleTimeString(),
    });
  }, []);

  useEffect(() => {
    runHealthCheck();
    const interval = setInterval(runHealthCheck, pollIntervalMs);
    return () => clearInterval(interval);
  }, [runHealthCheck, pollIntervalMs]);

  return { ...status, refresh: runHealthCheck };
};
