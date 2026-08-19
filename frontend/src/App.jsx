import React from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';
import { ProtectedRoute } from './components/ProtectedRoute';
import { AppLayout } from './components/AppLayout';
import { Login } from './pages/Login';
import { Profile } from './pages/Profile';
import { UserManagement } from './pages/UserManagement';
import { AccessDenied } from './pages/AccessDenied';
import { Dashboard } from './pages/Dashboard';
import { Reports } from './pages/Reports';
import { LogIngestion } from './pages/LogIngestion';
import { LogProcessing } from './pages/LogProcessing';
import { Detection } from './pages/Detection';
import { MLDetection } from './pages/MLDetection';
import { Correlation } from './pages/Correlation';
import { IncidentManagement } from './pages/IncidentManagement';
import { InvestigationWorkspace } from './pages/InvestigationWorkspace';
import { ThreatIntelligence } from './pages/ThreatIntelligence';
import { KnowledgeBase } from './pages/KnowledgeBase';
import { SecurityTestingDashboard } from './pages/SecurityTestingDashboard';
import { SystemHealth } from './pages/SystemHealth';
import ThreatHuntingWorkspace from './pages/ThreatHuntingWorkspace';
import Analytics from './pages/Analytics';
import ExecutiveOverview from './pages/ExecutiveOverview';
import { useHealthCheck } from './hooks/useHealthCheck';

export function App() {
  const { connected } = useHealthCheck();

  return (
    <AuthProvider>
      <Router>
        <Routes>
          {/* Public Unauthenticated Routes */}
          <Route path="/login" element={<Login />} />
          <Route path="/403" element={<AccessDenied />} />

          {/* Protected Application Routes Wrapped in Sidebar Layout */}
          <Route
            path="/*"
            element={
              <ProtectedRoute>
                <AppLayout isConnected={connected}>
                  <Routes>
                    <Route path="/" element={<Navigate to="/dashboard" replace />} />

                    <Route
                      path="/dashboard"
                      element={
                        <ProtectedRoute requiredPermission="dashboard.read">
                          <Dashboard />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/profile"
                      element={
                        <ProtectedRoute>
                          <Profile />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/users"
                      element={
                        <ProtectedRoute requiredPermission="users.read">
                          <UserManagement />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/reports"
                      element={
                        <ProtectedRoute requiredPermission="reports.read">
                          <Reports />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/ingestion"
                      element={
                        <ProtectedRoute requiredPermission="logs.read">
                          <LogIngestion />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/processing"
                      element={
                        <ProtectedRoute requiredPermission="processing.read">
                          <LogProcessing />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/detection"
                      element={
                        <ProtectedRoute requiredPermission="alerts.read">
                          <Detection />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/ml-detection"
                      element={
                        <ProtectedRoute requiredPermission="alerts.read">
                          <MLDetection />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/correlation"
                      element={
                        <ProtectedRoute requiredPermission="incidents.read">
                          <Correlation />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/incidents"
                      element={
                        <ProtectedRoute requiredPermission="incidents.read">
                          <IncidentManagement />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/incidents/:incidentId"
                      element={
                        <ProtectedRoute requiredPermission="incidents.read">
                          <InvestigationWorkspace />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/knowledge"
                      element={
                        <ProtectedRoute requiredPermission="knowledge.read">
                          <KnowledgeBase />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/analytics"
                      element={
                        <ProtectedRoute requiredPermission="analytics.read">
                          <Analytics />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/executive"
                      element={
                        <ProtectedRoute requiredPermission="executive.read">
                          <ExecutiveOverview />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/threat-hunting"
                      element={
                        <ProtectedRoute requiredPermission="threat_hunting.read">
                          <ThreatHuntingWorkspace />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/threat-intelligence"
                      element={
                        <ProtectedRoute requiredPermission="threat_intel.read">
                          <ThreatIntelligence />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/security-testing"
                      element={
                        <ProtectedRoute requiredPermission="system.manage">
                          <SecurityTestingDashboard />
                        </ProtectedRoute>
                      }
                    />

                    <Route
                      path="/system-health"
                      element={
                        <ProtectedRoute requiredPermission="dashboard.read">
                          <SystemHealth />
                        </ProtectedRoute>
                      }
                    />

                    {/* Fallback route */}
                    <Route path="*" element={<Navigate to="/dashboard" replace />} />
                  </Routes>
                </AppLayout>
              </ProtectedRoute>
            }
          />
        </Routes>
      </Router>
    </AuthProvider>
  );
}

export default App;
