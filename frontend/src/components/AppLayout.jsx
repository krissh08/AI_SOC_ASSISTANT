import React, { useState } from 'react';
import { Sidebar } from './Sidebar';
import { TopBar } from './TopBar';

export const AppLayout = ({ children, isConnected }) => {
  const [isSidebarCollapsed, setIsSidebarCollapsed] = useState(false);
  const [isMobileOpen, setIsMobileOpen] = useState(false);

  const handleToggleSidebar = () => {
    if (window.innerWidth < 768) {
      setIsMobileOpen(!isMobileOpen);
    } else {
      setIsSidebarCollapsed(!isSidebarCollapsed);
    }
  };

  return (
    <div className="h-screen w-screen bg-[#0a0d14] text-slate-100 flex font-sans overflow-hidden select-none">
      {/* Left Sidebar — Occupies absolute top-left of viewport */}
      <Sidebar
        isCollapsed={isSidebarCollapsed}
        isMobileOpen={isMobileOpen}
        onToggleCollapse={() => setIsSidebarCollapsed(!isSidebarCollapsed)}
        onCloseMobile={() => setIsMobileOpen(false)}
      />

      {/* Main Content & Top Header Stack */}
      <div className="flex-1 flex flex-col min-w-0 min-h-0 h-full overflow-hidden relative transition-all duration-200 ease-in-out">
        {/* Mobile Backdrop Overlay */}
        {isMobileOpen && (
          <div
            className="fixed inset-0 bg-black/70 z-40 md:hidden backdrop-blur-sm"
            onClick={() => setIsMobileOpen(false)}
          />
        )}

        {/* Global Top Bar Header — Positioned to the right of full-height Sidebar */}
        <TopBar
          isSidebarCollapsed={isSidebarCollapsed}
          onToggleSidebar={handleToggleSidebar}
          isConnected={isConnected}
        />

        {/* Main Workspace — Independent Vertical Scroll Container */}
        <div className="flex-1 flex flex-col min-w-0 min-h-0 h-full overflow-y-auto overflow-x-hidden">
          <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1600px] w-full mx-auto space-y-8 select-text font-sans">
            {children}
          </main>

          <footer className="border-t border-slate-800 bg-[#0d121f] py-4 px-6 text-center text-xs font-sans font-medium text-slate-500 shrink-0">
            AI SOC Assistant &copy; 2026 — Enterprise Security Operations Platform Engine
          </footer>
        </div>
      </div>
    </div>
  );
};
