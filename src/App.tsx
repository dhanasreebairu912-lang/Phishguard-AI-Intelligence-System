import { useCallback, useEffect, useRef, useState } from 'react';
import {
  BarChart3,
  ClipboardCheck,
  Database,
  FileCode2,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  X,
} from 'lucide-react';
import type {
  AnalysisReport,
  AuditLogEntry,
  EvidenceWeights,
  ProviderReadiness,
  VerifiedScamPattern,
} from './types/phishguard';
import type { AuthSessionBundle, AuthStatusInfo } from './types/auth';
import type { VoiceLang } from './utils/tts';
import { AdminSecurityView } from './components/AdminSecurityView';
import { AnalyzeView } from './components/AnalyzeView';
import { AuthGate } from './components/AuthGate';
import { BenchmarkView } from './components/BenchmarkView';
import { BlueprintView } from './components/BlueprintView';
import { DashboardView } from './components/DashboardView';
import { MemoryBankView } from './components/MemoryBankView';
import { ReportDetailView } from './components/ReportDetailView';
import { ReportsHistoryView } from './components/ReportsHistoryView';
import { SettingsView } from './components/SettingsView';

type ViewId =
  | 'dashboard'
  | 'analyze'
  | 'history'
  | 'review'
  | 'memory'
  | 'benchmark'
  | 'admin'
  | 'settings'
  | 'blueprint'
  | 'detail';

const DEFAULT_WEIGHTS: EvidenceWeights = {
  threat_intel: 0.3,
  ai_analysis: 0.28,
  sender_domain: 0.2,
  content_indicators: 0.14,
  memory_similarity: 0.08,
};

const DEFAULT_READINESS: ProviderReadiness = {
  virusTotal: false,
  googleSafeBrowsing: false,
  urlhaus: false,
  geminiAi: false,
  maxUploadBytes: 10 * 1024 * 1024,
};

export default function App() {
  const [darkMode, setDarkMode] = useState(false);
  const [authStatus, setAuthStatus] = useState<AuthStatusInfo | null>(null);
  // Session token is held strictly in JS/React memory (never localStorage/sessionStorage)
  const [session, setSession] = useState<AuthSessionBundle | null>(null);
  const [sessionNotice, setSessionNotice] = useState<string | null>(null);

  const [activeView, setActiveView] = useState<ViewId>('dashboard');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [reports, setReports] = useState<AnalysisReport[]>([]);
  const [selectedReport, setSelectedReport] = useState<AnalysisReport | null>(null);
  const [patterns, setPatterns] = useState<VerifiedScamPattern[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [readiness, setReadiness] = useState<ProviderReadiness>(DEFAULT_READINESS);
  const [weights, setWeights] = useState<EvidenceWeights>(DEFAULT_WEIGHTS);
  const [preferredLang, setPreferredLang] = useState<VoiceLang>('en');

  const inactivityTimerRef = useRef<number | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
  }, [darkMode]);

  const loadAuthStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/auth/status');
      if (res.ok) {
        setAuthStatus((await res.json()) as AuthStatusInfo);
      }
    } catch (err) {
      console.error('Unable to fetch auth status:', err);
    }
  }, []);

  useEffect(() => {
    void loadAuthStatus();
  }, [loadAuthStatus]);

  const refreshData = useCallback(async () => {
    try {
      const [reportsRes, memoryRes, readyRes, weightsRes] = await Promise.all([
        fetch('/api/reports'),
        fetch('/api/memory'),
        fetch('/api/readiness'),
        fetch('/api/settings/weights'),
      ]);
      if (reportsRes.ok) {
        setReports((await reportsRes.json()) as AnalysisReport[]);
      }
      if (memoryRes.ok) {
        const mem = (await memoryRes.json()) as {
          verified_patterns: VerifiedScamPattern[];
          audit_logs: AuditLogEntry[];
        };
        setPatterns(mem.verified_patterns);
        setAuditLogs(mem.audit_logs);
      }
      if (readyRes.ok) {
        setReadiness((await readyRes.json()) as ProviderReadiness);
      }
      if (weightsRes.ok) {
        setWeights((await weightsRes.json()) as EvidenceWeights);
      }
    } catch (err) {
      console.error('Failed to load PhishGuard state:', err);
    }
  }, []);

  useEffect(() => {
    if (session) {
      void refreshData();
    }
  }, [session, refreshData]);

  const handleLogout = useCallback(
    async (notice?: string) => {
      if (session?.access_token) {
        try {
          await fetch('/api/auth/logout', {
            method: 'POST',
            headers: { Authorization: `Bearer ${session.access_token}` },
          });
        } catch {
          // Always clear local UI state even if network fails
        }
      }
      if (inactivityTimerRef.current !== null) {
        window.clearTimeout(inactivityTimerRef.current);
        inactivityTimerRef.current = null;
      }
      // Clear sensitive visible state immediately
      setSession(null);
      setSelectedReport(null);
      setReports([]);
      setPatterns([]);
      setAuditLogs([]);
      setActiveView('dashboard');
      setSessionNotice(notice ?? null);
      void loadAuthStatus();
    },
    [session, loadAuthStatus]
  );

  const handleLogoutAllDevices = useCallback(async () => {
    if (session?.access_token) {
      try {
        await fetch('/api/auth/logout-all', {
          method: 'POST',
          headers: { Authorization: `Bearer ${session.access_token}` },
        });
      } catch {
        // Proceed to clear local state
      }
    }
    void handleLogout('All active sessions for your account were revoked.');
  }, [session, handleLogout]);

  // Automatic inactivity lock / timeout
  useEffect(() => {
    if (!session) return;
    const timeoutMs = (session.inactivity_timeout_sec || 900) * 1000;

    const reset = () => {
      if (inactivityTimerRef.current !== null) {
        window.clearTimeout(inactivityTimerRef.current);
      }
      inactivityTimerRef.current = window.setTimeout(() => {
        void handleLogout(
          'Your session locked after inactivity. Sensitive data was cleared; sign in again.'
        );
      }, timeoutMs);
    };

    reset();
    const events: Array<keyof WindowEventMap> = ['pointerdown', 'keydown', 'scroll'];
    for (const ev of events) {
      window.addEventListener(ev, reset, { passive: true });
    }
    return () => {
      if (inactivityTimerRef.current !== null) {
        window.clearTimeout(inactivityTimerRef.current);
      }
      for (const ev of events) {
        window.removeEventListener(ev, reset);
      }
    };
  }, [session, handleLogout]);

  if (!authStatus) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F6F8FA] dark:bg-[#081220] text-sm text-[#64748B]">
        Initializing PhishGuard security context...
      </div>
    );
  }

  if (!session) {
    return (
      <AuthGate
        status={authStatus}
        darkMode={darkMode}
        onToggleDarkMode={() => setDarkMode((d) => !d)}
        sessionNotice={sessionNotice}
        onAuthenticated={(bundle) => {
          setSessionNotice(null);
          setSession(bundle);
          setActiveView('dashboard');
          void loadAuthStatus();
        }}
      />
    );
  }

  const pendingReviewCount = reports.filter((r) => r.review_status === 'pending').length;

  const navItems: Array<{
    id: Exclude<ViewId, 'detail'>;
    label: string;
    icon: typeof ShieldAlert;
    count?: number;
  }> = [
    { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { id: 'analyze', label: 'Analyze', icon: ShieldAlert },
    { id: 'history', label: 'Reports & History', icon: History, count: reports.length },
    { id: 'review', label: 'Human Review', icon: ClipboardCheck, count: pendingReviewCount },
    { id: 'memory', label: 'Memory Bank', icon: Database, count: patterns.length },
    { id: 'benchmark', label: 'Benchmark', icon: BarChart3 },
    ...(session.user.role === 'admin'
      ? [{ id: 'admin' as const, label: 'Admin Security', icon: ShieldCheck }]
      : []),
    { id: 'settings', label: 'Settings & Voice', icon: Settings },
    { id: 'blueprint', label: 'System Blueprint', icon: FileCode2 },
  ];

  const breadcrumbLabel: Record<ViewId, string> = {
    dashboard: 'Dashboard',
    analyze: 'Analyze',
    history: 'Reports & History',
    review: 'Human Review Queue',
    memory: 'Verified Memory Bank',
    benchmark: 'Evaluation Benchmark',
    admin: 'Admin Security',
    settings: 'Settings & Voice',
    blueprint: 'System Blueprint',
    detail: selectedReport ? `Report ${selectedReport.id}` : 'Report Detail',
  };

  function openReport(report: AnalysisReport) {
    setSelectedReport(report);
    setActiveView('detail');
    setMobileNavOpen(false);
  }

  function handleReportCreated(report: AnalysisReport) {
    setReports((prev) => [report, ...prev.filter((r) => r.id !== report.id)]);
    setSelectedReport(report);
    setActiveView('detail');
    void refreshData();
  }

  function handleReviewSaved(updated: AnalysisReport) {
    setReports((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
    setSelectedReport(updated);
    void refreshData();
  }

  const sidebarContent = (
    <div className="flex flex-col h-full">
      <div className="h-14 px-5 flex items-center justify-between border-b border-[#E2E8F0] dark:border-[#1E3352]">
        <button
          type="button"
          onClick={() => {
            setActiveView('dashboard');
            setMobileNavOpen(false);
          }}
          className="text-base font-bold tracking-tight text-[#0F172A] dark:text-[#F8FAFC] cursor-pointer whitespace-nowrap"
        >
          PhishGuard
        </button>
        <button
          type="button"
          onClick={() => setMobileNavOpen(false)}
          className="lg:hidden p-1 text-[#475569] dark:text-[#94A3B8] cursor-pointer"
          aria-label="Close navigation"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        {navItems.map((item) => {
          const Icon = item.icon;
          const active =
            activeView === item.id || (activeView === 'detail' && item.id === 'history');
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setActiveView(item.id);
                setMobileNavOpen(false);
              }}
              className={`w-full flex items-center justify-between gap-2 px-3 py-2 text-sm rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                active
                  ? 'bg-[#E2E8F0]/70 dark:bg-[#172A46] text-[#0F172A] dark:text-[#F8FAFC] font-semibold'
                  : 'text-[#475569] dark:text-[#94A3B8] hover:bg-[#F1F5F9] dark:hover:bg-[#13223A] hover:text-[#0F172A] dark:hover:text-[#F1F5F9] font-medium'
              }`}
            >
              <span className="flex items-center gap-2.5 truncate">
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </span>
              {typeof item.count === 'number' && item.count > 0 && (
                <span className="text-xs font-mono tabular-nums text-[#64748B] dark:text-[#94A3B8]">
                  {item.count}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="px-4 py-4 border-t border-[#E2E8F0] dark:border-[#1E3352] space-y-3">
        <div className="text-xs">
          <div className="font-medium text-[#0F172A] dark:text-[#F1F5F9] truncate">
            {session.user.full_name}
          </div>
          <div className="font-mono text-[11px] text-[#64748B] dark:text-[#94A3B8] truncate">
            {session.user.email_masked}
          </div>
        </div>
        <button
          type="button"
          onClick={() => void handleLogout()}
          className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-[#CBD5E1] dark:border-[#284166] text-[#334155] dark:text-[#CBD5E1] hover:bg-[#F8FAFC] dark:hover:bg-[#172A46] cursor-pointer"
        >
          <LogOut className="w-3.5 h-3.5" />
          Sign out
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#F6F8FA] dark:bg-[#081220] text-[#0F172A] dark:text-[#E2E8F0]">
      <aside className="hidden lg:block w-60 shrink-0 bg-white dark:bg-[#0F1D32] border-r border-[#E2E8F0] dark:border-[#1E3352] sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="fixed inset-0 bg-[#0F172A]/40" onClick={() => setMobileNavOpen(false)} />
          <aside className="relative z-50 w-64 max-w-[80vw] bg-white dark:bg-[#0F1D32] h-full border-r border-[#E2E8F0] dark:border-[#1E3352]">
            {sidebarContent}
          </aside>
        </div>
      )}

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 sticky top-0 z-20 bg-white/95 dark:bg-[#0F1D32]/95 backdrop-blur border-b border-[#E2E8F0] dark:border-[#1E3352] px-4 sm:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden p-1.5 -ml-1.5 text-[#334155] dark:text-[#CBD5E1] cursor-pointer"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-sm text-[#64748B] dark:text-[#94A3B8] truncate whitespace-nowrap">
              <span>PhishGuard</span>
              <span className="mx-2 text-[#CBD5E1] dark:text-[#284166]" aria-hidden="true">
                /
              </span>
              <span className="text-[#0F172A] dark:text-[#F8FAFC] font-medium">
                {breadcrumbLabel[activeView]}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              className="p-2 rounded-md border border-[#E2E8F0] dark:border-[#284166] text-[#475569] dark:text-[#CBD5E1] hover:bg-[#F1F5F9] dark:hover:bg-[#172A46] cursor-pointer"
              aria-label={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
            <button
              type="button"
              onClick={() => setActiveView('analyze')}
              className="px-3.5 py-1.5 text-xs font-semibold text-white bg-[#1E3A5F] hover:bg-[#162D4A] dark:bg-[#2563EB] dark:hover:bg-[#1D4ED8] rounded-md transition-colors cursor-pointer whitespace-nowrap"
            >
              New Analysis
            </button>
          </div>
        </header>

        <main className="flex-1 px-4 sm:px-8 py-8">
          {activeView === 'dashboard' && (
            <DashboardView
              user={session.user}
              reports={reports}
              readiness={readiness}
              inactivityTimeoutSec={session.inactivity_timeout_sec}
              onQuickScan={() => setActiveView('analyze')}
              onOpenReport={openReport}
              onOpenReview={() => setActiveView('review')}
            />
          )}

          {activeView === 'analyze' && (
            <AnalyzeView
              onReportCreated={handleReportCreated}
              maxUploadBytes={readiness.maxUploadBytes}
            />
          )}

          {activeView === 'detail' && selectedReport && (
            <ReportDetailView
              report={selectedReport}
              preferredLang={preferredLang}
              onChangePreferredLang={setPreferredLang}
              onBack={() => setActiveView('history')}
              onReviewSaved={handleReviewSaved}
            />
          )}

          {activeView === 'history' && (
            <ReportsHistoryView
              reports={reports}
              mode="history"
              onOpenReport={openReport}
              onStartNew={() => setActiveView('analyze')}
            />
          )}

          {activeView === 'review' && (
            <ReportsHistoryView
              reports={reports}
              mode="review_queue"
              onOpenReport={openReport}
              onStartNew={() => setActiveView('analyze')}
            />
          )}

          {activeView === 'memory' && (
            <MemoryBankView patterns={patterns} auditLogs={auditLogs} />
          )}

          {activeView === 'benchmark' && <BenchmarkView />}

          {activeView === 'admin' && (
            <AdminSecurityView
              accessToken={session.access_token}
              readiness={readiness}
              onLogoutAllDevices={() => void handleLogoutAllDevices()}
            />
          )}

          {activeView === 'settings' && (
            <SettingsView
              preferredLang={preferredLang}
              onChangePreferredLang={setPreferredLang}
              readiness={readiness}
              weights={weights}
              onWeightsUpdated={(w) => {
                setWeights(w);
                void refreshData();
              }}
            />
          )}

          {activeView === 'blueprint' && <BlueprintView />}
        </main>
      </div>
    </div>
  );
}
