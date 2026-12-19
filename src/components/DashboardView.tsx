import { FileText, Mail, MessageSquare, QrCode } from 'lucide-react';
import type { AnalysisReport, ProviderReadiness } from '../types/phishguard';
import type { AuthUserView } from '../types/auth';
import { formatRelativeDate, verdictLabel, verdictTextClass } from './VerdictHelpers';

interface DashboardViewProps {
  user: AuthUserView;
  reports: AnalysisReport[];
  readiness: ProviderReadiness;
  inactivityTimeoutSec: number;
  onQuickScan: () => void;
  onOpenReport: (report: AnalysisReport) => void;
  onOpenReview: () => void;
}

export function DashboardView({
  user,
  reports,
  readiness,
  inactivityTimeoutSec,
  onQuickScan,
  onOpenReport,
  onOpenReview,
}: DashboardViewProps) {
  const totalScans = reports.length;
  const confirmed = reports.filter((r) => r.verdict === 'CONFIRMED_SCAM').length;
  const unverified = reports.filter((r) => r.verdict === 'UNVERIFIED_REPORT').length;
  const notConfirmed = reports.filter((r) => r.verdict === 'NOT_CONFIRMED').length;
  const pendingReviews = reports.filter((r) => r.review_status === 'pending').length;

  const pct = (val: number) => (totalScans > 0 ? Math.round((val / totalScans) * 100) : 0);

  const configuredIntelCount = [
    readiness.virusTotal,
    readiness.googleSafeBrowsing,
    readiness.urlhaus,
  ].filter(Boolean).length;

  const categoryCounts = new Map<string, number>();
  for (const r of reports) {
    categoryCounts.set(r.category, (categoryCounts.get(r.category) ?? 0) + 1);
  }
  const topCategories = Array.from(categoryCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5);

  const cards = [
    { label: 'Total scans', value: totalScans, note: 'Stored reports' },
    { label: 'Confirmed scam', value: confirmed, note: 'Human-verified outcomes' },
    { label: 'Unverified report', value: unverified, note: 'Needs verification' },
    { label: 'Not confirmed', value: notConfirmed, note: 'Does not mean safe' },
  ];

  const notifications: string[] = [];
  if (pendingReviews > 0) {
    notifications.push(`${pendingReviews} report(s) are waiting in the human review queue.`);
  }
  if (configuredIntelCount < 3) {
    notifications.push(
      `${3 - configuredIntelCount} external threat intelligence provider(s) lack API keys; failed/unavailable lookups are never treated as clean.`
    );
  }
  if (!user.email_verified) {
    notifications.push('Your account email is not yet verified.');
  }

  return (
    <div className="max-w-6xl mx-auto space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
            Welcome, {user.full_name}
          </h1>
          <p className="text-sm text-[#64748B] dark:text-[#94A3B8] mt-1">
            Signed in as <span className="font-mono">{user.email_masked}</span>
            <span className="mx-2" aria-hidden="true">·</span>
            Role: <span className="capitalize">{user.role}</span>
            <span className="mx-2" aria-hidden="true">·</span>
            Auto-lock: {Math.round(inactivityTimeoutSec / 60)} min inactivity
          </p>
        </div>

        <button
          type="button"
          onClick={onQuickScan}
          className="px-4 py-2 text-sm font-semibold text-white bg-[#1E3A5F] hover:bg-[#162D4A] dark:bg-[#2563EB] dark:hover:bg-[#1D4ED8] rounded-md cursor-pointer whitespace-nowrap"
        >
          New scan
        </button>
      </div>

      {/* Real Backend KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {cards.map((card) => (
          <div
            key={card.label}
            className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-5"
          >
            <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">{card.label}</div>
            <div className="text-3xl font-semibold font-mono tabular-nums text-[#0F172A] dark:text-[#F8FAFC] mt-1">
              {card.value}
            </div>
            <div className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1">{card.note}</div>
          </div>
        ))}
      </div>

      {/* Verdict Breakdown & Quick Scan */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <section className="lg:col-span-7 bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-6 space-y-5">
          <div>
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              Verdict distribution
            </h2>
            <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
              Calculated directly from actual backend report records.
            </p>
          </div>

          <div className="space-y-4">
            {[
              { label: 'Confirmed Scam', count: confirmed, color: 'bg-[#B91C1C]' },
              { label: 'Unverified Report', count: unverified, color: 'bg-[#B45309]' },
              { label: 'Not Confirmed', count: notConfirmed, color: 'bg-[#475569] dark:bg-[#64748B]' },
            ].map((bar) => (
              <div key={bar.label} className="space-y-1.5">
                <div className="flex justify-between text-xs">
                  <span className="font-medium text-[#334155] dark:text-[#CBD5E1]">{bar.label}</span>
                  <span className="font-mono tabular-nums text-[#64748B] dark:text-[#94A3B8]">
                    {bar.count} ({pct(bar.count)}%)
                  </span>
                </div>
                <div className="h-2.5 w-full bg-[#E2E8F0] dark:bg-[#1E3352] rounded overflow-hidden">
                  <div className={`h-full ${bar.color}`} style={{ width: `${pct(bar.count)}%` }} />
                </div>
              </div>
            ))}
          </div>

          {topCategories.length > 0 && (
            <div className="pt-4 border-t border-[#E2E8F0] dark:border-[#1E3352] space-y-2">
              <div className="text-xs font-semibold text-[#334155] dark:text-[#CBD5E1]">
                Observed threat categories
              </div>
              <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-[#475569] dark:text-[#94A3B8]">
                {topCategories.map(([cat, count]) => (
                  <span key={cat} className="font-mono tabular-nums">
                    <span className="font-sans">{cat}</span>: {count}
                  </span>
                ))}
              </div>
            </div>
          )}
        </section>

        <section className="lg:col-span-5 bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-6 space-y-5">
          <div>
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              Quick scan options
            </h2>
            <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
              All four existing PhishGuard ingestion channels remain active.
            </p>
          </div>
          <div className="grid grid-cols-2 gap-3">
            {[
              { label: 'Email / EML', icon: Mail },
              { label: 'QR Code', icon: QrCode },
              { label: 'SMS / Chat', icon: MessageSquare },
              { label: 'Document / OCR', icon: FileText },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.label}
                  type="button"
                  onClick={onQuickScan}
                  className="p-3.5 text-left rounded-md border border-[#E2E8F0] dark:border-[#1E3352] hover:bg-[#F8FAFC] dark:hover:bg-[#172A46] transition-colors cursor-pointer"
                >
                  <Icon className="w-4 h-4 text-[#1E3A5F] dark:text-[#60A5FA] mb-2" />
                  <div className="text-xs font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
                    {item.label}
                  </div>
                </button>
              );
            })}
          </div>

          <div className="pt-4 border-t border-[#E2E8F0] dark:border-[#1E3352] space-y-2">
            <div className="text-xs font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              Security notifications
            </div>
            {notifications.length === 0 ? (
              <p className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                No pending security alerts right now.
              </p>
            ) : (
              <ul className="space-y-1.5 text-xs text-[#475569] dark:text-[#CBD5E1] list-disc pl-4">
                {notifications.map((n, idx) => (
                  <li key={idx}>{n}</li>
                ))}
              </ul>
            )}
            {pendingReviews > 0 && (
              <button
                type="button"
                onClick={onOpenReview}
                className="text-xs font-semibold text-[#1E3A5F] dark:text-[#60A5FA] hover:underline cursor-pointer"
              >
                Open human review queue
              </button>
            )}
          </div>
        </section>
      </div>

      {/* Recent Scan Activity */}
      <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#E2E8F0] dark:border-[#1E3352]">
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
            Recent scan activity
          </h2>
        </div>
        {reports.length === 0 ? (
          <div className="p-8 text-center text-sm text-[#64748B] dark:text-[#94A3B8]">
            No scans recorded yet. Start your first inspection above.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-[#F8FAFC] dark:bg-[#0B1626] text-xs text-[#475569] dark:text-[#94A3B8] border-b border-[#E2E8F0] dark:border-[#1E3352]">
                <tr>
                  <th className="text-left font-medium px-6 py-3">Report</th>
                  <th className="text-left font-medium px-4 py-3">Verdict</th>
                  <th className="text-right font-medium px-4 py-3">Risk</th>
                  <th className="text-right font-medium px-6 py-3">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
                {reports.slice(0, 6).map((r) => (
                  <tr
                    key={r.id}
                    onClick={() => onOpenReport(r)}
                    className="hover:bg-[#F8FAFC] dark:hover:bg-[#172A46] cursor-pointer"
                  >
                    <td className="px-6 py-3">
                      <div className="font-medium text-[#0F172A] dark:text-[#F1F5F9] truncate max-w-md">
                        {r.title}
                      </div>
                      <div className="text-xs font-mono text-[#64748B] dark:text-[#94A3B8]">
                        {r.id} · <span className="font-sans">{r.category}</span>
                      </div>
                    </td>
                    <td className={`px-4 py-3 text-xs font-semibold ${verdictTextClass(r.verdict)}`}>
                      {verdictLabel(r.verdict)}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums font-medium">
                      {r.risk_score}
                    </td>
                    <td className="px-6 py-3 text-right text-xs font-mono tabular-nums text-[#64748B] dark:text-[#94A3B8]">
                      {formatRelativeDate(r.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
