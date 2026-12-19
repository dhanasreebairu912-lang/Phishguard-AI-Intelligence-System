import type { AuditLogEntry, VerifiedScamPattern } from '../types/phishguard';
import { formatRelativeDate } from './VerdictHelpers';

interface MemoryBankViewProps {
  patterns: VerifiedScamPattern[];
  auditLogs: AuditLogEntry[];
}

export function MemoryBankView({ patterns, auditLogs }: MemoryBankViewProps) {
  return (
    <div className="max-w-6xl mx-auto space-y-8">
      <div>
        <h1 className="text-2xl font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Verified scam pattern memory</h1>
        <p className="text-sm text-[#475569] dark:text-[#CBD5E1] mt-1 max-w-3xl leading-relaxed">
          Logically isolated from unverified user submissions. Only sanitized patterns from
          authorized human-confirmed scam reports are retained here. During analysis, similarity
          matches serve strictly as supporting context—never proof of fraud on their own.
        </p>
      </div>

      <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#E2E8F0] dark:border-[#1E3352] flex items-center justify-between">
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Retained verified patterns</h2>
          <span className="text-xs font-mono tabular-nums text-[#64748B] dark:text-[#94A3B8]">
            {patterns.length} pattern(s)
          </span>
        </div>
        <div className="divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
          {patterns.map((p) => (
            <div key={p.id} className="px-6 py-4 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-sm font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                  <span className="font-mono">{p.id}</span>
                  <span className="mx-2 text-[#CBD5E1]" aria-hidden="true">·</span>
                  <span>{p.category}</span>
                  <span className="mx-2 text-[#CBD5E1]" aria-hidden="true">·</span>
                  <span className="text-xs font-normal text-[#64748B] dark:text-[#94A3B8]">
                    Source: {p.source_report_id}
                  </span>
                </div>
                <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                  {p.verification_source} · {formatRelativeDate(p.verified_at)}
                </div>
              </div>
              <p className="text-sm text-[#334155] dark:text-[#CBD5E1] leading-relaxed">{p.sanitized_excerpt}</p>
              <div className="text-xs text-[#64748B] dark:text-[#94A3B8] flex flex-wrap gap-x-3 gap-y-1">
                {p.domains.length > 0 && (
                  <span className="font-mono">Domains: {p.domains.join(', ')}</span>
                )}
                {p.tactics.length > 0 && <span>Tactics: {p.tactics.join(', ')}</span>}
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#E2E8F0] dark:border-[#1E3352]">
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Audit trail</h2>
          <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
            Tracks report creation, weight adjustments, human review decisions, and verified memory retention.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-[#F8FAFC] dark:bg-[#0B1626] text-xs text-[#475569] dark:text-[#CBD5E1] border-b border-[#E2E8F0] dark:border-[#1E3352]">
              <tr>
                <th className="text-left font-medium px-6 py-3">Time</th>
                <th className="text-left font-medium px-4 py-3">Actor</th>
                <th className="text-left font-medium px-4 py-3">Action</th>
                <th className="text-left font-medium px-6 py-3">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
              {auditLogs.slice(0, 40).map((log) => (
                <tr key={log.id}>
                  <td className="px-6 py-2.5 text-xs font-mono tabular-nums text-[#64748B] dark:text-[#94A3B8] whitespace-nowrap">
                    {formatRelativeDate(log.timestamp)}
                  </td>
                  <td className="px-4 py-2.5 text-xs text-[#0F172A] dark:text-[#F1F5F9] whitespace-nowrap">{log.actor}</td>
                  <td className="px-4 py-2.5 text-xs font-mono text-[#334155] dark:text-[#CBD5E1] whitespace-nowrap">
                    {log.action}
                  </td>
                  <td className="px-6 py-2.5 text-xs text-[#475569] dark:text-[#CBD5E1]">{log.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
