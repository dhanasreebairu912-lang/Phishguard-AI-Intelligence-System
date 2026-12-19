import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import type { AnalysisReport } from '../types/phishguard';
import {
  formatRelativeDate,
  inputCategoryLabel,
  verdictLabel,
  verdictTextClass,
} from './VerdictHelpers';

interface ReportsHistoryViewProps {
  reports: AnalysisReport[];
  mode: 'history' | 'review_queue';
  onOpenReport: (report: AnalysisReport) => void;
  onStartNew: () => void;
}

type FilterOption = 'all' | 'CONFIRMED_SCAM' | 'UNVERIFIED_REPORT' | 'NOT_CONFIRMED' | 'pending';

export function ReportsHistoryView({
  reports,
  mode,
  onOpenReport,
  onStartNew,
}: ReportsHistoryViewProps) {
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<FilterOption>(mode === 'review_queue' ? 'pending' : 'all');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return reports.filter((r) => {
      if (filter === 'pending' && r.review_status !== 'pending') return false;
      if (
        (filter === 'CONFIRMED_SCAM' ||
          filter === 'UNVERIFIED_REPORT' ||
          filter === 'NOT_CONFIRMED') &&
        r.verdict !== filter
      ) {
        return false;
      }
      if (!q) return true;
      return (
        r.title.toLowerCase().includes(q) ||
        r.id.toLowerCase().includes(q) ||
        r.category.toLowerCase().includes(q) ||
        r.sanitized_content.toLowerCase().includes(q)
      );
    });
  }, [reports, search, filter]);

  const filterButtons: Array<{ id: FilterOption; label: string }> = [
    { id: 'all', label: 'All' },
    { id: 'pending', label: 'Needs Review' },
    { id: 'CONFIRMED_SCAM', label: 'Confirmed Scam' },
    { id: 'UNVERIFIED_REPORT', label: 'Unverified' },
    { id: 'NOT_CONFIRMED', label: 'Not Confirmed' },
  ];

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
            {mode === 'review_queue' ? 'Human review queue' : 'Reports & analysis history'}
          </h1>
          <p className="text-sm text-[#475569] dark:text-[#CBD5E1] mt-1">
            {mode === 'review_queue'
              ? 'Inspect uncertain, conflicting, or high-risk submissions before confirming scams or retaining memory patterns.'
              : 'All user submissions remain logically separated from the verified scam pattern bank.'}
          </p>
        </div>
        <button
          type="button"
          onClick={onStartNew}
          className="px-4 py-2 text-sm font-medium text-white bg-[#1E3A5F] rounded-md hover:bg-[#162D4A] cursor-pointer whitespace-nowrap"
        >
          New analysis
        </button>
      </div>

      {/* Controls */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="inline-flex flex-wrap items-center gap-1 p-1 bg-[#E2E8F0]/60 dark:bg-[#0B1626] rounded-lg">
          {filterButtons.map((btn) => (
            <button
              key={btn.id}
              type="button"
              onClick={() => setFilter(btn.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                filter === btn.id
                  ? 'bg-white dark:bg-[#0F1D32] text-[#0F172A] dark:text-[#F1F5F9]'
                  : 'text-[#475569] dark:text-[#CBD5E1] hover:text-[#0F172A] dark:text-[#F1F5F9]'
              }`}
            >
              {btn.label}
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-72">
          <Search className="w-4 h-4 text-[#64748B] dark:text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search ID, title, or category"
            className="w-full pl-9 pr-3 py-2 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md bg-white dark:bg-[#0F1D32] focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]/20"
          />
        </div>
      </div>

      {/* Data table */}
      <div className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg overflow-hidden">
        {filtered.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <div className="text-sm font-medium text-[#0F172A] dark:text-[#F1F5F9]">No matching reports</div>
            <p className="text-xs text-[#64748B] dark:text-[#94A3B8]">
              Adjust your search filter or submit a new suspicious item for inspection.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-[#F8FAFC] dark:bg-[#0B1626] text-xs text-[#475569] dark:text-[#CBD5E1] border-b border-[#E2E8F0] dark:border-[#1E3352]">
                <tr>
                  <th className="text-left font-medium px-6 py-3">Report</th>
                  <th className="text-left font-medium px-4 py-3">Input</th>
                  <th className="text-left font-medium px-4 py-3">Verdict</th>
                  <th className="text-right font-medium px-4 py-3">Risk</th>
                  <th className="text-left font-medium px-4 py-3">Review</th>
                  <th className="text-right font-medium px-6 py-3">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
                {filtered.map((r) => (
                  <tr
                    key={r.id}
                    onClick={() => onOpenReport(r)}
                    className="hover:bg-[#F8FAFC] dark:hover:bg-[#172A46] dark:bg-[#0B1626] cursor-pointer transition-colors"
                  >
                    <td className="px-6 py-3.5 max-w-md">
                      <div className="font-medium text-[#0F172A] dark:text-[#F1F5F9] truncate">{r.title}</div>
                      <div className="text-xs text-[#64748B] dark:text-[#94A3B8] font-mono tabular-nums mt-0.5">
                        {r.id}
                        <span className="mx-1.5 font-sans" aria-hidden="true">·</span>
                        <span className="font-sans">{r.category}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3.5 text-xs text-[#475569] dark:text-[#CBD5E1] whitespace-nowrap">
                      {inputCategoryLabel(r.input_category)}
                    </td>
                    <td className={`px-4 py-3.5 text-xs font-semibold whitespace-nowrap ${verdictTextClass(r.verdict)}`}>
                      {verdictLabel(r.verdict)}
                    </td>
                    <td className="px-4 py-3.5 text-right font-mono tabular-nums font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                      {r.risk_score}
                    </td>
                    <td className="px-4 py-3.5 text-xs text-[#475569] dark:text-[#CBD5E1] whitespace-nowrap">
                      {r.review_status === 'reviewed'
                        ? 'Reviewed'
                        : r.review_status === 'pending'
                          ? 'Needs review'
                          : 'Optional'}
                    </td>
                    <td className="px-6 py-3.5 text-right text-xs font-mono tabular-nums text-[#64748B] dark:text-[#94A3B8] whitespace-nowrap">
                      {formatRelativeDate(r.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
