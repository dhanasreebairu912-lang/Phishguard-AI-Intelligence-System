import { useState } from 'react';
import type { BenchmarkSummary } from '../types/phishguard';
import { verdictLabel, verdictTextClass } from './VerdictHelpers';

export function BenchmarkView() {
  const [data, setData] = useState<BenchmarkSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function runSuite() {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/benchmark');
      if (!res.ok) throw new Error('Benchmark endpoint failed.');
      const json = (await res.json()) as BenchmarkSummary;
      setData(json);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to run benchmark.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Evaluation benchmark</h1>
          <p className="text-sm text-[#475569] dark:text-[#CBD5E1] mt-1 max-w-2xl">
            Measure precision, recall, false-positive rate, and false-negative rate on the 20
            built-in labeled scenarios covering phishing, fake jobs, QR codes, unknown URLs,
            timeouts, and legitimate messages.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void runSuite()}
          disabled={loading}
          className="px-4 py-2 text-sm font-semibold text-white bg-[#1E3A5F] rounded-md hover:bg-[#162D4A] disabled:opacity-60 cursor-pointer whitespace-nowrap"
        >
          {loading ? 'Running...' : 'Run 20-case benchmark'}
        </button>
      </div>

      {error && (
        <div className="p-3.5 rounded-md border border-[#FECACA] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#450A0A]/40 text-sm text-[#991B1B] dark:text-[#FCA5A5]">
          {error}
        </div>
      )}

      {!data ? (
        <div className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-10 text-center text-sm text-[#64748B] dark:text-[#94A3B8]">
          Run the benchmark to inspect measured metrics using your current evidence weights.
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {[
              { label: 'Precision', value: `${data.precision}%`, sub: `TP ${data.true_positives} / (TP+FP ${data.true_positives + data.false_positives})` },
              { label: 'Recall', value: `${data.recall}%`, sub: `TP ${data.true_positives} / (TP+FN ${data.true_positives + data.false_negatives})` },
              { label: 'False positive rate', value: `${data.false_positive_rate}%`, sub: `FP ${data.false_positives} / ${data.false_positives + data.true_negatives} legit` },
              { label: 'False negative rate', value: `${data.false_negative_rate}%`, sub: `FN ${data.false_negatives} / ${data.false_negatives + data.true_positives} scams` },
            ].map((m) => (
              <div key={m.label} className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-5">
                <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">{m.label}</div>
                <div className="text-2xl font-semibold font-mono tabular-nums text-[#0F172A] dark:text-[#F1F5F9] mt-1">
                  {m.value}
                </div>
                <div className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1 font-mono tabular-nums">{m.sub}</div>
              </div>
            ))}
          </div>

          <div className="p-4 rounded-md border border-[#E2E8F0] dark:border-[#1E3352] bg-[#F8FAFC] dark:bg-[#0B1626] text-xs text-[#475569] dark:text-[#CBD5E1]">
            {data.disclaimer}
          </div>

          <div className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-[#F8FAFC] dark:bg-[#0B1626] text-xs text-[#475569] dark:text-[#CBD5E1] border-b border-[#E2E8F0] dark:border-[#1E3352]">
                  <tr>
                    <th className="text-left font-medium px-6 py-3">Case</th>
                    <th className="text-left font-medium px-4 py-3">Ground truth</th>
                    <th className="text-left font-medium px-4 py-3">Predicted verdict</th>
                    <th className="text-right font-medium px-4 py-3">Score</th>
                    <th className="text-left font-medium px-4 py-3">Outcome</th>
                    <th className="text-left font-medium px-6 py-3">Scenario note</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
                  {data.cases.map((c) => (
                    <tr key={c.id}>
                      <td className="px-6 py-3">
                        <div className="font-medium text-[#0F172A] dark:text-[#F1F5F9]">{c.title}</div>
                        <div className="text-xs font-mono text-[#64748B] dark:text-[#94A3B8]">
                          {c.id} · <span className="font-sans">{c.category}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 text-xs capitalize text-[#334155] dark:text-[#CBD5E1]">{c.label}</td>
                      <td className={`px-4 py-3 text-xs font-semibold ${verdictTextClass(c.verdict)}`}>
                        {verdictLabel(c.verdict)}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-[#0F172A] dark:text-[#F1F5F9]">
                        {c.risk_score}
                      </td>
                      <td className={`px-4 py-3 text-xs font-mono font-semibold ${
                        c.outcome === 'FP' || c.outcome === 'FN' ? 'text-[#B91C1C] dark:text-[#FCA5A5]' : 'text-[#334155] dark:text-[#CBD5E1]'
                      }`}>
                        {c.outcome}
                      </td>
                      <td className="px-6 py-3 text-xs text-[#475569] dark:text-[#CBD5E1]">{c.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
