import { useState } from 'react';
import { ArrowLeft, Square, Volume2 } from 'lucide-react';
import type { AnalysisReport } from '../types/phishguard';
import { speakAlert, stopSpeaking, type VoiceLang } from '../utils/tts';
import {
  formatRelativeDate,
  inputCategoryLabel,
  intelStateLabel,
  intelStateTextClass,
  verdictLabel,
  verdictSubtitle,
  verdictTextClass,
} from './VerdictHelpers';

interface ReportDetailViewProps {
  report: AnalysisReport;
  preferredLang: VoiceLang;
  onChangePreferredLang: (lang: VoiceLang) => void;
  onBack: () => void;
  onReviewSaved: (updated: AnalysisReport) => void;
}

export function ReportDetailView({
  report,
  preferredLang,
  onChangePreferredLang,
  onBack,
  onReviewSaved,
}: ReportDetailViewProps) {
  const [speaking, setSpeaking] = useState(false);
  const [voiceMessage, setVoiceMessage] = useState<string | null>(null);

  const [reviewerName, setReviewerName] = useState('');
  const [reviewerRole, setReviewerRole] = useState('Security Analyst');
  const [decision, setDecision] = useState<'CONFIRMED_SCAM' | 'NOT_CONFIRMED'>('CONFIRMED_SCAM');
  const [notes, setNotes] = useState('');
  const [retainToMemory, setRetainToMemory] = useState(true);
  const [reviewSaving, setReviewSaving] = useState(false);
  const [reviewError, setReviewError] = useState<string | null>(null);
  const [reviewSuccess, setReviewSuccess] = useState<string | null>(null);

  function handlePlayVoice() {
    setVoiceMessage(null);
    const text = preferredLang === 'te' ? report.voice_te : report.voice_en;
    const status = speakAlert(preferredLang, text, () => setSpeaking(false));
    if (!status.supported) {
      setSpeaking(false);
      setVoiceMessage(status.message);
      return;
    }
    setSpeaking(true);
    setVoiceMessage(status.message);
  }

  function handleStopVoice() {
    stopSpeaking();
    setSpeaking(false);
  }

  async function handleReviewSubmit(e: React.FormEvent) {
    e.preventDefault();
    setReviewError(null);
    setReviewSuccess(null);
    if (reviewerName.trim().length < 2) {
      setReviewError('Enter the reviewer name to record an auditable decision.');
      return;
    }
    setReviewSaving(true);
    try {
      const res = await fetch(`/api/reports/${encodeURIComponent(report.id)}/review`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          decision,
          reviewer_name: reviewerName.trim(),
          reviewer_role: reviewerRole.trim() || 'Security Analyst',
          notes: notes.trim(),
          retain_to_memory: decision === 'CONFIRMED_SCAM' && retainToMemory,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Could not record human review.');
      }
      setReviewSuccess(
        data.retainedPattern
          ? `Decision recorded and sanitized pattern ${data.retainedPattern.id} retained in verified memory.`
          : 'Decision recorded in audit log. No unverified pattern was added to verified memory.'
      );
      onReviewSaved(data.report as AnalysisReport);
    } catch (err) {
      setReviewError(err instanceof Error ? err.message : 'Review failed.');
    } finally {
      setReviewSaving(false);
    }
  }

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <button
          type="button"
          onClick={() => {
            handleStopVoice();
            onBack();
          }}
          className="inline-flex items-center gap-1.5 text-sm font-medium text-[#334155] dark:text-[#CBD5E1] hover:text-[#0F172A] dark:text-[#F1F5F9] cursor-pointer"
        >
          <ArrowLeft className="w-4 h-4" />
          Back to reports
        </button>

        <div className="flex flex-wrap items-center gap-2 text-xs text-[#64748B] dark:text-[#94A3B8] font-mono tabular-nums">
          <span>{report.id}</span>
          <span aria-hidden="true">·</span>
          <span className="font-sans">{inputCategoryLabel(report.input_category)}</span>
          <span aria-hidden="true">·</span>
          <span className="font-sans">{formatRelativeDate(report.created_at)}</span>
        </div>
      </div>

      {/* Verdict & Separate Risk Score Header */}
      <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-6">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-8 space-y-2">
            <div className="text-xs font-medium text-[#64748B] dark:text-[#94A3B8]">
              {report.category}
              <span className="mx-2" aria-hidden="true">·</span>
              Confidence: {report.confidence}
              <span className="mx-2" aria-hidden="true">·</span>
              {report.review_status === 'reviewed'
                ? 'Human review complete'
                : report.requires_human_review
                  ? 'Pending human review'
                  : 'No immediate review triggered'}
            </div>
            <h1 className="text-2xl font-semibold text-[#0F172A] dark:text-[#F1F5F9] leading-snug">{report.title}</h1>
            <div className={`text-lg font-semibold ${verdictTextClass(report.verdict)}`}>
              {verdictLabel(report.verdict)}
            </div>
            <p className="text-sm text-[#475569] dark:text-[#CBD5E1] leading-relaxed">
              {verdictSubtitle(report.verdict)}
            </p>
            <div className="pt-2 text-sm text-[#0F172A] dark:text-[#F1F5F9]">
              <span className="font-semibold">Recommended action: </span>
              {report.recommended_action}
            </div>
          </div>

          <div className="lg:col-span-4 lg:border-l lg:border-[#E2E8F0] dark:border-[#1E3352] lg:pl-6 space-y-4">
            <div>
              <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">Risk score (separate from verification)</div>
              <div className="flex items-baseline gap-2 mt-1">
                <span className="text-4xl font-semibold font-mono tabular-nums text-[#0F172A] dark:text-[#F1F5F9]">
                  {report.risk_score}
                </span>
                <span className="text-sm font-mono text-[#64748B] dark:text-[#94A3B8]">/ 100</span>
              </div>
              <div className="w-full h-2 bg-[#E2E8F0] dark:bg-[#1E3352] rounded overflow-hidden mt-2">
                <div
                  className={`h-full ${
                    report.risk_score >= 70
                      ? 'bg-[#B91C1C]'
                      : report.risk_score >= 40
                        ? 'bg-[#B45309]'
                        : 'bg-[#475569]'
                  }`}
                  style={{ width: `${report.risk_score}%` }}
                />
              </div>
            </div>

            {/* English & Telugu Voice Output */}
            <div className="pt-3 border-t border-[#F1F5F9] dark:border-[#1E3352] space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-[#334155] dark:text-[#CBD5E1]">Voice summary</span>
                <div className="inline-flex rounded-md border border-[#E2E8F0] dark:border-[#1E3352] bg-[#F8FAFC] dark:bg-[#0B1626] p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => {
                      handleStopVoice();
                      onChangePreferredLang('en');
                      setVoiceMessage(null);
                    }}
                    className={`px-2.5 py-1 rounded cursor-pointer whitespace-nowrap ${
                      preferredLang === 'en' ? 'bg-white dark:bg-[#0F1D32] text-[#0F172A] dark:text-[#F1F5F9] font-medium' : 'text-[#64748B] dark:text-[#94A3B8]'
                    }`}
                  >
                    English
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      handleStopVoice();
                      onChangePreferredLang('te');
                      setVoiceMessage(null);
                    }}
                    className={`px-2.5 py-1 rounded cursor-pointer whitespace-nowrap ${
                      preferredLang === 'te' ? 'bg-white dark:bg-[#0F1D32] text-[#0F172A] dark:text-[#F1F5F9] font-medium' : 'text-[#64748B] dark:text-[#94A3B8]'
                    }`}
                  >
                    తెలుగు
                  </button>
                </div>
              </div>
              <div className="flex items-center gap-2">
                {!speaking ? (
                  <button
                    type="button"
                    onClick={handlePlayVoice}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-[#1E3A5F] rounded hover:bg-[#162D4A] cursor-pointer whitespace-nowrap"
                  >
                    <Volume2 className="w-3.5 h-3.5" />
                    Listen ({preferredLang === 'te' ? 'Telugu' : 'English'})
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={handleStopVoice}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#B91C1C] dark:text-[#FCA5A5] border border-[#FECACA] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#450A0A]/40 rounded cursor-pointer whitespace-nowrap"
                  >
                    <Square className="w-3 h-3" />
                    Stop audio
                  </button>
                )}
              </div>
              <p className="text-xs text-[#475569] dark:text-[#CBD5E1] leading-relaxed">
                {preferredLang === 'te' ? report.voice_te : report.voice_en}
              </p>
              {voiceMessage && (
                <p className="text-[11px] text-[#64748B] dark:text-[#94A3B8]">{voiceMessage}</p>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Supporting & Conflicting Evidence + Limitations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-6 space-y-3">
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Supporting evidence</h2>
          {report.supporting_evidence.length === 0 ? (
            <p className="text-sm text-[#64748B] dark:text-[#94A3B8]">No strong suspicious indicators were identified.</p>
          ) : (
            <ul className="space-y-2 text-sm text-[#334155] dark:text-[#CBD5E1] list-disc pl-5">
              {report.supporting_evidence.map((item, i) => (
                <li key={i} className="leading-relaxed">{item}</li>
              ))}
            </ul>
          )}

          <div className="pt-4 border-t border-[#F1F5F9] dark:border-[#1E3352]">
            <h3 className="text-sm font-semibold text-[#0F172A] dark:text-[#F1F5F9] mb-2">AI reasoning</h3>
            <ul className="space-y-1.5 text-sm text-[#475569] dark:text-[#CBD5E1] list-disc pl-5">
              {report.ai_analysis.reasoning.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
            <div className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-3">
              Engine: {report.ai_analysis.provider}
              <span className="mx-1.5" aria-hidden="true">·</span>
              Model: {report.ai_analysis.model}
              {report.ai_analysis.error ? ` · Note: ${report.ai_analysis.error}` : ''}
            </div>
          </div>
        </section>

        <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-6 space-y-4">
          <div>
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9] mb-2">Conflicting evidence</h2>
            {report.conflicting_evidence.length === 0 ? (
              <p className="text-sm text-[#64748B] dark:text-[#94A3B8]">
                No direct conflicts recorded between active evidence sources.
              </p>
            ) : (
              <ul className="space-y-2 text-sm text-[#92400E] dark:text-[#FCD34D] list-disc pl-5">
                {report.conflicting_evidence.map((item, i) => (
                  <li key={i} className="leading-relaxed">{item}</li>
                ))}
              </ul>
            )}
          </div>

          <div className="pt-4 border-t border-[#F1F5F9] dark:border-[#1E3352]">
            <h3 className="text-sm font-semibold text-[#0F172A] dark:text-[#F1F5F9] mb-2">Check limitations</h3>
            {report.limitations.length === 0 ? (
              <p className="text-sm text-[#64748B] dark:text-[#94A3B8]">No missing checks reported.</p>
            ) : (
              <ul className="space-y-1.5 text-sm text-[#475569] dark:text-[#CBD5E1] list-disc pl-5">
                {report.limitations.map((item, i) => (
                  <li key={i}>{item}</li>
                ))}
              </ul>
            )}
          </div>
        </section>
      </div>

      {/* Evidence Score Breakdown Table */}
      <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#E2E8F0] dark:border-[#1E3352]">
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Risk score contribution breakdown</h2>
          <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
            Missing or unavailable checks are excluded from the denominator rather than treated as safe.
            Weights are configurable baseline values, not scientifically validated constants.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-[#F8FAFC] dark:bg-[#0B1626] text-xs text-[#475569] dark:text-[#CBD5E1] border-b border-[#E2E8F0] dark:border-[#1E3352]">
              <tr>
                <th className="text-left font-medium px-6 py-3">Component</th>
                <th className="text-left font-medium px-4 py-3">Status</th>
                <th className="text-right font-medium px-4 py-3">Weight</th>
                <th className="text-right font-medium px-4 py-3">Raw score</th>
                <th className="text-right font-medium px-4 py-3">Contribution</th>
                <th className="text-left font-medium px-6 py-3">Explanation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
              {report.evidence_contributions.map((row) => (
                <tr key={row.component} className="hover:bg-[#F8FAFC] dark:hover:bg-[#172A46] dark:bg-[#0B1626]">
                  <td className="px-6 py-3 font-medium text-[#0F172A] dark:text-[#F1F5F9] whitespace-nowrap">{row.component}</td>
                  <td className="px-4 py-3 text-xs text-[#475569] dark:text-[#CBD5E1] capitalize">{row.status}</td>
                  <td className="px-4 py-3 text-right font-mono tabular-nums text-[#334155] dark:text-[#CBD5E1]">
                    {Math.round(row.weight * 100)}%
                  </td>
                  <td className="px-4 py-3 text-right font-mono tabular-nums text-[#334155] dark:text-[#CBD5E1]">
                    {row.raw_score === null ? '—' : row.raw_score}
                  </td>
                  <td className="px-4 py-3 text-right font-mono tabular-nums font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                    {row.raw_score === null ? '—' : row.weighted_contribution.toFixed(1)}
                  </td>
                  <td className="px-6 py-3 text-xs text-[#475569] dark:text-[#CBD5E1]">{row.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Threat Intelligence Results */}
      <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#E2E8F0] dark:border-[#1E3352]">
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Threat intelligence checks</h2>
          <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
            {report.indicators.deduplicated_count} unique URL(s) normalized from {report.indicators.raw_url_count} extracted link(s).
            Failed API calls are never treated as clean.
          </p>
        </div>
        {report.threat_intel.length === 0 ? (
          <div className="px-6 py-5 text-sm text-[#64748B] dark:text-[#94A3B8]">
            No URLs were present in this submission for VirusTotal, Google Safe Browsing, or URLhaus lookup.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-[#F8FAFC] dark:bg-[#0B1626] text-xs text-[#475569] dark:text-[#CBD5E1] border-b border-[#E2E8F0] dark:border-[#1E3352]">
                <tr>
                  <th className="text-left font-medium px-6 py-3">Provider</th>
                  <th className="text-left font-medium px-4 py-3">State</th>
                  <th className="text-left font-medium px-4 py-3">URL</th>
                  <th className="text-left font-medium px-4 py-3">Summary &amp; evidence</th>
                  <th className="text-right font-medium px-6 py-3">Checked</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
                {report.threat_intel.map((t, idx) => (
                  <tr key={`${t.provider}-${idx}`} className="hover:bg-[#F8FAFC] dark:hover:bg-[#172A46] dark:bg-[#0B1626]">
                    <td className="px-6 py-3 font-medium text-[#0F172A] dark:text-[#F1F5F9] whitespace-nowrap">{t.provider}</td>
                    <td className={`px-4 py-3 text-xs whitespace-nowrap ${intelStateTextClass(t.state)}`}>
                      {intelStateLabel(t.state)}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-[#334155] dark:text-[#CBD5E1] break-all max-w-xs">{t.url}</td>
                    <td className="px-4 py-3 text-xs text-[#475569] dark:text-[#CBD5E1]">
                      <div>{t.summary}</div>
                      {t.evidence.length > 0 && (
                        <div className="text-[#64748B] dark:text-[#94A3B8] mt-0.5">{t.evidence.join(' · ')}</div>
                      )}
                    </td>
                    <td className="px-6 py-3 text-right font-mono text-[11px] text-[#64748B] dark:text-[#94A3B8] whitespace-nowrap tabular-nums">
                      {formatRelativeDate(t.checked_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Historical Memory Matches */}
      <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-6 space-y-3">
        <div>
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Similar verified scam patterns</h2>
          <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
            Memory similarity is supporting context only and is never proof of fraud on its own.
          </p>
        </div>
        {report.memory_matches.length === 0 ? (
          <p className="text-sm text-[#64748B] dark:text-[#94A3B8]">
            No similar verified scam pattern matched. Previously unseen scams remain detectable through AI, sender, and indicator analysis.
          </p>
        ) : (
          <div className="divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
            {report.memory_matches.map((m) => (
              <div key={m.pattern_id} className="py-3 first:pt-1 last:pb-1 space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-sm font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                    {m.pattern_id}
                    <span className="mx-2 text-[#CBD5E1]" aria-hidden="true">·</span>
                    <span className="font-normal text-[#475569] dark:text-[#CBD5E1]">{m.category}</span>
                    <span className="mx-2 text-[#CBD5E1]" aria-hidden="true">·</span>
                    <span className="font-normal text-xs text-[#64748B] dark:text-[#94A3B8]">Source report: {m.source_report_id}</span>
                  </div>
                  <div className="text-xs font-mono tabular-nums text-[#334155] dark:text-[#CBD5E1]">
                    {Math.round(m.similarity_score * 100)}% overlap
                  </div>
                </div>
                <p className="text-xs text-[#475569] dark:text-[#CBD5E1]">{m.pattern_summary}</p>
                <p className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                  {m.explanation} Verification source: {m.verification_source}.
                </p>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Sanitized Content & File Metadata */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-6 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Sanitized content snapshot</h2>
            <span className="text-xs text-[#64748B] dark:text-[#94A3B8] tabular-nums">
              {report.indicators.redaction_summary.redacted_count} secret(s) redacted
            </span>
          </div>
          {report.qr_decoded_payload && (
            <div className="p-3 rounded border border-[#E2E8F0] dark:border-[#1E3352] bg-[#F8FAFC] dark:bg-[#0B1626] text-xs">
              <div className="font-medium text-[#334155] dark:text-[#CBD5E1] mb-1">Decoded QR payload (not opened)</div>
              <div className="font-mono break-all text-[#0F172A] dark:text-[#F1F5F9]">{report.qr_decoded_payload}</div>
            </div>
          )}
          <pre className="p-3 rounded border border-[#E2E8F0] dark:border-[#1E3352] bg-[#F8FAFC] dark:bg-[#0B1626] text-xs font-mono text-[#334155] dark:text-[#CBD5E1] whitespace-pre-wrap break-words max-h-64 overflow-y-auto">
            {report.sanitized_content}
          </pre>
          {report.file_metadata && (
            <div className="text-xs text-[#64748B] dark:text-[#94A3B8] space-y-1 pt-2 border-t border-[#F1F5F9] dark:border-[#1E3352]">
              <div>
                File: <span className="text-[#0F172A] dark:text-[#F1F5F9] font-medium">{report.file_metadata.original_name}</span>
                {' · '}
                {report.file_metadata.magic_type}
                {' · '}
                {(report.file_metadata.size_bytes / 1024).toFixed(1)} KB
              </div>
              <div className="font-mono text-[11px] break-all">SHA-256: {report.file_metadata.sha256}</div>
              <div>
                Method: {report.file_metadata.extraction_method} · Malware scan: {report.file_metadata.malware_scan_status} · Deleted after processing: Yes
              </div>
            </div>
          )}
        </section>

        {/* Human Review Panel */}
        <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-6 space-y-4">
          <div>
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Human verification review</h2>
            <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
              Only an authorized human confirmation can set CONFIRMED SCAM or retain sanitized patterns in the verified memory bank.
            </p>
          </div>

          {report.human_review && (
            <div className="p-3.5 rounded-md border border-[#E2E8F0] dark:border-[#1E3352] bg-[#F8FAFC] dark:bg-[#0B1626] text-xs space-y-1">
              <div className="font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
                Latest decision: {verdictLabel(report.human_review.decision)}
              </div>
              <div className="text-[#475569] dark:text-[#CBD5E1]">
                Reviewer: {report.human_review.reviewer_name} ({report.human_review.reviewer_role})
                {' · '}
                {formatRelativeDate(report.human_review.reviewed_at)}
              </div>
              {report.human_review.notes && (
                <div className="text-[#334155] dark:text-[#CBD5E1]">Notes: {report.human_review.notes}</div>
              )}
              <div className="text-[#64748B] dark:text-[#94A3B8]">
                Retained to verified memory:{' '}
                {report.human_review.retained_to_memory
                  ? `Yes (${report.human_review.memory_pattern_id})`
                  : 'No'}
              </div>
            </div>
          )}

          <form onSubmit={handleReviewSubmit} className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="reviewer-name" className="block text-xs font-medium text-[#334155] dark:text-[#CBD5E1] mb-1">
                  Reviewer name
                </label>
                <input
                  id="reviewer-name"
                  type="text"
                  value={reviewerName}
                  onChange={(e) => setReviewerName(e.target.value)}
                  placeholder="Full name"
                  className="w-full px-3 py-2 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]/20"
                />
              </div>
              <div>
                <label htmlFor="reviewer-role" className="block text-xs font-medium text-[#334155] dark:text-[#CBD5E1] mb-1">
                  Role
                </label>
                <input
                  id="reviewer-role"
                  type="text"
                  value={reviewerRole}
                  onChange={(e) => setReviewerRole(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]/20"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-[#334155] dark:text-[#CBD5E1] mb-1">Verification decision</label>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setDecision('CONFIRMED_SCAM')}
                  className={`px-3 py-2 text-xs font-semibold rounded-md border cursor-pointer ${
                    decision === 'CONFIRMED_SCAM'
                      ? 'border-[#B91C1C] bg-[#FEF2F2] dark:bg-[#450A0A]/40 text-[#991B1B] dark:text-[#FCA5A5]'
                      : 'border-[#E2E8F0] dark:border-[#1E3352] bg-white dark:bg-[#0F1D32] text-[#475569] dark:text-[#CBD5E1]'
                  }`}
                >
                  Confirm Scam
                </button>
                <button
                  type="button"
                  onClick={() => setDecision('NOT_CONFIRMED')}
                  className={`px-3 py-2 text-xs font-semibold rounded-md border cursor-pointer ${
                    decision === 'NOT_CONFIRMED'
                      ? 'border-[#334155] dark:border-[#60A5FA] bg-[#F1F5F9] dark:bg-[#172A46] text-[#0F172A] dark:text-[#F1F5F9]'
                      : 'border-[#E2E8F0] dark:border-[#1E3352] bg-white dark:bg-[#0F1D32] text-[#475569] dark:text-[#CBD5E1]'
                  }`}
                >
                  Mark Not Confirmed
                </button>
              </div>
            </div>

            <div>
              <label htmlFor="review-notes" className="block text-xs font-medium text-[#334155] dark:text-[#CBD5E1] mb-1">
                Review notes
              </label>
              <textarea
                id="review-notes"
                rows={3}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Document verification source, evidence checked, and rationale..."
                className="w-full px-3 py-2 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]/20"
              />
            </div>

            {decision === 'CONFIRMED_SCAM' && (
              <label className="flex items-start gap-2 text-xs text-[#475569] dark:text-[#CBD5E1] cursor-pointer">
                <input
                  type="checkbox"
                  checked={retainToMemory}
                  onChange={(e) => setRetainToMemory(e.target.checked)}
                  className="mt-0.5 rounded border-[#CBD5E1] dark:border-[#284166]"
                />
                <span>
                  Retain sanitized scam pattern into the verified memory bank for future recall.
                </span>
              </label>
            )}

            <button
              type="submit"
              disabled={reviewSaving}
              className="px-4 py-2 text-sm font-semibold text-white bg-[#1E3A5F] rounded-md hover:bg-[#162D4A] disabled:opacity-60 cursor-pointer"
            >
              {reviewSaving ? 'Saving decision...' : 'Record review decision'}
            </button>

            {reviewError && <p className="text-xs text-[#991B1B] dark:text-[#FCA5A5]">{reviewError}</p>}
            {reviewSuccess && <p className="text-xs text-[#1E3A5F] font-medium">{reviewSuccess}</p>}
          </form>
        </section>
      </div>
    </div>
  );
}
