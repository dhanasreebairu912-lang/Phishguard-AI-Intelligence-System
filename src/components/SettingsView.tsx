import { useEffect, useState } from 'react';
import { Square, Volume2 } from 'lucide-react';
import type { EvidenceWeights, ProviderReadiness } from '../types/phishguard';
import {
  checkVoiceAvailability,
  speakAlert,
  stopSpeaking,
  type VoiceAvailability,
  type VoiceLang,
} from '../utils/tts';

interface SettingsViewProps {
  preferredLang: VoiceLang;
  onChangePreferredLang: (lang: VoiceLang) => void;
  readiness: ProviderReadiness;
  weights: EvidenceWeights;
  onWeightsUpdated: (weights: EvidenceWeights) => void;
}

export function SettingsView({
  preferredLang,
  onChangePreferredLang,
  readiness,
  weights,
  onWeightsUpdated,
}: SettingsViewProps) {
  const [draft, setDraft] = useState<EvidenceWeights>(weights);
  const [saving, setSaving] = useState(false);
  const [saveNote, setSaveNote] = useState<string | null>(null);
  const [enStatus, setEnStatus] = useState<VoiceAvailability>(() => checkVoiceAvailability('en'));
  const [teStatus, setTeStatus] = useState<VoiceAvailability>(() => checkVoiceAvailability('te'));
  const [playing, setPlaying] = useState(false);

  useEffect(() => {
    setDraft(weights);
  }, [weights]);

  useEffect(() => {
    const refresh = () => {
      setEnStatus(checkVoiceAvailability('en'));
      setTeStatus(checkVoiceAvailability('te'));
    };
    refresh();
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.addEventListener('voiceschanged', refresh);
      return () => window.speechSynthesis.removeEventListener('voiceschanged', refresh);
    }
    return undefined;
  }, []);

  async function saveWeights(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setSaveNote(null);
    try {
      const res = await fetch('/api/settings/weights', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(draft),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not update weights.');
      onWeightsUpdated(data as EvidenceWeights);
      setSaveNote('Normalized weights saved and logged to audit trail.');
    } catch (err) {
      setSaveNote(err instanceof Error ? err.message : 'Save failed.');
    } finally {
      setSaving(false);
    }
  }

  function testVoice(lang: VoiceLang) {
    const text =
      lang === 'te'
        ? 'ఫిష్‌గార్డ్ హెచ్చరిక. ఈ సందేశంలో అనుమానాస్పద సంకేతాలు ఉన్నాయి. లింక్‌ను క్లిక్ చేయకండి.'
        : 'PhishGuard warning. This message contains suspicious indicators. Do not click the link or share personal information. The report requires further verification.';
    const res = speakAlert(lang, text, () => setPlaying(false));
    if (lang === 'te') setTeStatus(res);
    else setEnStatus(res);
    if (res.supported) setPlaying(true);
  }

  const sliderFields: Array<{ key: keyof EvidenceWeights; label: string; max: number; note: string }> = [
    { key: 'threat_intel', label: 'Threat intelligence', max: 0.6, note: 'VirusTotal, Safe Browsing, URLhaus' },
    { key: 'ai_analysis', label: 'AI scam analysis', max: 0.6, note: 'Structured reasoning on sanitized text' },
    { key: 'sender_domain', label: 'Sender & domain evidence', max: 0.5, note: 'SPF/DKIM/DMARC, Reply-To, TLD & lookalikes' },
    { key: 'content_indicators', label: 'Content & language cues', max: 0.4, note: 'Urgency, OTP/password, payment requests' },
    { key: 'memory_similarity', label: 'Verified memory similarity (capped)', max: 0.15, note: 'Strictly capped at 15% influence' },
  ];

  const providers = [
    {
      name: 'VirusTotal URL API',
      configured: readiness.virusTotal,
      note: 'Free tier is rate-limited and restricted for some commercial uses.',
    },
    {
      name: 'Google Safe Browsing / Web Risk',
      configured: readiness.googleSafeBrowsing,
      note: 'Use Safe Browsing for non-commercial testing or Web Risk for commercial SaaS.',
    },
    {
      name: 'URLhaus (abuse.ch)',
      configured: readiness.urlhaus,
      note: 'Requires abuse.ch Auth-Key configured on the server.',
    },
    {
      name: 'Server AI Analysis Engine',
      configured: readiness.geminiAi,
      note: 'Runs server-side on redacted content with user consent.',
    },
  ];

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      <div>
        <h1 className="text-2xl font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Settings &amp; voice preferences</h1>
        <p className="text-sm text-[#475569] dark:text-[#CBD5E1] mt-1">
          Configure English or Telugu voice alerts, tune baseline evidence weights, and inspect
          which external threat intelligence integrations are configured on the server.
        </p>
      </div>

      {/* Voice Output Preferences */}
      <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Voice output language</h2>
            <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
              Choose default spoken alert language after each analysis.
            </p>
          </div>
          <div className="inline-flex rounded-md border border-[#E2E8F0] dark:border-[#1E3352] bg-[#F8FAFC] dark:bg-[#0B1626] p-1 text-xs">
            <button
              type="button"
              onClick={() => onChangePreferredLang('en')}
              className={`px-3 py-1.5 rounded cursor-pointer font-medium ${
                preferredLang === 'en' ? 'bg-white dark:bg-[#0F1D32] text-[#0F172A] dark:text-[#F1F5F9]' : 'text-[#475569] dark:text-[#CBD5E1]'
              }`}
            >
              English
            </button>
            <button
              type="button"
              onClick={() => onChangePreferredLang('te')}
              className={`px-3 py-1.5 rounded cursor-pointer font-medium ${
                preferredLang === 'te' ? 'bg-white dark:bg-[#0F1D32] text-[#0F172A] dark:text-[#F1F5F9]' : 'text-[#475569] dark:text-[#CBD5E1]'
              }`}
            >
              Telugu (తెలుగు)
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-[#F1F5F9] dark:border-[#1E3352]">
          <div className="space-y-1.5">
            <div className="text-xs font-semibold text-[#0F172A] dark:text-[#F1F5F9]">English voice engine</div>
            <p className="text-xs text-[#475569] dark:text-[#CBD5E1]">{enStatus.message}</p>
            <button
              type="button"
              onClick={() => testVoice('en')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-[#CBD5E1] dark:border-[#284166] rounded bg-white dark:bg-[#0F1D32] text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F8FAFC] dark:hover:bg-[#172A46] dark:bg-[#0B1626] cursor-pointer"
            >
              <Volume2 className="w-3.5 h-3.5" />
              Test English alert
            </button>
          </div>
          <div className="space-y-1.5">
            <div className="text-xs font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Telugu voice engine (te-IN)</div>
            <p className={`text-xs ${teStatus.supported ? 'text-[#334155] dark:text-[#CBD5E1]' : 'text-[#B45309] dark:text-[#FCD34D]'}`}>
              {teStatus.message}
            </p>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => testVoice('te')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-[#CBD5E1] dark:border-[#284166] rounded bg-white dark:bg-[#0F1D32] text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F8FAFC] dark:hover:bg-[#172A46] dark:bg-[#0B1626] cursor-pointer"
              >
                <Volume2 className="w-3.5 h-3.5" />
                Test Telugu alert
              </button>
              {playing && (
                <button
                  type="button"
                  onClick={() => {
                    stopSpeaking();
                    setPlaying(false);
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-[#B91C1C] dark:text-[#FCA5A5] border border-[#FECACA] dark:border-[#7F1D1D] rounded bg-[#FEF2F2] dark:bg-[#450A0A]/40 cursor-pointer"
                >
                  <Square className="w-3 h-3" />
                  Stop
                </button>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Evidence Weights */}
      <form onSubmit={saveWeights} className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-6 space-y-5">
        <div>
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Evidence aggregation weights</h2>
          <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
            Baseline weights are normalized automatically on save. They are intended to be calibrated
            using a held-out labeled dataset and should not be cited as scientifically validated.
          </p>
        </div>

        <div className="space-y-4">
          {sliderFields.map((field) => (
            <div key={field.key} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <label htmlFor={`w-${field.key}`} className="font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                  {field.label}
                  <span className="text-[#64748B] dark:text-[#94A3B8] font-normal ml-2">{field.note}</span>
                </label>
                <span className="font-mono tabular-nums text-[#0F172A] dark:text-[#F1F5F9]">
                  {Math.round(draft[field.key] * 100)}%
                </span>
              </div>
              <input
                id={`w-${field.key}`}
                type="range"
                min={0}
                max={field.max}
                step={0.01}
                value={draft[field.key]}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    [field.key]: parseFloat(e.target.value),
                  }))
                }
                className="w-full accent-[#1E3A5F]"
              />
            </div>
          ))}
        </div>

        <div className="flex items-center gap-4 pt-2">
          <button
            type="submit"
            disabled={saving}
            className="px-4 py-2 text-sm font-semibold text-white bg-[#1E3A5F] rounded-md hover:bg-[#162D4A] disabled:opacity-60 cursor-pointer"
          >
            {saving ? 'Saving...' : 'Save weights'}
          </button>
          {saveNote && <span className="text-xs text-[#475569] dark:text-[#CBD5E1]">{saveNote}</span>}
        </div>
      </form>

      {/* Read-only server integration readiness */}
      <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#E2E8F0] dark:border-[#1E3352]">
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">Server integration readiness</h2>
          <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
            Read-only status. Credentials are managed exclusively via server environment variables
            and are never entered or exposed in the browser.
          </p>
        </div>
        <div className="divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
          {providers.map((p) => (
            <div key={p.name} className="px-6 py-3.5 flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-sm font-medium text-[#0F172A] dark:text-[#F1F5F9]">{p.name}</div>
                <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">{p.note}</div>
              </div>
              <div
                className={`text-xs font-semibold ${
                  p.configured ? 'text-[#0F172A] dark:text-[#F1F5F9]' : 'text-[#B45309] dark:text-[#FCD34D]'
                }`}
              >
                {p.configured ? 'Configured' : 'Unavailable (key not set)'}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
