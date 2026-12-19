import { useEffect, useRef, useState } from 'react';
import {
  Camera,
  FileText,
  Mail,
  MessageSquare,
  QrCode,
  StopCircle,
  Upload,
} from 'lucide-react';
import type { AnalysisReport, InputCategory } from '../types/phishguard';
import { decodeQrFromImageFile, decodeQrFromVideoFrame } from '../utils/qrDecoder';

interface AnalyzeViewProps {
  onReportCreated: (report: AnalysisReport) => void;
  maxUploadBytes: number;
}

const SAMPLE_EMAIL = `From: security-alert@paypal-verify-desk.xyz
Reply-To: collect@mail-drop-zone.top
Subject: URGENT: Your account will be closed within 24 hours
Authentication-Results: spf=fail dkim=fail dmarc=fail

Dear Customer,
We noticed unusual login activity. Your account has been temporarily locked.
Verify your password and enter your OTP immediately at http://paypal-verify-desk.xyz/login?utm_source=email
OTP is 482910
Failure to act now will cause permanent suspension.`;

const SAMPLE_MESSAGE = `Congratulations! You are selected for a part-time job daily payout of $280 work from home. Contact HR on WhatsApp and pay a refundable registration fee via UPI at https://hr-remote-tasks.top/join`;

const SAMPLE_LEGIT_EMAIL = `From: maya@contoso-corp.com
Subject: Q4 Architecture Review Notes
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi team,
Thanks for joining Tuesday's session. The updated notes and checklist are ready for our next review on Thursday at 10 AM. No payment or credentials are needed.`;

const PIPELINE_STEPS = [
  'Sanitizing content & redacting sensitive values',
  'Extracting URLs, headers & domain indicators',
  'Checking VirusTotal, Safe Browsing & URLhaus in parallel',
  'Recalling verified scam patterns from memory',
  'Running structured AI analysis & evidence aggregation',
];

export function AnalyzeView({ onReportCreated, maxUploadBytes }: AnalyzeViewProps) {
  const [category, setCategory] = useState<InputCategory>('email');
  const [title, setTitle] = useState('');
  const [content, setContent] = useState('');
  const [headerFrom, setHeaderFrom] = useState('');
  const [headerReplyTo, setHeaderReplyTo] = useState('');
  const [headerSubject, setHeaderSubject] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [qrPayload, setQrPayload] = useState('');
  const [consentAi, setConsentAi] = useState(true);
  const [cameraActive, setCameraActive] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [activeStep, setActiveStep] = useState(0);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      stopCamera();
    };
  }, []);

  useEffect(() => {
    if (!submitting) {
      setActiveStep(0);
      return;
    }
    const id = window.setInterval(() => {
      setActiveStep((prev) => Math.min(prev + 1, PIPELINE_STEPS.length - 1));
    }, 850);
    return () => window.clearInterval(id);
  }, [submitting]);

  function stopCamera() {
    if (scanTimerRef.current !== null) {
      window.clearInterval(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    setCameraActive(false);
  }

  async function startCameraScan() {
    setError(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setError('Camera access is not available in this browser. Upload a QR image instead.');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
      });
      streamRef.current = stream;
      setCameraActive(true);
      requestAnimationFrame(() => {
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          void videoRef.current.play();
        }
      });
      scanTimerRef.current = window.setInterval(() => {
        if (!videoRef.current) return;
        const decoded = decodeQrFromVideoFrame(videoRef.current);
        if (decoded) {
          setQrPayload(decoded);
          stopCamera();
        }
      }, 350);
    } catch (err) {
      setError(
        err instanceof Error
          ? `Unable to access camera: ${err.message}`
          : 'Camera permission was denied.'
      );
    }
  }

  async function handleFileChange(file: File | null) {
    setError(null);
    setSelectedFile(file);
    if (!file) return;

    if (file.size > maxUploadBytes) {
      setError(
        `File exceeds maximum size limit of ${Math.round(maxUploadBytes / (1024 * 1024))} MB.`
      );
      setSelectedFile(null);
      return;
    }

    if (category === 'qr') {
      try {
        const decoded = await decodeQrFromImageFile(file);
        if (decoded) {
          setQrPayload(decoded);
        } else {
          setError(
            'No QR code was detected in that image. You can still submit the screenshot for OCR text inspection.'
          );
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to decode QR image.');
      }
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);

    try {
      let response: Response;

      if (category === 'qr' && qrPayload.trim()) {
        response = await fetch('/api/qr/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            payload: qrPayload.trim(),
            title: title.trim() || undefined,
            consent_third_party_ai: consentAi,
          }),
        });
      } else if (selectedFile) {
        const formData = new FormData();
        formData.append('file', selectedFile);
        formData.append('input_category', category);
        formData.append('consent_third_party_ai', String(consentAi));
        if (content.trim()) {
          formData.append('notes', content.trim());
        }
        response = await fetch('/api/upload', {
          method: 'POST',
          body: formData,
        });
      } else {
        if (!content.trim()) {
          setError('Enter content to inspect or upload a supported file.');
          setSubmitting(false);
          return;
        }
        response = await fetch('/api/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            input_category: category,
            title: title.trim() || undefined,
            content: content.trim(),
            headers:
              category === 'email'
                ? {
                    from: headerFrom.trim() || undefined,
                    reply_to: headerReplyTo.trim() || undefined,
                    subject: headerSubject.trim() || undefined,
                  }
                : undefined,
            consent_third_party_ai: consentAi,
          }),
        });
      }

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Analysis failed.');
      }
      onReportCreated(data as AnalysisReport);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to complete analysis.');
    } finally {
      setSubmitting(false);
    }
  }

  const tabs: Array<{ id: InputCategory; label: string; desc: string; icon: typeof Mail }> = [
    { id: 'email', label: 'Email', desc: 'EML, MSG, headers & links', icon: Mail },
    { id: 'qr', label: 'QR Code', desc: 'Scan camera or upload image', icon: QrCode },
    { id: 'message', label: 'Message', desc: 'SMS, WhatsApp or chat text', icon: MessageSquare },
    { id: 'document', label: 'Document / Image', desc: 'PDF, DOCX, TXT, PNG, JPG', icon: FileText },
  ];

  const acceptAttr =
    category === 'email'
      ? '.eml,.msg,.txt'
      : category === 'qr'
        ? '.png,.jpg,.jpeg,.webp'
        : category === 'message'
          ? '.txt,.png,.jpg,.jpeg,.webp'
          : '.pdf,.docx,.txt,.png,.jpg,.jpeg,.webp';

  return (
    <div className="max-w-5xl mx-auto space-y-8">
      <div className="space-y-2">
        <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#0F172A] dark:text-[#F1F5F9]">
          Inspect suspicious content
        </h1>
        <p className="text-[15px] text-[#475569] dark:text-[#CBD5E1] max-w-2xl leading-relaxed">
          Submit an email, QR code, chat message, or document. PhishGuard extracts indicators,
          redacts sensitive values, checks available threat intelligence sources, compares against
          verified scam patterns, and explains every finding without treating failed checks as clean.
        </p>
      </div>

      {/* Four Primary Input Options */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const active = category === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                stopCamera();
                setCategory(tab.id);
                setSelectedFile(null);
                setError(null);
              }}
              className={`text-left p-4 rounded-lg border transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1E3A5F] ${
                active
                  ? 'bg-white dark:bg-[#0F1D32] border-[#1E3A5F] text-[#0F172A] dark:text-[#F1F5F9]'
                  : 'bg-[#F8FAFC] dark:bg-[#0B1626] border-[#E2E8F0] dark:border-[#1E3352] text-[#475569] dark:text-[#CBD5E1] hover:bg-white dark:bg-[#0F1D32] hover:border-[#CBD5E1] dark:border-[#284166]'
              }`}
            >
              <Icon className={`w-5 h-5 mb-2.5 ${active ? 'text-[#1E3A5F]' : 'text-[#64748B] dark:text-[#94A3B8]'}`} />
              <div className="text-sm font-semibold text-[#0F172A] dark:text-[#F1F5F9]">{tab.label}</div>
              <div className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">{tab.desc}</div>
            </button>
          );
        })}
      </div>

      {/* Submission Form */}
      <form
        onSubmit={handleSubmit}
        className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-6 space-y-6"
      >
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label htmlFor="report-title" className="block text-xs font-medium text-[#334155] dark:text-[#CBD5E1] mb-1.5">
              Report label (optional)
            </label>
            <input
              id="report-title"
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Unexpected bank notice or courier QR"
              className="w-full px-3 py-2 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md bg-white dark:bg-[#0F1D32] text-[#0F172A] dark:text-[#F1F5F9] focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]/20 focus:border-[#1E3A5F]"
            />
          </div>

          <div className="flex items-end justify-start md:justify-end gap-2 text-xs">
            <span className="text-[#64748B] dark:text-[#94A3B8] mr-1">Load sample:</span>
            <button
              type="button"
              onClick={() => {
                setCategory('email');
                setContent(SAMPLE_EMAIL);
                setHeaderFrom('security-alert@paypal-verify-desk.xyz');
                setHeaderReplyTo('collect@mail-drop-zone.top');
                setHeaderSubject('URGENT: Your account will be closed within 24 hours');
                setSelectedFile(null);
              }}
              className="px-2.5 py-1.5 rounded border border-[#E2E8F0] dark:border-[#1E3352] text-[#334155] dark:text-[#CBD5E1] hover:bg-[#F1F5F9] dark:hover:bg-[#172A46] cursor-pointer whitespace-nowrap"
            >
              Phishing email
            </button>
            <button
              type="button"
              onClick={() => {
                setCategory('message');
                setContent(SAMPLE_MESSAGE);
                setSelectedFile(null);
              }}
              className="px-2.5 py-1.5 rounded border border-[#E2E8F0] dark:border-[#1E3352] text-[#334155] dark:text-[#CBD5E1] hover:bg-[#F1F5F9] dark:hover:bg-[#172A46] cursor-pointer whitespace-nowrap"
            >
              Fake job SMS
            </button>
            <button
              type="button"
              onClick={() => {
                setCategory('email');
                setContent(SAMPLE_LEGIT_EMAIL);
                setHeaderFrom('maya@contoso-corp.com');
                setHeaderReplyTo('');
                setHeaderSubject('Q4 Architecture Review Notes');
                setSelectedFile(null);
              }}
              className="px-2.5 py-1.5 rounded border border-[#E2E8F0] dark:border-[#1E3352] text-[#334155] dark:text-[#CBD5E1] hover:bg-[#F1F5F9] dark:hover:bg-[#172A46] cursor-pointer whitespace-nowrap"
            >
              Legit email
            </button>
          </div>
        </div>

        {/* Email optional header fields */}
        {category === 'email' && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-1 border-t border-[#F1F5F9] dark:border-[#1E3352]">
            <div>
              <label htmlFor="hdr-from" className="block text-xs font-medium text-[#334155] dark:text-[#CBD5E1] mb-1.5">
                From address
              </label>
              <input
                id="hdr-from"
                type="text"
                value={headerFrom}
                onChange={(e) => setHeaderFrom(e.target.value)}
                placeholder="sender@domain.com"
                className="w-full px-3 py-2 text-sm font-mono border border-[#CBD5E1] dark:border-[#284166] rounded-md focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]/20 focus:border-[#1E3A5F]"
              />
            </div>
            <div>
              <label htmlFor="hdr-reply" className="block text-xs font-medium text-[#334155] dark:text-[#CBD5E1] mb-1.5">
                Reply-To address
              </label>
              <input
                id="hdr-reply"
                type="text"
                value={headerReplyTo}
                onChange={(e) => setHeaderReplyTo(e.target.value)}
                placeholder="reply@other-domain.com"
                className="w-full px-3 py-2 text-sm font-mono border border-[#CBD5E1] dark:border-[#284166] rounded-md focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]/20 focus:border-[#1E3A5F]"
              />
            </div>
            <div>
              <label htmlFor="hdr-subject" className="block text-xs font-medium text-[#334155] dark:text-[#CBD5E1] mb-1.5">
                Subject line
              </label>
              <input
                id="hdr-subject"
                type="text"
                value={headerSubject}
                onChange={(e) => setHeaderSubject(e.target.value)}
                placeholder="Email subject"
                className="w-full px-3 py-2 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]/20 focus:border-[#1E3A5F]"
              />
            </div>
          </div>
        )}

        {/* QR Code live camera + decoded payload */}
        {category === 'qr' && (
          <div className="space-y-4 pt-1 border-t border-[#F1F5F9] dark:border-[#1E3352]">
            <div className="flex flex-wrap items-center gap-3">
              {!cameraActive ? (
                <button
                  type="button"
                  onClick={() => void startCameraScan()}
                  className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium border border-[#CBD5E1] dark:border-[#284166] rounded-md bg-white dark:bg-[#0F1D32] text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F8FAFC] dark:hover:bg-[#172A46] dark:bg-[#0B1626] cursor-pointer"
                >
                  <Camera className="w-4 h-4" />
                  Start camera scan
                </button>
              ) : (
                <button
                  type="button"
                  onClick={stopCamera}
                  className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium border border-[#B91C1C] rounded-md bg-white dark:bg-[#0F1D32] text-[#B91C1C] hover:bg-[#FEF2F2] cursor-pointer"
                >
                  <StopCircle className="w-4 h-4" />
                  Stop camera
                </button>
              )}
              <span className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                Decoded URLs are inspected passively and never opened automatically.
              </span>
            </div>

            {cameraActive && (
              <div className="max-w-sm rounded-lg overflow-hidden border border-[#E2E8F0] dark:border-[#1E3352] bg-[#0F172A]">
                <video ref={videoRef} className="w-full aspect-square object-cover" muted playsInline />
              </div>
            )}

            <div>
              <label htmlFor="qr-payload" className="block text-xs font-medium text-[#334155] dark:text-[#CBD5E1] mb-1.5">
                Decoded QR payload (or paste manually)
              </label>
              <input
                id="qr-payload"
                type="text"
                value={qrPayload}
                onChange={(e) => setQrPayload(e.target.value)}
                placeholder="e.g. http://customs-pay-hold.click/pay"
                className="w-full px-3 py-2 text-sm font-mono border border-[#CBD5E1] dark:border-[#284166] rounded-md focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]/20 focus:border-[#1E3A5F]"
              />
            </div>
          </div>
        )}

        {/* File Upload Drop Zone */}
        <div className="space-y-2">
          <label className="block text-xs font-medium text-[#334155] dark:text-[#CBD5E1]">
            Upload file ({acceptAttr.replace(/\./g, '').toUpperCase().replace(/,/g, ', ')} · Max{' '}
            {Math.round(maxUploadBytes / (1024 * 1024))} MB)
          </label>
          <label className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-4 rounded-md border border-dashed border-[#CBD5E1] dark:border-[#284166] bg-[#F8FAFC] dark:bg-[#0B1626] hover:bg-[#F1F5F9] dark:hover:bg-[#172A46] cursor-pointer transition-colors">
            <div className="flex items-center gap-3">
              <Upload className="w-5 h-5 text-[#475569] dark:text-[#CBD5E1] shrink-0" />
              <div className="text-sm">
                <span className="font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                  {selectedFile ? selectedFile.name : 'Choose a file to inspect'}
                </span>
                <p className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                  {selectedFile
                    ? `${(selectedFile.size / 1024).toFixed(1)} KB · Verified by magic signature and deleted after processing`
                    : 'Validated by extension, MIME type, file signature, and ZIP-bomb safeguards. Never executed.'}
                </p>
              </div>
            </div>
            <input
              type="file"
              accept={acceptAttr}
              className="sr-only"
              onChange={(e) => void handleFileChange(e.target.files?.[0] ?? null)}
            />
            <span className="text-xs font-medium text-[#1E3A5F] whitespace-nowrap">Browse files</span>
          </label>
        </div>

        {/* Text content area */}
        {category !== 'qr' && (
          <div>
            <label htmlFor="submission-content" className="block text-xs font-medium text-[#334155] dark:text-[#CBD5E1] mb-1.5">
              {selectedFile ? 'Additional context (optional)' : 'Paste raw email, message, headers, or document text'}
            </label>
            <textarea
              id="submission-content"
              rows={7}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder={
                category === 'email'
                  ? 'Paste full email content including headers (From, Reply-To, Authentication-Results)...'
                  : category === 'message'
                    ? 'Paste suspicious SMS, WhatsApp, or chat text...'
                    : 'Paste document text or upload a PDF, DOCX, TXT, PNG, or JPG above...'
              }
              className="w-full px-3 py-2.5 text-sm font-mono border border-[#CBD5E1] dark:border-[#284166] rounded-md bg-white dark:bg-[#0F1D32] text-[#0F172A] dark:text-[#F1F5F9] leading-relaxed focus:outline-none focus:ring-2 focus:ring-[#1E3A5F]/20 focus:border-[#1E3A5F]"
            />
          </div>
        )}

        {/* Privacy consent + Submit */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pt-3 border-t border-[#E2E8F0] dark:border-[#1E3352]">
          <label className="flex items-start gap-2.5 text-xs text-[#475569] dark:text-[#CBD5E1] max-w-xl cursor-pointer">
            <input
              type="checkbox"
              checked={consentAi}
              onChange={(e) => setConsentAi(e.target.checked)}
              className="mt-0.5 rounded border-[#CBD5E1] dark:border-[#284166] text-[#1E3A5F] focus:ring-[#1E3A5F]"
            />
            <span>
              Allow sanitized content (with passwords, OTPs, PINs, card numbers, and IDs redacted)
              to be analyzed by the server-side AI service. Disable to run local indicators,
              threat intelligence, and memory recall only.
            </span>
          </label>

          <button
            type="submit"
            disabled={submitting}
            className="px-5 py-2.5 text-sm font-semibold text-white bg-[#1E3A5F] rounded-md hover:bg-[#162D4A] disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            {submitting ? 'Analyzing...' : 'Analyze Submission'}
          </button>
        </div>

        {error && (
          <div role="alert" className="p-3.5 rounded-md border border-[#FECACA] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#450A0A]/40 text-sm text-[#991B1B] dark:text-[#FCA5A5]">
            {error}
          </div>
        )}

        {/* Analysis progress view */}
        {submitting && (
          <div className="border-t border-[#E2E8F0] dark:border-[#1E3352] pt-5 space-y-2">
            <div className="text-xs font-semibold text-[#334155] dark:text-[#CBD5E1]">Analysis pipeline progress</div>
            <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
              {PIPELINE_STEPS.map((label, idx) => (
                <div
                  key={label}
                  className={`p-2.5 rounded border text-xs ${
                    idx <= activeStep
                      ? 'border-[#1E3A5F] dark:border-[#60A5FA] bg-[#F1F5F9] dark:bg-[#172A46] text-[#0F172A] dark:text-[#F1F5F9]'
                      : 'border-[#E2E8F0] dark:border-[#1E3352] bg-white dark:bg-[#0F1D32] text-[#94A3B8]'
                  }`}
                >
                  <div className="font-mono text-[11px] mb-1 tabular-nums">0{idx + 1}</div>
                  <div>{label}</div>
                </div>
              ))}
            </div>
          </div>
        )}
      </form>
    </div>
  );
}
