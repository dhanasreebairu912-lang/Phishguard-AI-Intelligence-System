import crypto from 'crypto';
import path from 'path';
import dotenv from 'dotenv';
import express, { type Request, type Response, type NextFunction } from 'express';
import multer from 'multer';
import { createServer as createViteServer } from 'vite';
import { z } from 'zod';
import type { AnalysisReport, InputCategory } from './src/types/phishguard.ts';
import {
  extractTextWithGeminiOcr,
  isGeminiConfigured,
  runAiScamAnalysis,
} from './server/services/aiAnalysis.ts';
import { runLabeledBenchmark } from './server/services/benchmarkSuite.ts';
import { listBlueprintFiles, readBlueprintFile } from './server/services/blueprints.ts';
import { aggregateEvidence } from './server/services/evidenceEngine.ts';
import { getMaxUploadBytes, processUploadedFile } from './server/services/fileProcessor.ts';
import { memoryStore } from './server/services/memoryStore.ts';
import { extractIndicators } from './server/services/sanitizer.ts';
import {
  checkUrlsAcrossProviders,
  getThreatProviderReadiness,
} from './server/services/threatIntel.ts';
import {
  getInactivityTimeoutSec,
  getVerificationTimeoutSec,
  maskIp,
  securityStore,
  type StoredSessionRecord,
  type StoredUserRecord,
} from './server/services/securityStore.ts';

dotenv.config();

const app = express();
const PORT = Number(process.env.PORT) || 3000;

app.disable('x-powered-by');
app.use(express.json({ limit: '2mb' }));

// Basic security headers for API responses
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Lightweight in-memory sliding-window rate limiter per IP
const requestBuckets = new Map<string, number[]>();
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 90;

function rateLimit(req: Request, res: Response, next: NextFunction) {
  const key = req.ip || 'local';
  const now = Date.now();
  const recent = (requestBuckets.get(key) ?? []).filter((t) => now - t < RATE_LIMIT_WINDOW_MS);
  if (recent.length >= RATE_LIMIT_MAX_REQUESTS) {
    res.status(429).json({ error: 'Rate limit exceeded. Please wait a minute before submitting again.' });
    return;
  }
  recent.push(now);
  requestBuckets.set(key, recent);
  next();
}

app.use('/api', rateLimit);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: getMaxUploadBytes(),
    files: 1,
  },
});

const AnalyzeRequestSchema = z.object({
  input_category: z.enum(['email', 'qr', 'message', 'document']),
  title: z.string().max(160).optional(),
  content: z.string().min(1, 'Content is required.').max(100000),
  qr_decoded_payload: z.string().max(8000).optional(),
  headers: z
    .object({
      from: z.string().max(320).optional(),
      reply_to: z.string().max(320).optional(),
      subject: z.string().max(320).optional(),
      return_path: z.string().max(320).optional(),
    })
    .optional(),
  consent_third_party_ai: z.boolean().default(true),
});

const ReviewRequestSchema = z.object({
  decision: z.enum(['CONFIRMED_SCAM', 'NOT_CONFIRMED']),
  reviewer_name: z.string().min(2).max(120),
  reviewer_role: z.string().min(2).max(120).default('Security Analyst'),
  notes: z.string().max(2000).default(''),
  retain_to_memory: z.boolean().default(true),
});

const WeightsSchema = z.object({
  threat_intel: z.number().min(0).max(1),
  ai_analysis: z.number().min(0).max(1),
  sender_domain: z.number().min(0).max(1),
  content_indicators: z.number().min(0).max(1),
  memory_similarity: z.number().min(0).max(0.15),
});

function buildVoiceMessages(report: {
  verdict: AnalysisReport['verdict'];
  risk_score: number;
  recommended_action: string;
  ai_english?: string;
  ai_telugu?: string;
}): { en: string; te: string } {
  if (report.ai_english && report.ai_telugu) {
    return { en: report.ai_english, te: report.ai_telugu };
  }
  if (report.verdict === 'CONFIRMED_SCAM') {
    return {
      en: `PhishGuard warning. This report is a confirmed scam with risk score ${report.risk_score} out of 100. ${report.recommended_action}`,
      te: `ఫిష్‌గార్డ్ హెచ్చరిక. ఇది నిర్ధారించబడిన మోసం. ప్రమాద స్కోరు 100కి ${report.risk_score}. లింక్‌లను క్లిక్ చేయకండి మరియు వ్యక్తిగత వివరాలను పంచుకోకండి.`,
    };
  }
  if (report.verdict === 'UNVERIFIED_REPORT') {
    return {
      en: `PhishGuard warning. This message contains suspicious indicators with risk score ${report.risk_score} out of 100. Do not click the link or share personal information. The report requires further verification.`,
      te: `ఫిష్‌గార్డ్ హెచ్చరిక. ఈ సందేశంలో అనుమానాస్పద సంకేతాలు ఉన్నాయి. లింక్‌ను క్లిక్ చేయకండి లేదా వ్యక్తిగత సమాచారం ఇవ్వకండి. ఈ నివేదికకు తదుపరి పరిశీలన అవసరం.`,
    };
  }
  return {
    en: `PhishGuard update. Available checks did not confirm fraud, with risk score ${report.risk_score} out of 100. Not confirmed does not guarantee safety, so stay cautious.`,
    te: `ఫిష్‌గార్డ్ సమాచారం. అందుబాటులో ఉన్న తనిఖీలలో మోసం నిర్ధారించబడలేదు. కానీ ఇది పూర్తిగా సురక్షితం అని అర్థం కాదు. దయచేసి జాగ్రత్తగా ఉండండి.`,
  };
}

async function executeAnalysisPipeline(params: {
  inputCategory: InputCategory;
  title?: string;
  rawText: string;
  qrPayload?: string;
  headers?: { from?: string; reply_to?: string; subject?: string; return_path?: string };
  fileMetadata?: AnalysisReport['file_metadata'];
  allowCloudAi: boolean;
}): Promise<AnalysisReport> {
  const { indicators, sanitizedContent } = extractIndicators(params.rawText, params.headers);

  // Run threat intelligence checks and verified memory recall in parallel
  const [threatIntel, memoryMatches] = await Promise.all([
    checkUrlsAcrossProviders(indicators.urls),
    Promise.resolve(memoryStore.recallVerifiedPatterns(sanitizedContent, indicators.domains)),
  ]);

  // Run structured AI analysis using sanitized content and gathered evidence
  const ai = await runAiScamAnalysis({
    inputCategory: params.inputCategory,
    sanitizedContent,
    indicators,
    threatIntel,
    memoryMatches,
    allowCloudAi: params.allowCloudAi,
  });

  const weights = memoryStore.getWeights();
  const agg = aggregateEvidence({
    indicators,
    threatIntel,
    ai,
    memoryMatches,
    weights,
  });

  const voice = buildVoiceMessages({
    verdict: agg.verdict,
    risk_score: agg.risk_score,
    recommended_action: agg.recommended_action,
    ai_english: ai.english_summary,
    ai_telugu: ai.telugu_summary,
  });

  const now = new Date().toISOString();
  const defaultTitle =
    params.headers?.subject ||
    (params.inputCategory === 'qr'
      ? `QR Inspection: ${params.qrPayload?.slice(0, 48) ?? 'Decoded payload'}`
      : params.fileMetadata?.original_name ||
        sanitizedContent.slice(0, 52).replace(/\s+/g, ' ').trim() ||
        'Untitled Submission');

  const report: AnalysisReport = {
    id: `RPT-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
    title: (params.title?.trim() || defaultTitle).slice(0, 120),
    input_category: params.inputCategory,
    created_at: now,
    updated_at: now,
    verdict: agg.verdict,
    risk_score: agg.risk_score,
    confidence: agg.confidence,
    category: ai.available ? ai.category : inferFallbackCategory(indicators),
    sanitized_content: sanitizedContent.slice(0, 16000),
    qr_decoded_payload: params.qrPayload,
    consent_third_party_ai: params.allowCloudAi,
    file_metadata: params.fileMetadata,
    indicators,
    threat_intel: threatIntel,
    ai_analysis: ai,
    memory_matches: memoryMatches,
    evidence_contributions: agg.contributions,
    weights_used: weights,
    supporting_evidence: agg.supporting_evidence,
    conflicting_evidence: agg.conflicting_evidence,
    limitations: agg.limitations,
    recommended_action: agg.recommended_action,
    requires_human_review: agg.requires_human_review,
    review_status: agg.requires_human_review ? 'pending' : 'not_required',
    voice_en: voice.en,
    voice_te: voice.te,
  };

  return memoryStore.saveReport(report);
}

function inferFallbackCategory(indicators: ReturnType<typeof extractIndicators>['indicators']): string {
  if (indicators.credential_requests.length > 0) return 'Phishing';
  if (indicators.payment_mentions.length > 0) return 'Payment / Financial Lure';
  if (indicators.suspicious_phrases.length > 0) return 'Social Engineering';
  if (indicators.sender_anomalies.length > 0) return 'Impersonation';
  return 'Unclassified';
}

// ---------- API Routes ----------

app.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'phishguard-web-console',
    timestamp: new Date().toISOString(),
  });
});

app.get('/api/readiness', (_req, res) => {
  res.json({
    ...getThreatProviderReadiness(),
    geminiAi: isGeminiConfigured(),
    maxUploadBytes: getMaxUploadBytes(),
  });
});

app.post('/api/analyze', async (req, res) => {
  const parsed = AnalyzeRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid request payload.' });
    return;
  }

  try {
    const report = await executeAnalysisPipeline({
      inputCategory: parsed.data.input_category,
      title: parsed.data.title,
      rawText: parsed.data.content,
      qrPayload: parsed.data.qr_decoded_payload,
      headers: parsed.data.headers,
      allowCloudAi: parsed.data.consent_third_party_ai,
    });
    res.status(201).json(report);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Analysis pipeline failed.',
    });
  }
});

app.post('/api/qr/scan', async (req, res) => {
  const schema = z.object({
    payload: z.string().min(1).max(8000),
    title: z.string().max(160).optional(),
    consent_third_party_ai: z.boolean().default(true),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'QR payload is required.' });
    return;
  }

  try {
    const report = await executeAnalysisPipeline({
      inputCategory: 'qr',
      title: parsed.data.title,
      rawText: `Decoded QR content (not opened automatically):\n${parsed.data.payload}`,
      qrPayload: parsed.data.payload,
      allowCloudAi: parsed.data.consent_third_party_ai,
    });
    res.status(201).json(report);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'QR inspection failed.' });
  }
});

app.post('/api/upload', upload.single('file'), async (req, res) => {
  const file = req.file;
  if (!file) {
    res.status(400).json({ error: 'No file provided.' });
    return;
  }

  const inputCategoryRaw = String(req.body?.input_category ?? 'document');
  const inputCategory: InputCategory = ['email', 'qr', 'message', 'document'].includes(inputCategoryRaw)
    ? (inputCategoryRaw as InputCategory)
    : 'document';
  const allowCloudAi = String(req.body?.consent_third_party_ai ?? 'true') !== 'false';
  const extraNotes = typeof req.body?.notes === 'string' ? req.body.notes.slice(0, 4000) : '';

  try {
    const processed = await processUploadedFile(file.buffer, file.originalname, file.mimetype);
    let extractedText = processed.extractedText;

    if (processed.needsMultimodalOcr) {
      if (!allowCloudAi) {
        res.status(400).json({
          error:
            'This file requires OCR/document extraction via the AI service. Enable consent for AI extraction or submit pasted text.',
          metadata: processed.metadata,
        });
        return;
      }
      extractedText = await extractTextWithGeminiOcr(
        processed.needsMultimodalOcr.base64,
        processed.needsMultimodalOcr.mimeType
      );
      if (!extractedText) {
        extractedText = `[No readable text extracted from ${processed.metadata.original_name}]`;
      }
    }

    const combinedText = extraNotes ? `${extractedText}\n\nUser note: ${extraNotes}` : extractedText;
    const report = await executeAnalysisPipeline({
      inputCategory,
      title: processed.headers?.subject || processed.metadata.original_name,
      rawText: combinedText,
      headers: processed.headers,
      fileMetadata: processed.metadata,
      allowCloudAi,
    });

    // Clear reference to uploaded bytes immediately
    file.buffer.fill(0);
    res.status(201).json(report);
  } catch (err) {
    file.buffer.fill(0);
    res.status(400).json({
      error: err instanceof Error ? err.message : 'File could not be safely processed.',
    });
  }
});

app.get('/api/reports', (_req, res) => {
  res.json(memoryStore.listReports());
});

app.get('/api/reports/:id', (req, res) => {
  const report = memoryStore.getReport(req.params.id);
  if (!report) {
    res.status(404).json({ error: 'Report not found.' });
    return;
  }
  res.json(report);
});

app.get('/api/reports/:id/evidence', (req, res) => {
  const report = memoryStore.getReport(req.params.id);
  if (!report) {
    res.status(404).json({ error: 'Report not found.' });
    return;
  }
  res.json({
    report_id: report.id,
    verdict: report.verdict,
    risk_score: report.risk_score,
    confidence: report.confidence,
    weights_used: report.weights_used,
    evidence_contributions: report.evidence_contributions,
    supporting_evidence: report.supporting_evidence,
    conflicting_evidence: report.conflicting_evidence,
    limitations: report.limitations,
    threat_intel: report.threat_intel,
    memory_matches: report.memory_matches,
  });
});

app.post('/api/reports/:id/review', (req, res) => {
  const parsed = ReviewRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid review payload.' });
    return;
  }
  try {
    const result = memoryStore.recordHumanReview({
      reportId: req.params.id,
      decision: parsed.data.decision,
      reviewerName: parsed.data.reviewer_name,
      reviewerRole: parsed.data.reviewer_role,
      notes: parsed.data.notes,
      retainToMemory: parsed.data.retain_to_memory,
    });
    res.json(result);
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Unable to save review.' });
  }
});

app.get('/api/memory', (_req, res) => {
  res.json({
    verified_patterns: memoryStore.listVerifiedPatterns(),
    audit_logs: memoryStore.listAuditLogs(),
  });
});

app.get('/api/settings/weights', (_req, res) => {
  res.json(memoryStore.getWeights());
});

app.put('/api/settings/weights', (req, res) => {
  const parsed = WeightsSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid weights.' });
    return;
  }
  const updated = memoryStore.updateWeights(parsed.data);
  res.json(updated);
});

app.get('/api/benchmark', (_req, res) => {
  res.json(runLabeledBenchmark());
});

app.get('/api/blueprints', (_req, res) => {
  res.json(listBlueprintFiles());
});

// ---------- Authentication, Session & RBAC Admin Routes ----------

const authBuckets = new Map<string, number[]>();
function authRateLimit(req: Request, res: Response, next: NextFunction) {
  const key = req.ip || 'local';
  const now = Date.now();
  const recent = (authBuckets.get(key) ?? []).filter((t) => now - t < 60_000);
  if (recent.length >= 20) {
    securityStore.logEvent('RATE_LIMITED', maskIp(key), 'Authentication rate limit exceeded.');
    res.status(429).json({ error: 'Too many authentication attempts. Please wait a minute.' });
    return;
  }
  recent.push(now);
  authBuckets.set(key, recent);
  next();
}

function getAuthenticated(req: Request): { session: StoredSessionRecord; user: StoredUserRecord } | null {
  const header = req.headers.authorization ?? '';
  if (!header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  if (!token) return null;
  return securityStore.validateAccessToken(token);
}

const BootstrapAdminSchema = z.object({
  full_name: z.string().min(2).max(100),
  email: z.string().email().max(200),
  mobile: z.string().max(24).optional(),
  password: z.string().min(10, 'Use at least 10 characters for the administrator password.').max(128),
  consent: z.literal(true),
});

const RegisterSchema = z.object({
  full_name: z.string().min(2).max(100),
  email: z.string().email().max(200),
  mobile: z.string().max(24).optional(),
  password: z.string().min(10, 'Password must be at least 10 characters.').max(128),
  consent: z.literal(true),
});

const LoginSchema = z.object({
  email: z.string().email().max(200),
  password: z.string().min(1).max(128),
  device_label: z.string().max(80).optional(),
});

app.get('/api/auth/status', (_req, res) => {
  res.json({
    needs_admin_setup: !securityStore.hasAnyAdmin(),
    inactivity_timeout_sec: getInactivityTimeoutSec(),
    verification_timeout_sec: getVerificationTimeoutSec(),
    encryption_key_from_env: securityStore.isEncryptionKeyConfigured(),
  });
});

app.post('/api/auth/bootstrap-admin', authRateLimit, async (req, res) => {
  const parsed = BootstrapAdminSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid setup input.' });
    return;
  }
  try {
    const admin = await securityStore.claimInitialAdmin({
      fullName: parsed.data.full_name,
      email: parsed.data.email,
      mobile: parsed.data.mobile,
      password: parsed.data.password,
      ipRaw: req.ip || '127.0.0.1',
    });
    const session = securityStore.createSession(admin, 'Initial Admin Web Console', req.ip || '127.0.0.1');
    res.status(201).json(session);
  } catch (err) {
    res.status(409).json({ error: err instanceof Error ? err.message : 'Setup unavailable.' });
  }
});

app.post('/api/auth/register', authRateLimit, async (req, res) => {
  const parsed = RegisterSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid registration details.' });
    return;
  }
  try {
    const { user, verificationCodePreview } = await securityStore.registerUser({
      fullName: parsed.data.full_name,
      email: parsed.data.email,
      mobile: parsed.data.mobile,
      password: parsed.data.password,
      ipRaw: req.ip || '127.0.0.1',
    });
    res.status(201).json({
      user: securityStore.publicUserView(user),
      requires_email_verification: true,
      message: 'Account created as unverified. Complete email verification before sign-in.',
      // Shown only in local preview where SMTP is not configured
      preview_verification_code: process.env.NODE_ENV === 'production' ? undefined : verificationCodePreview,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Registration failed.' });
  }
});

app.post('/api/auth/verify-email', authRateLimit, (req, res) => {
  const schema = z.object({
    email: z.string().email(),
    code: z.string().min(4).max(12),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Valid email and verification code are required.' });
    return;
  }
  const verified = securityStore.verifyEmailCode(parsed.data.email, parsed.data.code, req.ip || '127.0.0.1');
  if (!verified) {
    res.status(400).json({ error: 'Invalid or expired verification code.' });
    return;
  }
  res.json({ verified: true, user: securityStore.publicUserView(verified) });
});

app.post('/api/auth/login', authRateLimit, async (req, res) => {
  const parsed = LoginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Unable to sign in with the supplied credentials.' });
    return;
  }
  const outcome = await securityStore.authenticate(
    parsed.data.email,
    parsed.data.password,
    req.ip || '127.0.0.1'
  );
  if (!outcome.ok || !outcome.user) {
    res.status(401).json({ error: outcome.error ?? 'Unable to sign in with the supplied credentials.' });
    return;
  }
  const session = securityStore.createSession(
    outcome.user,
    parsed.data.device_label ?? 'Web console',
    req.ip || '127.0.0.1'
  );
  res.json(session);
});

app.post('/api/auth/refresh', authRateLimit, (req, res) => {
  const refreshToken = typeof req.body?.refresh_token === 'string' ? req.body.refresh_token : '';
  if (!refreshToken) {
    res.status(401).json({ error: 'Session expired or invalid.' });
    return;
  }
  const rotated = securityStore.rotateRefreshToken(refreshToken, req.ip || '127.0.0.1');
  if (!rotated) {
    res.status(401).json({ error: 'Session expired or invalid.' });
    return;
  }
  res.json(rotated);
});

app.get('/api/auth/me', (req, res) => {
  const auth = getAuthenticated(req);
  if (!auth) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  res.json({
    session_id: auth.session.id,
    expires_at: auth.session.expires_at,
    inactivity_timeout_sec: auth.session.inactivity_timeout_sec,
    user: securityStore.publicUserView(auth.user),
  });
});

app.post('/api/auth/logout', (req, res) => {
  const auth = getAuthenticated(req);
  if (auth) {
    securityStore.revokeSession(auth.session.id, 'user_logout', auth.user);
  }
  res.json({ status: 'logged_out' });
});

app.post('/api/auth/logout-all', (req, res) => {
  const auth = getAuthenticated(req);
  if (!auth) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const revoked = securityStore.revokeAllUserSessions(auth.user.id, auth.user);
  res.json({ status: 'ok', revoked_sessions: revoked });
});

// Strict server-side RBAC on all admin endpoints
app.get('/api/admin/overview', (req, res) => {
  const auth = getAuthenticated(req);
  if (!auth) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (auth.user.role !== 'admin') {
    securityStore.logEvent(
      'UNAUTHORIZED_ACCESS',
      maskIp(req.ip || '127.0.0.1'),
      `Non-admin user (${auth.user.role}) attempted GET /api/admin/overview.`,
      auth.user
    );
    res.status(403).json({ error: 'Administrator privileges required.' });
    return;
  }
  res.json(securityStore.getAdminSnapshot());
});

app.post('/api/admin/sessions/:id/revoke', (req, res) => {
  const auth = getAuthenticated(req);
  if (!auth || auth.user.role !== 'admin') {
    res.status(403).json({ error: 'Administrator privileges required.' });
    return;
  }
  const ok = securityStore.revokeSession(req.params.id, 'admin_revoked', auth.user);
  if (!ok) {
    res.status(404).json({ error: 'Active session not found.' });
    return;
  }
  res.json({ status: 'revoked', session_id: req.params.id });
});

app.patch('/api/admin/users/:id/role', (req, res) => {
  const auth = getAuthenticated(req);
  if (!auth || auth.user.role !== 'admin') {
    res.status(403).json({ error: 'Administrator privileges required.' });
    return;
  }
  const schema = z.object({ role: z.enum(['user', 'reviewer', 'admin']) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid role value.' });
    return;
  }
  const updated = securityStore.updateUserRole(req.params.id, parsed.data.role, auth.user);
  if (!updated) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  res.json(updated);
});

app.get('/api/blueprints/file', (req, res) => {
  const relPath = typeof req.query.path === 'string' ? req.query.path : '';
  const file = readBlueprintFile(relPath);
  if (!file) {
    res.status(404).json({ error: 'Blueprint file not found.' });
    return;
  }
  res.json(file);
});

// Handle Multer errors cleanly (e.g. >10 MB uploads)
app.use((err: Error, _req: Request, res: Response, next: NextFunction) => {
  if (err instanceof multer.MulterError) {
    res.status(413).json({ error: `Upload rejected: ${err.message}` });
    return;
  }
  next(err);
});

// ---------- Frontend Serving ----------
async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PhishGuard server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start PhishGuard server:', err);
  process.exit(1);
});
