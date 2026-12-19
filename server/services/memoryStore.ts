import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type {
  AnalysisReport,
  AuditLogEntry,
  EvidenceWeights,
  MemoryMatch,
  VerifiedScamPattern,
} from '../../src/types/phishguard.ts';
import { DEFAULT_EVIDENCE_WEIGHTS, normalizeWeights } from './evidenceEngine.ts';
import { redactSensitiveContent } from './sanitizer.ts';

interface StoreState {
  reports: AnalysisReport[];
  verified_scam_patterns: VerifiedScamPattern[];
  audit_logs: AuditLogEntry[];
  weights: EvidenceWeights;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STORE_FILE = path.join(DATA_DIR, 'phishguard_store.json');

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'with', 'that', 'this', 'from', 'your', 'you', 'are',
  'have', 'will', 'not', 'but', 'has', 'was', 'were', 'been', 'please', 'our',
  'can', 'all', 'any', 'into', 'out', 'about', 'more', 'now', 'here', 'their',
]);

function tokenize(text: string): Set<string> {
  const tokens = text
    .toLowerCase()
    .replace(/[^a-z0-9.\-]/g, ' ')
    .split(/\s+/)
    .filter((t) => t.length >= 3 && !STOP_WORDS.has(t));
  return new Set(tokens);
}

function buildSeedState(): StoreState {
  const now = '2026-12-18T14:20:00.000Z';
  const patterns: VerifiedScamPattern[] = [
    {
      id: 'PAT-REF-001',
      source_report_id: 'RPT-REF-1001',
      category: 'Phishing',
      sanitized_excerpt:
        'Urgent account suspension notice claiming unusual login activity, requesting password reset or OTP entry at a lookalike domain.',
      domains: ['secure-billing-verify.xyz'],
      keywords: ['urgent', 'suspended', 'verify', 'account', 'login', 'password', 'otp', '24 hours'],
      tactics: ['Urgency', 'Brand impersonation', 'Credential harvesting'],
      verification_source: 'Reference Seed · Analyst Archive',
      verified_by: 'Reference Dataset',
      verified_at: now,
      notes: 'Redacted reference pattern used to demonstrate similarity recall. Treated strictly as supporting evidence.',
      is_reference_seed: true,
    },
    {
      id: 'PAT-REF-002',
      source_report_id: 'RPT-REF-1002',
      category: 'Fake Job Offer',
      sanitized_excerpt:
        'Work from home part-time task offer promising high daily payout, moving conversation to messaging app and requesting a refundable registration fee.',
      domains: ['hr-remote-tasks.top'],
      keywords: ['work', 'home', 'daily', 'salary', 'telegram', 'whatsapp', 'registration', 'fee', 'part-time'],
      tactics: ['Advance fee', 'Unrealistic return', 'Off-platform migration'],
      verification_source: 'Reference Seed · Analyst Archive',
      verified_by: 'Reference Dataset',
      verified_at: now,
      notes: 'Sanitized reference pattern for advance-fee task scams.',
      is_reference_seed: true,
    },
    {
      id: 'PAT-REF-003',
      source_report_id: 'RPT-REF-1003',
      category: 'QR Phishing',
      sanitized_excerpt:
        'QR code disguised as parcel customs clearance or KYC update directing users to a short-link or HTTP domain asking for card details.',
      domains: ['customs-pay-hold.click'],
      keywords: ['qr', 'parcel', 'customs', 'kyc', 'clearance', 'card', 'delivery', 'pay'],
      tactics: ['QR obfuscation', 'Payment redirection', 'Urgency'],
      verification_source: 'Reference Seed · Analyst Archive',
      verified_by: 'Reference Dataset',
      verified_at: now,
      notes: 'Reference pattern covering quishing lures.',
      is_reference_seed: true,
    },
    {
      id: 'PAT-REF-004',
      source_report_id: 'RPT-REF-1004',
      category: 'Investment Scam',
      sanitized_excerpt:
        'Guaranteed double-return crypto/USDT investment group message urging immediate wallet transfer with risk-free claims.',
      domains: ['profit-yield-vip.buzz'],
      keywords: ['guaranteed', 'returns', 'crypto', 'usdt', 'bitcoin', 'double', 'risk-free', 'investment'],
      tactics: ['Guaranteed returns', 'Crypto transfer', 'Social proof pressure'],
      verification_source: 'Reference Seed · Analyst Archive',
      verified_by: 'Reference Dataset',
      verified_at: now,
      notes: 'Sanitized reference pattern for crypto investment scams.',
      is_reference_seed: true,
    },
  ];

  const reports: AnalysisReport[] = [
    {
      id: 'RPT-REF-1001',
      title: 'Reference Sample: Suspended Bank Alert Email',
      input_category: 'email',
      created_at: '2026-12-18T11:05:00.000Z',
      updated_at: '2026-12-18T14:20:00.000Z',
      verdict: 'CONFIRMED_SCAM',
      risk_score: 86,
      confidence: 'Medium',
      category: 'Phishing',
      sanitized_content:
        'From: security-alert@secure-billing-verify.xyz\nReply-To: collect@mail-drop-zone.top\nSubject: FINAL NOTICE: Account suspended within 24 hours\n\nDear Customer, your account has been temporarily locked. Confirm your password: [REDACTED_SECRET] and enter OTP: [REDACTED_OTP] at http://secure-billing-verify.xyz/login immediately to avoid permanent suspension.',
      consent_third_party_ai: false,
      indicators: {
        urls: ['http://secure-billing-verify.xyz/login'],
        deduplicated_count: 1,
        raw_url_count: 1,
        domains: ['secure-billing-verify.xyz'],
        emails: ['security-alert@secure-billing-verify.xyz', 'collect@mail-drop-zone.top'],
        phones: [],
        suspicious_phrases: ['account will be closed'],
        payment_mentions: [],
        credential_requests: ['password', 'otp'],
        urgency_markers: ['final notice', 'suspended', 'within 24 hours', 'locked', 'immediately'],
        sender_anomalies: [
          'Reply-To domain (mail-drop-zone.top) differs from sender domain (secure-billing-verify.xyz)',
          'SPF authentication returned fail',
        ],
        domain_flags: [
          'Insecure HTTP link: secure-billing-verify.xyz',
          'High-abuse top-level domain (.xyz): secure-billing-verify.xyz',
        ],
        headers: {
          from: 'security-alert@secure-billing-verify.xyz',
          reply_to: 'collect@mail-drop-zone.top',
          subject: 'FINAL NOTICE: Account suspended within 24 hours',
          spf: 'fail',
          dkim: 'fail',
          dmarc: 'fail',
          received_count: 2,
        },
        redaction_summary: { redacted_count: 2, types: ['password', 'otp_or_pin'] },
      },
      threat_intel: [
        {
          provider: 'VirusTotal',
          url: 'http://secure-billing-verify.xyz/login',
          state: 'PROVIDER_UNAVAILABLE',
          summary: 'Reference seed record (no live vendor lookup stored).',
          evidence: ['Seeded example'],
          checked_at: now,
          latency_ms: 1,
        },
        {
          provider: 'Google Safe Browsing',
          url: 'http://secure-billing-verify.xyz/login',
          state: 'PROVIDER_UNAVAILABLE',
          summary: 'Reference seed record (no live vendor lookup stored).',
          evidence: ['Seeded example'],
          checked_at: now,
          latency_ms: 1,
        },
        {
          provider: 'URLhaus',
          url: 'http://secure-billing-verify.xyz/login',
          state: 'PROVIDER_UNAVAILABLE',
          summary: 'Reference seed record (no live vendor lookup stored).',
          evidence: ['Seeded example'],
          checked_at: now,
          latency_ms: 1,
        },
      ],
      ai_analysis: {
        available: true,
        provider: 'Reference Archive',
        model: 'seed-benchmark',
        risk_score: 88,
        category: 'Phishing',
        verdict: 'UNVERIFIED_REPORT',
        confidence: 'High',
        reasoning: [
          'Urgent account suspension threat combined with a 24-hour deadline.',
          'Reply-To domain mismatches the sender domain and SPF/DKIM/DMARC all failed.',
          'Requests both password and OTP through an insecure HTTP lookalike domain.',
        ],
        supporting_evidence: [
          'High-abuse .xyz domain over plaintext HTTP.',
          'Explicit OTP and password request.',
        ],
        conflicting_evidence: [],
        recommended_action: 'Do not click the link or share credentials. Verify directly via the official banking app.',
        requires_human_review: true,
        analyzed_at: now,
      },
      memory_matches: [],
      evidence_contributions: [
        { component: 'Threat Intelligence', weight: 0.3, raw_score: null, weighted_contribution: 0, status: 'unavailable', summary: 'Seeded record without live intel call.' },
        { component: 'AI Scam Analysis', weight: 0.28, raw_score: 88, weighted_contribution: 39.7, status: 'available', summary: 'Seeded phishing assessment.' },
        { component: 'Sender & Domain Checks', weight: 0.2, raw_score: 96, weighted_contribution: 30.9, status: 'available', summary: 'Failed SPF/DKIM/DMARC and Reply-To mismatch.' },
        { component: 'Content & Language Cues', weight: 0.14, raw_score: 92, weighted_contribution: 20.7, status: 'available', summary: 'Urgency and credential cues present.' },
        { component: 'Verified Memory Similarity', weight: 0.08, raw_score: null, weighted_contribution: 0, status: 'unavailable', summary: 'Original reference case.' },
      ],
      weights_used: { ...DEFAULT_EVIDENCE_WEIGHTS },
      supporting_evidence: [
        'Reply-To domain differs from sender domain.',
        'SPF, DKIM, and DMARC failed.',
        'Requests sensitive password and OTP via plaintext HTTP link.',
      ],
      conflicting_evidence: [],
      limitations: ['Reference seed entry demonstrating a human-confirmed phishing report.'],
      recommended_action: 'Do not click the link or share credentials. Contact your bank using the number on the back of your card.',
      requires_human_review: false,
      review_status: 'reviewed',
      human_review: {
        id: 'REV-REF-001',
        report_id: 'RPT-REF-1001',
        decision: 'CONFIRMED_SCAM',
        reviewer_name: 'Analyst Archive',
        reviewer_role: 'Reference Seed Reviewer',
        notes: 'Confirmed classic credential-harvesting lure; sanitized pattern retained to verified memory.',
        retained_to_memory: true,
        memory_pattern_id: 'PAT-REF-001',
        reviewed_at: now,
      },
      is_reference_seed: true,
      voice_en:
        'PhishGuard confirmed scam warning. This email uses urgent suspension language, failed sender authentication, and asks for your password and OTP. Do not click the link.',
      voice_te:
        'ఫిష్‌గార్డ్ హెచ్చరిక. ఇది నిర్ధారించబడిన మోసపూరిత ఇమెయిల్. అత్యవసర ఖాతా నిలిపివేత బెదిరింపుతో మీ పాస్‌వర్డ్ మరియు OTP అడుగుతోంది. ఈ లింక్‌ను క్లిక్ చేయకండి.',
    },
    {
      id: 'RPT-REF-1005',
      title: 'Reference Sample: Conflicting Evidence Billing Notice',
      input_category: 'email',
      created_at: '2026-12-18T16:40:00.000Z',
      updated_at: '2026-12-18T16:40:00.000Z',
      verdict: 'UNVERIFIED_REPORT',
      risk_score: 51,
      confidence: 'Low',
      category: 'Impersonation',
      sanitized_content:
        'From: billing@vendor-portal-example.org\nSubject: Action required: update invoice payment method today\n\nHi team, your recurring invoice failed to process. Please review your payment details before end of day at https://vendor-portal-example.org/billing.',
      consent_third_party_ai: false,
      indicators: {
        urls: ['https://vendor-portal-example.org/billing'],
        deduplicated_count: 1,
        raw_url_count: 1,
        domains: ['vendor-portal-example.org'],
        emails: ['billing@vendor-portal-example.org'],
        phones: [],
        suspicious_phrases: [],
        payment_mentions: ['payment'],
        credential_requests: [],
        urgency_markers: ['today'],
        sender_anomalies: [],
        domain_flags: [],
        headers: {
          from: 'billing@vendor-portal-example.org',
          subject: 'Action required: update invoice payment method today',
          spf: 'pass',
          dkim: 'pass',
          dmarc: 'pass',
          received_count: 3,
        },
        redaction_summary: { redacted_count: 0, types: [] },
      },
      threat_intel: [
        {
          provider: 'VirusTotal',
          url: 'https://vendor-portal-example.org/billing',
          state: 'PROVIDER_UNAVAILABLE',
          summary: 'Reference seed record (API key not configured).',
          evidence: [],
          checked_at: now,
          latency_ms: 1,
        },
        {
          provider: 'Google Safe Browsing',
          url: 'https://vendor-portal-example.org/billing',
          state: 'PROVIDER_UNAVAILABLE',
          summary: 'Reference seed record (API key not configured).',
          evidence: [],
          checked_at: now,
          latency_ms: 1,
        },
        {
          provider: 'URLhaus',
          url: 'https://vendor-portal-example.org/billing',
          state: 'PROVIDER_UNAVAILABLE',
          summary: 'Reference seed record (API key not configured).',
          evidence: [],
          checked_at: now,
          latency_ms: 1,
        },
      ],
      ai_analysis: {
        available: true,
        provider: 'Reference Archive',
        model: 'seed-benchmark',
        risk_score: 64,
        category: 'Impersonation',
        verdict: 'UNVERIFIED_REPORT',
        confidence: 'Medium',
        reasoning: [
          'Billing urgency wording resembles business email compromise lures.',
          'However, SPF, DKIM, and DMARC all passed, creating conflicting evidence.',
        ],
        supporting_evidence: ['Payment update urgency with same-day deadline.'],
        conflicting_evidence: ['SPF, DKIM, and DMARC all passed on the sender domain.'],
        recommended_action: 'Verify the invoice through your known vendor phone number before changing payment details.',
        requires_human_review: true,
        analyzed_at: now,
      },
      memory_matches: [],
      evidence_contributions: [
        { component: 'Threat Intelligence', weight: 0.3, raw_score: null, weighted_contribution: 0, status: 'unavailable', summary: 'Unavailable in reference sample.' },
        { component: 'AI Scam Analysis', weight: 0.28, raw_score: 64, weighted_contribution: 28.9, status: 'available', summary: 'Moderate suspicion due to payment urgency.' },
        { component: 'Sender & Domain Checks', weight: 0.2, raw_score: 10, weighted_contribution: 3.2, status: 'available', summary: 'Authentication headers passed.' },
        { component: 'Content & Language Cues', weight: 0.14, raw_score: 36, weighted_contribution: 8.1, status: 'available', summary: 'Mild urgency and payment cue.' },
        { component: 'Verified Memory Similarity', weight: 0.08, raw_score: null, weighted_contribution: 0, status: 'unavailable', summary: 'No matching verified pattern.' },
      ],
      weights_used: { ...DEFAULT_EVIDENCE_WEIGHTS },
      supporting_evidence: ['Same-day invoice payment update request.'],
      conflicting_evidence: ['SPF, DKIM, and DMARC authentication checks passed.'],
      limitations: ['Threat intelligence lookups were unavailable. Conflicting signals require human review.'],
      recommended_action: 'Confirm directly with the vendor using an independently saved contact before updating billing details.',
      requires_human_review: true,
      review_status: 'pending',
      is_reference_seed: true,
      voice_en:
        'PhishGuard advisory. This billing email contains conflicting evidence and requires human review. Confirm with the vendor directly before changing payment details.',
      voice_te:
        'ఫిష్‌గార్డ్ సూచన. ఈ బిల్లింగ్ ఇమెయిల్‌లో విరుద్ధ ఆధారాలు ఉన్నాయి మరియు మానవ సమీక్ష అవసరం. చెల్లింపు వివరాలను మార్చే ముందు సంస్థను నేరుగా సంప్రదించండి.',
    },
  ];

  const auditLogs: AuditLogEntry[] = [
    {
      id: 'AUD-REF-001',
      report_id: 'RPT-REF-1001',
      actor: 'System Seed',
      action: 'REFERENCE_PATTERN_RETAINED',
      details: 'Loaded 4 sanitized reference scam patterns into verified memory bank.',
      timestamp: now,
    },
  ];

  return {
    reports,
    verified_scam_patterns: patterns,
    audit_logs: auditLogs,
    weights: { ...DEFAULT_EVIDENCE_WEIGHTS },
  };
}

class MemoryStore {
  private state: StoreState;

  constructor() {
    this.state = this.load();
  }

  private load(): StoreState {
    try {
      if (fs.existsSync(STORE_FILE)) {
        const raw = fs.readFileSync(STORE_FILE, 'utf8');
        const parsed = JSON.parse(raw) as StoreState;
        if (parsed && Array.isArray(parsed.reports) && Array.isArray(parsed.verified_scam_patterns)) {
          return {
            reports: parsed.reports,
            verified_scam_patterns: parsed.verified_scam_patterns,
            audit_logs: Array.isArray(parsed.audit_logs) ? parsed.audit_logs : [],
            weights: normalizeWeights(parsed.weights),
          };
        }
      }
    } catch (err) {
      console.error('Failed to read store file; initializing fresh state:', err);
    }
    const fresh = buildSeedState();
    this.save(fresh);
    return fresh;
  }

  private save(nextState: StoreState = this.state): void {
    try {
      if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
      }
      const tmpPath = `${STORE_FILE}.${process.pid}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(nextState, null, 2), 'utf8');
      fs.renameSync(tmpPath, STORE_FILE);
    } catch (err) {
      console.error('Failed to persist store file:', err);
    }
  }

  getWeights(): EvidenceWeights {
    return { ...this.state.weights };
  }

  updateWeights(partial: Partial<EvidenceWeights>, actor = 'Operator'): EvidenceWeights {
    this.state.weights = normalizeWeights(partial);
    this.addAuditLog(actor, 'WEIGHTS_UPDATED', `Updated evidence weights: ${JSON.stringify(this.state.weights)}`);
    this.save();
    return { ...this.state.weights };
  }

  /**
   * Hindsight Recall equivalent: compares sanitized submission text and domains
   * strictly against the VERIFIED scam pattern bank (never unverified reports).
   * Similarity is returned strictly as supporting evidence, never proof of fraud.
   */
  recallVerifiedPatterns(sanitizedText: string, domains: string[]): MemoryMatch[] {
    const queryTokens = tokenize(sanitizedText);
    const domainSet = new Set(domains.map((d) => d.toLowerCase()));
    const matches: MemoryMatch[] = [];

    for (const pattern of this.state.verified_scam_patterns) {
      const patternTokens = new Set([
        ...pattern.keywords.map((k) => k.toLowerCase()),
        ...Array.from(tokenize(pattern.sanitized_excerpt)),
      ]);

      const matchedTokens: string[] = [];
      for (const token of queryTokens) {
        if (patternTokens.has(token)) {
          matchedTokens.push(token);
        }
      }

      const matchedDomains = pattern.domains.filter((d) => domainSet.has(d.toLowerCase()));

      const unionSize = new Set([...queryTokens, ...patternTokens]).size || 1;
      const jaccard = matchedTokens.length / unionSize;
      const keywordCoverage = pattern.keywords.length > 0
        ? pattern.keywords.filter((k) => sanitizedText.toLowerCase().includes(k.toLowerCase())).length / pattern.keywords.length
        : 0;
      const domainBonus = matchedDomains.length > 0 ? 0.35 : 0;

      const score = Math.min(0.98, jaccard * 0.65 + keywordCoverage * 0.55 + domainBonus);
      if (score >= 0.2 || matchedDomains.length > 0) {
        const explanationParts: string[] = [];
        if (matchedDomains.length > 0) {
          explanationParts.push(`Shared domain(s): ${matchedDomains.join(', ')}`);
        }
        if (matchedTokens.length > 0) {
          explanationParts.push(`Shared indicators/terms: ${matchedTokens.slice(0, 6).join(', ')}`);
        }
        explanationParts.push(
          'Similarity is supporting context only and does not prove fraud on its own.'
        );

        matches.push({
          pattern_id: pattern.id,
          source_report_id: pattern.source_report_id,
          category: pattern.category,
          similarity_score: Number(score.toFixed(2)),
          matched_domains: matchedDomains,
          matched_tokens: matchedTokens.slice(0, 8),
          pattern_summary: pattern.sanitized_excerpt,
          verification_source: pattern.verification_source,
          verified_at: pattern.verified_at,
          explanation: explanationParts.join('. '),
        });
      }
    }

    return matches.sort((a, b) => b.similarity_score - a.similarity_score).slice(0, 4);
  }

  saveReport(report: AnalysisReport): AnalysisReport {
    this.state.reports.unshift(report);
    if (this.state.reports.length > 200) {
      this.state.reports = this.state.reports.slice(0, 200);
    }
    this.addAuditLog(
      'Analysis Pipeline',
      'REPORT_CREATED',
      `Created ${report.id} (${report.input_category}) — verdict=${report.verdict}, risk_score=${report.risk_score}`,
      report.id
    );
    this.save();
    return report;
  }

  listReports(): AnalysisReport[] {
    return this.state.reports;
  }

  getReport(id: string): AnalysisReport | undefined {
    return this.state.reports.find((r) => r.id === id);
  }

  listVerifiedPatterns(): VerifiedScamPattern[] {
    return this.state.verified_scam_patterns;
  }

  listAuditLogs(): AuditLogEntry[] {
    return this.state.audit_logs;
  }

  /**
   * Records an authorized human review decision.
   * ONLY a CONFIRMED_SCAM human decision may retain a sanitized pattern
   * into the verified_scam_patterns memory bank (Hindsight Retain).
   */
  recordHumanReview(params: {
    reportId: string;
    decision: 'CONFIRMED_SCAM' | 'NOT_CONFIRMED';
    reviewerName: string;
    reviewerRole: string;
    notes: string;
    retainToMemory: boolean;
  }): { report: AnalysisReport; retainedPattern?: VerifiedScamPattern } {
    const report = this.getReport(params.reportId);
    if (!report) {
      throw new Error('Report not found.');
    }

    const now = new Date().toISOString();
    let retainedPattern: VerifiedScamPattern | undefined;
    const shouldRetain = params.decision === 'CONFIRMED_SCAM' && params.retainToMemory;

    if (shouldRetain) {
      const sanitized = redactSensitiveContent(report.sanitized_content).sanitized;
      const keywords = Array.from(
        new Set([
          ...report.indicators.urgency_markers,
          ...report.indicators.credential_requests,
          ...report.indicators.payment_mentions,
          ...report.indicators.suspicious_phrases,
          ...Array.from(tokenize(sanitized)).slice(0, 10),
        ])
      ).slice(0, 16);

      retainedPattern = {
        id: `PAT-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
        source_report_id: report.id,
        category: report.category,
        sanitized_excerpt: sanitized.slice(0, 260),
        domains: report.indicators.domains.slice(0, 5),
        keywords,
        tactics: [
          ...(report.indicators.urgency_markers.length > 0 ? ['Urgency'] : []),
          ...(report.indicators.credential_requests.length > 0 ? ['Credential request'] : []),
          ...(report.indicators.payment_mentions.length > 0 ? ['Payment lure'] : []),
          ...(report.indicators.sender_anomalies.length > 0 ? ['Sender anomaly'] : []),
        ],
        verification_source: `Human Review (${params.reviewerRole})`,
        verified_by: params.reviewerName,
        verified_at: now,
        notes: params.notes || 'Verified during human review workflow.',
      };
      this.state.verified_scam_patterns.unshift(retainedPattern);
      this.addAuditLog(
        params.reviewerName,
        'MEMORY_PATTERN_RETAINED',
        `Retained sanitized pattern ${retainedPattern.id} from verified scam report ${report.id}.`,
        report.id
      );
    }

    report.verdict = params.decision;
    report.review_status = 'reviewed';
    report.requires_human_review = false;
    report.updated_at = now;
    report.human_review = {
      id: `REV-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
      report_id: report.id,
      decision: params.decision,
      reviewer_name: params.reviewerName,
      reviewer_role: params.reviewerRole,
      notes: params.notes,
      retained_to_memory: Boolean(retainedPattern),
      memory_pattern_id: retainedPattern?.id,
      reviewed_at: now,
    };

    this.addAuditLog(
      params.reviewerName,
      'HUMAN_REVIEW_RECORDED',
      `Set ${report.id} verdict to ${params.decision}. Retained to verified memory: ${Boolean(retainedPattern)}.`,
      report.id
    );
    this.save();
    return { report, retainedPattern };
  }

  private addAuditLog(actor: string, action: string, details: string, reportId?: string): void {
    this.state.audit_logs.unshift({
      id: `AUD-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
      report_id: reportId,
      actor,
      action,
      details,
      timestamp: new Date().toISOString(),
    });
    if (this.state.audit_logs.length > 300) {
      this.state.audit_logs = this.state.audit_logs.slice(0, 300);
    }
  }
}

export const memoryStore = new MemoryStore();
