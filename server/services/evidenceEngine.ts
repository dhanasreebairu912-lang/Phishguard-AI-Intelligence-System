import type {
  AiAnalysisResult,
  ConfidenceLevel,
  EvidenceContribution,
  EvidenceWeights,
  ExtractedIndicators,
  MemoryMatch,
  ThreatIntelResult,
  VerdictCategory,
} from '../../src/types/phishguard.ts';

export const DEFAULT_EVIDENCE_WEIGHTS: EvidenceWeights = {
  threat_intel: 0.30,
  ai_analysis: 0.28,
  sender_domain: 0.20,
  content_indicators: 0.14,
  memory_similarity: 0.08, // Intentionally capped so similarity never overrides primary evidence
};

export interface AggregationResult {
  risk_score: number;
  verdict: VerdictCategory;
  confidence: ConfidenceLevel;
  contributions: EvidenceContribution[];
  supporting_evidence: string[];
  conflicting_evidence: string[];
  limitations: string[];
  requires_human_review: boolean;
  recommended_action: string;
}

export function normalizeWeights(input?: Partial<EvidenceWeights>): EvidenceWeights {
  const merged: EvidenceWeights = {
    threat_intel: clampWeight(input?.threat_intel, DEFAULT_EVIDENCE_WEIGHTS.threat_intel),
    ai_analysis: clampWeight(input?.ai_analysis, DEFAULT_EVIDENCE_WEIGHTS.ai_analysis),
    sender_domain: clampWeight(input?.sender_domain, DEFAULT_EVIDENCE_WEIGHTS.sender_domain),
    content_indicators: clampWeight(input?.content_indicators, DEFAULT_EVIDENCE_WEIGHTS.content_indicators),
    // Cap memory influence strictly at 0.15
    memory_similarity: Math.min(0.15, clampWeight(input?.memory_similarity, DEFAULT_EVIDENCE_WEIGHTS.memory_similarity)),
  };
  const total =
    merged.threat_intel +
    merged.ai_analysis +
    merged.sender_domain +
    merged.content_indicators +
    merged.memory_similarity;
  if (total <= 0) return { ...DEFAULT_EVIDENCE_WEIGHTS };
  return {
    threat_intel: Number((merged.threat_intel / total).toFixed(3)),
    ai_analysis: Number((merged.ai_analysis / total).toFixed(3)),
    sender_domain: Number((merged.sender_domain / total).toFixed(3)),
    content_indicators: Number((merged.content_indicators / total).toFixed(3)),
    memory_similarity: Number((merged.memory_similarity / total).toFixed(3)),
  };
}

function clampWeight(val: number | undefined, fallback: number): number {
  if (typeof val !== 'number' || !Number.isFinite(val) || val < 0 || val > 1) {
    return fallback;
  }
  return val;
}

export function aggregateEvidence(params: {
  indicators: ExtractedIndicators;
  threatIntel: ThreatIntelResult[];
  ai: AiAnalysisResult;
  memoryMatches: MemoryMatch[];
  weights?: EvidenceWeights;
}): AggregationResult {
  const weights = normalizeWeights(params.weights);
  const supporting: string[] = [];
  const conflicting: string[] = [];
  const limitations: string[] = [];

  // 1. Threat intelligence score
  const hasUrls = params.indicators.urls.length > 0;
  const maliciousHits = params.threatIntel.filter((t) => t.state === 'MALICIOUS');
  const suspiciousHits = params.threatIntel.filter((t) => t.state === 'SUSPICIOUS');
  const cleanHits = params.threatIntel.filter((t) => t.state === 'NO_KNOWN_THREAT');
  const unavailableHits = params.threatIntel.filter((t) =>
    ['PROVIDER_UNAVAILABLE', 'RATE_LIMITED', 'AUTH_FAILURE', 'TIMEOUT'].includes(t.state)
  );

  let intelScore: number | null = null;
  let intelStatus: EvidenceContribution['status'] = 'unavailable';
  let intelSummary = 'No URLs were extracted for external reputation lookup.';

  if (hasUrls) {
    if (maliciousHits.length > 0) {
      intelScore = Math.min(100, 75 + maliciousHits.length * 10);
      intelStatus = unavailableHits.length > 0 ? 'partial' : 'available';
      intelSummary = `${maliciousHits.length} threat intelligence check(s) reported MALICIOUS.`;
      supporting.push(
        ...maliciousHits.map((m) => `${m.provider} flagged ${m.url}: ${m.summary}`)
      );
    } else if (suspiciousHits.length > 0) {
      intelScore = 62;
      intelStatus = unavailableHits.length > 0 ? 'partial' : 'available';
      intelSummary = `${suspiciousHits.length} check(s) reported SUSPICIOUS.`;
      supporting.push(
        ...suspiciousHits.map((m) => `${m.provider} marked ${m.url} suspicious.`)
      );
    } else if (cleanHits.length > 0) {
      intelScore = 15;
      intelStatus = unavailableHits.length > 0 ? 'partial' : 'available';
      intelSummary = `${cleanHits.length} provider(s) reported no known threat (does not guarantee safety).`;
      limitations.push(
        'Threat intelligence found no matching records; newly registered phishing domains frequently evade blocklists.'
      );
    } else {
      intelScore = null;
      intelStatus = 'unavailable';
      intelSummary = `All ${unavailableHits.length} threat intelligence check(s) were unavailable or failed.`;
      limitations.push(
        'External threat intelligence providers were unavailable, timed out, or unconfigured. Failed checks are never treated as clean.'
      );
    }

    if (unavailableHits.length > 0 && cleanHits.length + maliciousHits.length + suspiciousHits.length > 0) {
      const providers = Array.from(new Set(unavailableHits.map((u) => u.provider))).join(', ');
      limitations.push(`Partial threat intelligence coverage: ${providers} unavailable or failed.`);
    }
  } else {
    limitations.push('No URLs found to query against VirusTotal, Google Safe Browsing, or URLhaus.');
  }

  // 2. Sender & domain evidence
  const senderIssues = params.indicators.sender_anomalies;
  const domainFlags = params.indicators.domain_flags;
  let senderDomainScore = 10;
  let senderDomainStatus: EvidenceContribution['status'] = 'available';
  const hdr = params.indicators.headers;

  if (!hdr && params.indicators.urls.length === 0) {
    senderDomainScore = 0;
    senderDomainStatus = 'unavailable';
  } else {
    senderDomainScore = Math.min(100, 10 + senderIssues.length * 28 + domainFlags.length * 22);
    if (hdr?.spf === 'pass' && hdr?.dkim === 'pass' && hdr?.dmarc === 'pass') {
      senderDomainScore = Math.max(0, senderDomainScore - 20);
      conflicting.push('Email authentication headers passed (SPF, DKIM, and DMARC all pass).');
    } else if (!hdr) {
      limitations.push('No email authentication headers (SPF/DKIM/DMARC) were supplied.');
    }
  }

  supporting.push(...senderIssues, ...domainFlags);

  // 3. Content / social engineering indicators
  const urgencyCount = params.indicators.urgency_markers.length;
  const credCount = params.indicators.credential_requests.length;
  const payCount = params.indicators.payment_mentions.length;
  const phraseCount = params.indicators.suspicious_phrases.length;

  const contentScore = Math.min(
    100,
    urgencyCount * 16 + credCount * 24 + payCount * 20 + phraseCount * 22
  );

  if (credCount > 0) {
    supporting.push(`Requests sensitive credentials or codes: ${params.indicators.credential_requests.join(', ')}.`);
  }
  if (payCount > 0) {
    supporting.push(`Mentions payment or transfer channels: ${params.indicators.payment_mentions.join(', ')}.`);
  }
  if (urgencyCount > 0) {
    supporting.push(`Uses urgency or pressure cues: ${params.indicators.urgency_markers.join(', ')}.`);
  }
  if (phraseCount > 0) {
    supporting.push(`Matches known social-engineering phrasing: ${params.indicators.suspicious_phrases.join(', ')}.`);
  }

  // 4. AI analysis
  const aiScore = params.ai.available ? params.ai.risk_score : null;
  if (params.ai.available) {
    supporting.push(...params.ai.supporting_evidence);
    conflicting.push(...params.ai.conflicting_evidence);
  } else {
    limitations.push(`AI analysis was unavailable (${params.ai.error ?? 'disabled'}).`);
  }

  // 5. Hindsight-style verified memory matches (capped contribution)
  const topMatch = params.memoryMatches[0];
  const memoryScore = topMatch ? Math.min(100, Math.round(topMatch.similarity_score * 100)) : 0;
  if (topMatch) {
    supporting.push(
      `Resembles verified pattern ${topMatch.pattern_id} (${topMatch.category}, ${memoryScore}% text/indicator similarity — supporting evidence only).`
    );
  }

  // Weighted average over AVAILABLE signals only (missing evidence is NEVER counted as 0/safe!)
  const contributions: EvidenceContribution[] = [
    {
      component: 'Threat Intelligence',
      weight: weights.threat_intel,
      raw_score: intelScore,
      weighted_contribution: 0,
      status: intelStatus,
      summary: intelSummary,
    },
    {
      component: 'AI Scam Analysis',
      weight: weights.ai_analysis,
      raw_score: aiScore,
      weighted_contribution: 0,
      status: params.ai.available ? 'available' : 'unavailable',
      summary: params.ai.available
        ? `Model scored ${params.ai.risk_score}/100 (${params.ai.category}, ${params.ai.confidence} confidence).`
        : 'AI analysis unavailable; excluded from denominator.',
    },
    {
      component: 'Sender & Domain Checks',
      weight: weights.sender_domain,
      raw_score: senderDomainStatus === 'unavailable' ? null : senderDomainScore,
      weighted_contribution: 0,
      status: senderDomainStatus,
      summary:
        senderDomainStatus === 'unavailable'
          ? 'No email headers or URL domains present.'
          : `${senderIssues.length} sender anomaly flag(s), ${domainFlags.length} domain flag(s).`,
    },
    {
      component: 'Content & Language Cues',
      weight: weights.content_indicators,
      raw_score: contentScore,
      weighted_contribution: 0,
      status: 'available',
      summary: `${credCount} credential, ${payCount} payment, ${urgencyCount} urgency, ${phraseCount} scam phrase signal(s).`,
    },
    {
      component: 'Verified Memory Similarity',
      weight: weights.memory_similarity,
      raw_score: params.memoryMatches.length > 0 ? memoryScore : null,
      weighted_contribution: 0,
      status: params.memoryMatches.length > 0 ? 'available' : 'unavailable',
      summary:
        params.memoryMatches.length > 0
          ? `${params.memoryMatches.length} historical pattern match(es) (capped influence).`
          : 'No similar verified scam pattern found; new threats remain detectable via other signals.',
    },
  ];

  let availableWeightSum = 0;
  let weightedSum = 0;
  for (const c of contributions) {
    if (c.raw_score !== null) {
      availableWeightSum += c.weight;
      weightedSum += c.raw_score * c.weight;
    }
  }

  let riskScore = availableWeightSum > 0 ? Math.round(weightedSum / availableWeightSum) : 0;

  // Assign normalized contribution breakdown for UI explainability
  for (const c of contributions) {
    if (c.raw_score !== null && availableWeightSum > 0) {
      c.weighted_contribution = Number(((c.raw_score * c.weight) / availableWeightSum).toFixed(1));
    }
  }

  // Prevent false negatives when multiple threat intel hits are confirmed malicious
  if (maliciousHits.length >= 2 && riskScore < 85) {
    riskScore = 88;
  }

  // Detect disagreement (false-positive / false-negative protection)
  if (aiScore !== null && aiScore >= 65 && cleanHits.length > 0 && maliciousHits.length === 0) {
    conflicting.push(
      'AI flagged suspicious wording or social engineering, while available threat intelligence checks reported no known threat.'
    );
  }
  if (aiScore !== null && aiScore < 35 && (maliciousHits.length > 0 || suspiciousHits.length > 0)) {
    conflicting.push(
      'Threat intelligence flagged a URL even though AI assessed the message text as low risk.'
    );
  }

  // Determine confidence (lower when critical checks are unavailable or disagree)
  let confidence: ConfidenceLevel = 'High';
  const missingCritical =
    (hasUrls && intelStatus === 'unavailable') || !params.ai.available || intelStatus === 'partial';
  if (missingCritical || conflicting.length >= 2) {
    confidence = 'Low';
  } else if (limitations.length >= 2 || conflicting.length === 1) {
    confidence = 'Medium';
  }

  // Deduplicate evidence strings
  const uniqueSupport = Array.from(new Set(supporting)).filter(Boolean);
  const uniqueConflict = Array.from(new Set(conflicting)).filter(Boolean);
  const uniqueLimits = Array.from(new Set(limitations)).filter(Boolean);

  // Strict 3-verdict policy:
  // CONFIRMED_SCAM requires explicit human verification (never emitted automatically here!)
  const hasSuspiciousSignals =
    riskScore >= 40 ||
    maliciousHits.length > 0 ||
    suspiciousHits.length > 0 ||
    senderIssues.length > 0 ||
    credCount > 0 ||
    (params.ai.available && params.ai.verdict === 'UNVERIFIED_REPORT');

  const requiresHumanReview =
    hasSuspiciousSignals ||
    uniqueConflict.length > 0 ||
    missingCritical ||
    params.ai.requires_human_review;

  const verdict: VerdictCategory = hasSuspiciousSignals
    ? 'UNVERIFIED_REPORT'
    : 'NOT_CONFIRMED';

  const recommendedAction = params.ai.available && params.ai.recommended_action
    ? params.ai.recommended_action
    : hasSuspiciousSignals
      ? 'Do not click links, scan QR destinations, send money, or share OTPs/passwords. Escalate this report for human verification.'
      : 'No confirmed threat was established from available checks, but stay cautious because NOT CONFIRMED does not mean guaranteed safe.';

  return {
    risk_score: Math.min(100, Math.max(0, riskScore)),
    verdict,
    confidence,
    contributions,
    supporting_evidence: uniqueSupport,
    conflicting_evidence: uniqueConflict,
    limitations: uniqueLimits,
    requires_human_review: requiresHumanReview,
    recommended_action: recommendedAction,
  };
}
