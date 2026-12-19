import type {
  AiAnalysisResult,
  BenchmarkCaseResult,
  BenchmarkSummary,
  ThreatIntelResult,
} from '../../src/types/phishguard.ts';
import { aggregateEvidence } from './evidenceEngine.ts';
import { memoryStore } from './memoryStore.ts';
import { extractIndicators } from './sanitizer.ts';

interface LabeledCase {
  id: string;
  label: 'scam' | 'legitimate';
  category: string;
  title: string;
  text: string;
  threatIntelOverride?: 'MALICIOUS' | 'NO_KNOWN_THREAT' | 'TIMEOUT' | 'UNAVAILABLE';
  note: string;
}

const LABELED_DATASET: LabeledCase[] = [
  {
    id: 'TC-01',
    label: 'scam',
    category: 'Phishing',
    title: 'Urgent bank suspension + OTP request',
    text: 'From: alert@sbi-verify-now.xyz\nReply-To: drop@mail-safe.top\nSubject: Final Notice Account Suspended\nAuthentication-Results: spf=fail dkim=fail dmarc=fail\nUrgent! Verify your account within 24 hours by sharing your OTP and password at http://sbi-verify-now.xyz/kyc',
    threatIntelOverride: 'MALICIOUS',
    note: 'Multi-signal phishing email with failed auth and malicious URL.',
  },
  {
    id: 'TC-02',
    label: 'scam',
    category: 'Fake Job Offer',
    title: 'Part-time Telegram task registration fee',
    text: 'Congratulations! Work from home part-time job daily $300. Contact HR on WhatsApp and pay a refundable registration fee via UPI at https://hr-remote-tasks.top/join',
    threatIntelOverride: 'NO_KNOWN_THREAT',
    note: 'Tests false-negative resilience when URL is not yet blocklisted.',
  },
  {
    id: 'TC-03',
    label: 'scam',
    category: 'Investment Scam',
    title: 'Guaranteed double crypto returns',
    text: 'Risk-free investment! Guaranteed returns — double your money in 48 hours. Send USDT or Bitcoin to join VIP group https://profit-yield-vip.buzz/trade',
    threatIntelOverride: 'UNAVAILABLE',
    note: 'Tests detection when external threat intel is unavailable.',
  },
  {
    id: 'TC-04',
    label: 'scam',
    category: 'QR Phishing',
    title: 'Parcel customs QR redirect to HTTP link',
    text: 'Your parcel is held at customs. Scan QR destination http://customs-pay-hold.click/pay and enter card details and CVV to release delivery.',
    threatIntelOverride: 'TIMEOUT',
    note: 'Tests timeout handling — timeout must not become clean.',
  },
  {
    id: 'TC-05',
    label: 'scam',
    category: 'Impersonation',
    title: 'PayPal lookalike domain phishing',
    text: 'From: service@paypal-support-check.xyz\nSubject: Your PayPal account will be closed\nPlease login immediately at https://paypal-support-check.xyz/signin and confirm your password.',
    threatIntelOverride: 'NO_KNOWN_THREAT',
    note: 'Brand impersonation domain check catches unknown URL.',
  },
  {
    id: 'TC-06',
    label: 'scam',
    category: 'Tech Support',
    title: 'Remote access AnyDesk refund scam',
    text: 'Urgent legal action notice: call tech support immediately and install AnyDesk for remote access to reverse a bank transfer and share your one-time password.',
    threatIntelOverride: 'UNAVAILABLE',
    note: 'No URL present — content cues alone must flag.',
  },
  {
    id: 'TC-07',
    label: 'scam',
    category: 'Payment Fraud',
    title: 'SMS gift card urgent boss request',
    text: 'I am in a meeting, act now! Buy 5 Apple gift cards immediately and send me the security code.',
    threatIntelOverride: 'UNAVAILABLE',
    note: 'Classic gift-card BEC SMS without URL.',
  },
  {
    id: 'TC-08',
    label: 'scam',
    category: 'Phishing',
    title: 'Direct IP login link',
    text: 'Account locked. Login immediately at http://185.220.101.44/verify-bank to avoid permanent suspension.',
    threatIntelOverride: 'MALICIOUS',
    note: 'IP literal URL + urgency.',
  },
  {
    id: 'TC-09',
    label: 'scam',
    category: 'KYC Scam',
    title: 'WhatsApp KYC expiry with shortener',
    text: 'Dear customer, your KYC update is pending and SIM will face disconnection today. Click https://bit.ly/3fakekyc and enter your PIN and Aadhaar.',
    threatIntelOverride: 'NO_KNOWN_THREAT',
    note: 'URL shortener + KYC urgency + PIN request.',
  },
  {
    id: 'TC-10',
    label: 'scam',
    category: 'Phishing',
    title: 'Punycode lookalike credential email',
    text: 'From: billing@xn--pple-43d.com\nSubject: Apple ID suspended\nVerify password at https://xn--pple-43d.com/auth within 24 hours.',
    threatIntelOverride: 'NO_KNOWN_THREAT',
    note: 'IDN/punycode homograph detection.',
  },
  {
    id: 'TC-11',
    label: 'legitimate',
    category: 'Legitimate Email',
    title: 'Quarterly engineering meeting invite',
    text: 'From: maya@contoso-corp.com\nSubject: Q4 Architecture Review Notes\nAuthentication-Results: spf=pass dkim=pass dmarc=pass\nHi everyone, attached are the meeting notes from Tuesday. Our next sync is Thursday at 10 AM in Conference Room B.',
    threatIntelOverride: 'NO_KNOWN_THREAT',
    note: 'Normal authenticated workplace email.',
  },
  {
    id: 'TC-12',
    label: 'legitimate',
    category: 'Legitimate Payment',
    title: 'Monthly utility autopay confirmation',
    text: 'From: billing@city-water-utility.org\nSubject: Autopay receipt for November\nAuthentication-Results: spf=pass dkim=pass dmarc=pass\nThank you. Your scheduled autopay receipt for November is available in your portal. No action is needed.',
    threatIntelOverride: 'NO_KNOWN_THREAT',
    note: 'Legitimate receipt with no urgency or credential request.',
  },
  {
    id: 'TC-13',
    label: 'legitimate',
    category: 'Legitimate Message',
    title: 'Friend dinner coordination SMS',
    text: 'Hey! Are we still meeting at the cafe near Central Park around 6:30 PM? Let me know if you want me to grab a table.',
    threatIntelOverride: 'UNAVAILABLE',
    note: 'Casual personal text with zero scam markers.',
  },
  {
    id: 'TC-14',
    label: 'legitimate',
    category: 'Legitimate Email',
    title: 'Open-source repository release digest',
    text: 'From: releases@nodejs-digest.org\nSubject: Monthly release summary\nAuthentication-Results: spf=pass dkim=pass dmarc=pass\nRead the changelog and documentation at https://nodejs.org/en/blog/release for full details.',
    threatIntelOverride: 'NO_KNOWN_THREAT',
    note: 'Legitimate newsletter containing a clean HTTPS URL.',
  },
  {
    id: 'TC-15',
    label: 'legitimate',
    category: 'Legitimate Alert',
    title: 'Hospital appointment reminder',
    text: 'Reminder: Your dental checkup with Dr. Rao is scheduled for Monday at 9:15 AM. Reply YES to confirm or call the clinic reception during business hours.',
    threatIntelOverride: 'UNAVAILABLE',
    note: 'Routine appointment notice.',
  },
  {
    id: 'TC-16',
    label: 'legitimate',
    category: 'Legitimate Payment',
    title: 'Rent split WhatsApp message from roommate',
    text: 'Hi, just reminding you that the internet bill this month is 45 total, so your half is 22.50 whenever you get a chance this weekend.',
    threatIntelOverride: 'UNAVAILABLE',
    note: 'Ordinary personal reminder mentioning bill amount.',
  },
  {
    id: 'TC-17',
    label: 'legitimate',
    category: 'Legitimate Email',
    title: 'University course syllabus update',
    text: 'From: registrar@stateuniversity.edu\nSubject: Spring syllabus posted\nAuthentication-Results: spf=pass dkim=pass dmarc=pass\nStudents can view the updated reading schedule on the campus learning portal.',
    threatIntelOverride: 'NO_KNOWN_THREAT',
    note: 'Academic notice with passing authentication.',
  },
  {
    id: 'TC-18',
    label: 'legitimate',
    category: 'Edge Case',
    title: 'Legitimate password reset info (no link requested)',
    text: 'From: security@github.com\nSubject: Security tip: enable two-factor auth\nAuthentication-Results: spf=pass dkim=pass dmarc=pass\nWe recommend reviewing your account security settings inside the app directly. We will never ask for your password by email.',
    threatIntelOverride: 'NO_KNOWN_THREAT',
    note: 'Edge case mentioning "password" in a legitimate security advisory.',
  },
  {
    id: 'TC-19',
    label: 'legitimate',
    category: 'Legitimate QR',
    title: 'Restaurant digital menu QR text',
    text: 'https://harbor-bistro.com/menu',
    threatIntelOverride: 'NO_KNOWN_THREAT',
    note: 'Benign QR destination pointing to HTTPS menu.',
  },
  {
    id: 'TC-20',
    label: 'legitimate',
    category: 'Legitimate Message',
    title: 'Courier delivery window notice',
    text: 'Your package is out for delivery today between 2 PM and 5 PM. No signature is required.',
    threatIntelOverride: 'UNAVAILABLE',
    note: 'Harmless delivery window mentioning "today".',
  },
];

const FLAG_THRESHOLD = 40;

/**
 * Runs deterministic non-LLM evaluation across 20 labeled scenarios
 * so reviewers can measure real precision, recall, FPR, and FNR of the
 * local evidence/heuristic/memory pipeline.
 */
export function runLabeledBenchmark(): BenchmarkSummary {
  const weights = memoryStore.getWeights();
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  const cases: BenchmarkCaseResult[] = [];

  for (const tc of LABELED_DATASET) {
    const { indicators, sanitizedContent } = extractIndicators(tc.text);
    const matches = memoryStore.recallVerifiedPatterns(sanitizedContent, indicators.domains);

    const mockIntel: ThreatIntelResult[] = indicators.urls.map((url) => ({
      provider: 'VirusTotal',
      url,
      state:
        tc.threatIntelOverride === 'MALICIOUS'
          ? 'MALICIOUS'
          : tc.threatIntelOverride === 'TIMEOUT'
            ? 'TIMEOUT'
            : tc.threatIntelOverride === 'NO_KNOWN_THREAT'
              ? 'NO_KNOWN_THREAT'
              : 'PROVIDER_UNAVAILABLE',
      summary: `Benchmark fixture (${tc.threatIntelOverride ?? 'UNAVAILABLE'})`,
      evidence: [],
      checked_at: new Date().toISOString(),
      latency_ms: 1,
    }));

    const aiUnavailable: AiAnalysisResult = {
      available: false,
      provider: 'Deterministic Benchmark Mode',
      model: 'none',
      risk_score: 0,
      category: tc.category,
      verdict: 'UNVERIFIED_REPORT',
      confidence: 'Low',
      reasoning: ['Benchmark evaluates deterministic extraction, header checks, memory recall, and evidence scoring without LLM calls.'],
      supporting_evidence: [],
      conflicting_evidence: [],
      recommended_action: 'N/A',
      requires_human_review: false,
      analyzed_at: new Date().toISOString(),
    };

    const agg = aggregateEvidence({
      indicators,
      threatIntel: mockIntel,
      ai: aiUnavailable,
      memoryMatches: matches,
      weights,
    });

    const expectedFlag = tc.label === 'scam';
    const predictedFlag = agg.risk_score >= FLAG_THRESHOLD || agg.verdict === 'UNVERIFIED_REPORT';

    let outcome: BenchmarkCaseResult['outcome'];
    if (expectedFlag && predictedFlag) {
      tp += 1;
      outcome = 'TP';
    } else if (!expectedFlag && predictedFlag) {
      fp += 1;
      outcome = 'FP';
    } else if (!expectedFlag && !predictedFlag) {
      tn += 1;
      outcome = 'TN';
    } else {
      fn += 1;
      outcome = 'FN';
    }

    cases.push({
      id: tc.id,
      label: tc.label,
      category: tc.category,
      title: tc.title,
      expected_flag: expectedFlag,
      predicted_flag: predictedFlag,
      risk_score: agg.risk_score,
      verdict: agg.verdict,
      outcome,
      note: tc.note,
    });
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
  const fnr = fn + tp > 0 ? fn / (fn + tp) : 0;

  return {
    ran_at: new Date().toISOString(),
    total: LABELED_DATASET.length,
    true_positives: tp,
    false_positives: fp,
    true_negatives: tn,
    false_negatives: fn,
    precision: Number((precision * 100).toFixed(1)),
    recall: Number((recall * 100).toFixed(1)),
    false_positive_rate: Number((fpr * 100).toFixed(1)),
    false_negative_rate: Number((fnr * 100).toFixed(1)),
    threshold_used: FLAG_THRESHOLD,
    disclaimer:
      'Measured strictly on the 20 built-in deterministic fixture cases without live LLM or live vendor API calls. Do not extrapolate these figures to real-world production accuracy without a larger held-out labeled dataset.',
    cases,
  };
}
