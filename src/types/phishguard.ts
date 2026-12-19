export type InputCategory = 'email' | 'qr' | 'message' | 'document';

export type VerdictCategory =
  | 'CONFIRMED_SCAM'
  | 'UNVERIFIED_REPORT'
  | 'NOT_CONFIRMED';

export type ConfidenceLevel = 'Low' | 'Medium' | 'High';

export type ThreatIntelState =
  | 'MALICIOUS'
  | 'SUSPICIOUS'
  | 'NO_KNOWN_THREAT'
  | 'PROVIDER_UNAVAILABLE'
  | 'RATE_LIMITED'
  | 'AUTH_FAILURE'
  | 'TIMEOUT';

export type ThreatProviderName =
  | 'VirusTotal'
  | 'Google Safe Browsing'
  | 'URLhaus';

export interface ThreatIntelResult {
  provider: ThreatProviderName;
  url: string;
  state: ThreatIntelState;
  summary: string;
  evidence: string[];
  checked_at: string;
  latency_ms: number;
  raw_status_code?: number;
}

export interface EmailHeadersParsed {
  from?: string;
  reply_to?: string;
  subject?: string;
  date?: string;
  return_path?: string;
  authentication_results?: string;
  spf?: 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'unknown';
  dkim?: 'pass' | 'fail' | 'none' | 'unknown';
  dmarc?: 'pass' | 'fail' | 'none' | 'unknown';
  received_count: number;
}

export interface ExtractedIndicators {
  urls: string[];
  deduplicated_count: number;
  raw_url_count: number;
  domains: string[];
  emails: string[];
  phones: string[];
  suspicious_phrases: string[];
  payment_mentions: string[];
  credential_requests: string[];
  urgency_markers: string[];
  sender_anomalies: string[];
  domain_flags: string[];
  headers?: EmailHeadersParsed;
  redaction_summary: {
    redacted_count: number;
    types: string[];
  };
}

export interface AiAnalysisResult {
  available: boolean;
  provider: string;
  model: string;
  risk_score: number;
  category: string;
  verdict: VerdictCategory;
  confidence: ConfidenceLevel;
  reasoning: string[];
  supporting_evidence: string[];
  conflicting_evidence: string[];
  recommended_action: string;
  requires_human_review: boolean;
  telugu_summary?: string;
  english_summary?: string;
  error?: string;
  analyzed_at: string;
}

export interface MemoryMatch {
  pattern_id: string;
  source_report_id: string;
  category: string;
  similarity_score: number;
  matched_domains: string[];
  matched_tokens: string[];
  pattern_summary: string;
  verification_source: string;
  verified_at: string;
  explanation: string;
}

export interface VerifiedScamPattern {
  id: string;
  source_report_id: string;
  category: string;
  sanitized_excerpt: string;
  domains: string[];
  keywords: string[];
  tactics: string[];
  verification_source: string;
  verified_by: string;
  verified_at: string;
  notes: string;
  is_reference_seed?: boolean;
}

export interface EvidenceContribution {
  component: string;
  weight: number;
  raw_score: number | null;
  weighted_contribution: number;
  status: 'available' | 'partial' | 'unavailable';
  summary: string;
}

export interface EvidenceWeights {
  threat_intel: number;
  ai_analysis: number;
  sender_domain: number;
  content_indicators: number;
  memory_similarity: number;
}

export interface FileMetadata {
  original_name: string;
  detected_extension: string;
  declared_mime: string;
  magic_type: string;
  size_bytes: number;
  sha256: string;
  extraction_method: string;
  malware_scan_status: 'UNAVAILABLE_IN_LOCAL_MODE' | 'CLEAN' | 'FLAGGED';
  warnings: string[];
  deleted_after_processing: boolean;
}

export interface HumanReviewRecord {
  id: string;
  report_id: string;
  decision: 'CONFIRMED_SCAM' | 'NOT_CONFIRMED';
  reviewer_name: string;
  reviewer_role: string;
  notes: string;
  retained_to_memory: boolean;
  memory_pattern_id?: string;
  reviewed_at: string;
}

export interface AuditLogEntry {
  id: string;
  report_id?: string;
  actor: string;
  action: string;
  details: string;
  timestamp: string;
}

export interface AnalysisReport {
  id: string;
  title: string;
  input_category: InputCategory;
  created_at: string;
  updated_at: string;
  verdict: VerdictCategory;
  risk_score: number;
  confidence: ConfidenceLevel;
  category: string;
  sanitized_content: string;
  qr_decoded_payload?: string;
  consent_third_party_ai: boolean;
  file_metadata?: FileMetadata;
  indicators: ExtractedIndicators;
  threat_intel: ThreatIntelResult[];
  ai_analysis: AiAnalysisResult;
  memory_matches: MemoryMatch[];
  evidence_contributions: EvidenceContribution[];
  weights_used: EvidenceWeights;
  supporting_evidence: string[];
  conflicting_evidence: string[];
  limitations: string[];
  recommended_action: string;
  requires_human_review: boolean;
  review_status: 'pending' | 'reviewed' | 'not_required';
  human_review?: HumanReviewRecord;
  is_reference_seed?: boolean;
  voice_en: string;
  voice_te: string;
}

export interface ProviderReadiness {
  virusTotal: boolean;
  googleSafeBrowsing: boolean;
  urlhaus: boolean;
  geminiAi: boolean;
  maxUploadBytes: number;
}

export interface BenchmarkCaseResult {
  id: string;
  label: 'scam' | 'legitimate';
  category: string;
  title: string;
  expected_flag: boolean;
  predicted_flag: boolean;
  risk_score: number;
  verdict: VerdictCategory;
  outcome: 'TP' | 'FP' | 'TN' | 'FN';
  note: string;
}

export interface BenchmarkSummary {
  ran_at: string;
  total: number;
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
  precision: number;
  recall: number;
  false_positive_rate: number;
  false_negative_rate: number;
  threshold_used: number;
  disclaimer: string;
  cases: BenchmarkCaseResult[];
}

export interface BlueprintFile {
  path: string;
  category: 'Database' | 'n8n Workflow' | 'Docker' | 'Python Processor' | 'Dart Backend' | 'Flutter App' | 'Documentation';
  description: string;
  size_bytes: number;
}
