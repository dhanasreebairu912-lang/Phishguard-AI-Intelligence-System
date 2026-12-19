import type { ThreatIntelState, VerdictCategory } from '../types/phishguard';

export function verdictLabel(verdict: VerdictCategory): string {
  switch (verdict) {
    case 'CONFIRMED_SCAM':
      return 'Confirmed Scam';
    case 'UNVERIFIED_REPORT':
      return 'Unverified Report';
    case 'NOT_CONFIRMED':
      return 'Not Confirmed';
  }
}

export function verdictTextClass(verdict: VerdictCategory): string {
  switch (verdict) {
    case 'CONFIRMED_SCAM':
      return 'text-[#B91C1C] dark:text-[#FCA5A5]';
    case 'UNVERIFIED_REPORT':
      return 'text-[#B45309] dark:text-[#FCD34D]';
    case 'NOT_CONFIRMED':
      return 'text-[#475569] dark:text-[#CBD5E1]';
  }
}

export function verdictSubtitle(verdict: VerdictCategory): string {
  switch (verdict) {
    case 'CONFIRMED_SCAM':
      return 'Verified through authorized human review.';
    case 'UNVERIFIED_REPORT':
      return 'Suspicious cues, incomplete data, or conflicting evidence require verification.';
    case 'NOT_CONFIRMED':
      return 'Fraud was not established from available checks. This does not mean safe.';
  }
}

export function intelStateLabel(state: ThreatIntelState): string {
  switch (state) {
    case 'MALICIOUS':
      return 'Malicious';
    case 'SUSPICIOUS':
      return 'Suspicious';
    case 'NO_KNOWN_THREAT':
      return 'No known threat found';
    case 'PROVIDER_UNAVAILABLE':
      return 'Provider unavailable';
    case 'RATE_LIMITED':
      return 'Rate limit exceeded';
    case 'AUTH_FAILURE':
      return 'API auth failure';
    case 'TIMEOUT':
      return 'Timeout';
  }
}

export function intelStateTextClass(state: ThreatIntelState): string {
  switch (state) {
    case 'MALICIOUS':
      return 'text-[#B91C1C] dark:text-[#FCA5A5] font-semibold';
    case 'SUSPICIOUS':
      return 'text-[#B45309] dark:text-[#FCD34D] font-semibold';
    case 'NO_KNOWN_THREAT':
      return 'text-[#334155] dark:text-[#CBD5E1] font-medium';
    default:
      return 'text-[#64748B] dark:text-[#94A3B8] font-medium';
  }
}

export function formatRelativeDate(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

export function inputCategoryLabel(cat: string): string {
  switch (cat) {
    case 'email':
      return 'Email';
    case 'qr':
      return 'QR Code';
    case 'message':
      return 'Message';
    case 'document':
      return 'Document / Image';
    default:
      return cat;
  }
}
