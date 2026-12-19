import type { EmailHeadersParsed, ExtractedIndicators } from '../../src/types/phishguard.ts';

const TRACKING_PARAMS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'fbclid',
  'gclid',
  'mc_cid',
  'mc_eid',
  'ref',
]);

const SUSPICIOUS_TLDS = new Set([
  '.xyz',
  '.top',
  '.click',
  '.gq',
  '.tk',
  '.ml',
  '.ga',
  '.cf',
  '.zip',
  '.mov',
  '.buzz',
  '.work',
  '.support',
  '.rest',
  '.monster',
]);

const URGENCY_PATTERNS = [
  /\b(urgent|immediately|within 24 hours|final notice|act now|suspended|locked|terminated|legal action|last warning|expires today)\b/gi,
  /\b(immediately verify|account will be closed|permanent suspension|avoid penalty|arrest warrant|disconnection)\b/gi,
];

const CREDENTIAL_PATTERNS = [
  /\b(password|passcode|otp|one[- ]time password|pin|cvv|mpin|seed phrase|recovery phrase|security code|login credentials|ssn|aadhaar|pan number)\b/gi,
];

const PAYMENT_PATTERNS = [
  /\b(upi|gift card|wire transfer|crypto|bitcoin|usdt|ethereum|processing fee|registration fee|advance payment|refund fee|pay now|send money|bank details|account number|routing number)\b/gi,
];

const SCAM_PHRASE_PATTERNS = [
  /\b(congratulations you won|guaranteed returns|double your money|risk[- ]free investment|work from home.{0,30}\$\d+|easy money|telegram task|part[- ]time job.{0,20}daily|kyc update|parcel held|customs fee|tech support|remote access|anydesk|teamviewer)\b/gi,
];

const KNOWN_BRAND_DOMAINS: Record<string, string[]> = {
  paypal: ['paypal.com'],
  amazon: ['amazon.com', 'amazon.in', 'amazon.co.uk'],
  google: ['google.com', 'accounts.google.com', 'google.co.in'],
  microsoft: ['microsoft.com', 'login.microsoftonline.com', 'outlook.com'],
  apple: ['apple.com', 'icloud.com'],
  sbi: ['onlinesbi.sbi', 'sbi.co.in'],
  hdfc: ['hdfcbank.com'],
  icici: ['icicibank.com'],
  netflix: ['netflix.com'],
  ups: ['ups.com'],
  fedex: ['fedex.com'],
  dhl: ['dhl.com'],
};

/**
 * Redacts passwords, OTPs, PINs, card numbers, and common personal IDs
 * before content is persisted or sent to an AI model.
 */
export function redactSensitiveContent(rawText: string): {
  sanitized: string;
  redactedCount: number;
  types: string[];
} {
  let sanitized = rawText;
  let redactedCount = 0;
  const typesFound = new Set<string>();

  const replaceWithCapture = (
    regex: RegExp,
    replacer: (...args: string[]) => string,
    label: string
  ) => {
    sanitized = sanitized.replace(regex, (...args) => {
      redactedCount += 1;
      typesFound.add(label);
      return replacer(...(args as string[]));
    });
  };

  replaceWithCapture(
    /\b(password|passwd|pwd|passcode)\s*([:=])\s*[^\s,;]{3,}/gi,
    (_m, key, sep) => `${key}${sep} [REDACTED_SECRET]`,
    'password'
  );
  replaceWithCapture(
    /\b(otp|verification code|security code|one[- ]time (?:password|code)|mpin|pin)\s*(is|:|=)\s*\d{4,8}\b/gi,
    (_m, key, sep) => `${key} ${sep} [REDACTED_OTP]`,
    'otp_or_pin'
  );
  replaceWithCapture(
    /\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b/g,
    () => '[REDACTED_CARD_NUMBER]',
    'payment_card'
  );
  replaceWithCapture(
    /\b\d{13,19}\b/g,
    (match) => (luhnCheck(match) ? '[REDACTED_CARD_NUMBER]' : match),
    'payment_card_candidate'
  );
  replaceWithCapture(
    /\b\d{3}-\d{2}-\d{4}\b/g,
    () => '[REDACTED_SSN]',
    'ssn'
  );
  replaceWithCapture(
    /\b\d{4}\s\d{4}\s\d{4}\b/g,
    () => '[REDACTED_NATIONAL_ID]',
    'national_id'
  );
  replaceWithCapture(
    /\b[A-Z]{5}\d{4}[A-Z]\b/g,
    () => '[REDACTED_TAX_ID]',
    'tax_id'
  );

  // Strip null bytes and cap size safely before AI prompt injection checks
  sanitized = sanitized.replace(/\0/g, '').trim();

  // Fix false counter increment for non-Luhn long numbers
  if (typesFound.has('payment_card_candidate') && !sanitized.includes('[REDACTED_CARD_NUMBER]')) {
    typesFound.delete('payment_card_candidate');
  }

  return {
    sanitized,
    redactedCount,
    types: Array.from(typesFound),
  };
}

function luhnCheck(num: string): boolean {
  let sum = 0;
  let shouldDouble = false;
  for (let i = num.length - 1; i >= 0; i -= 1) {
    let digit = parseInt(num[i], 10);
    if (Number.isNaN(digit)) return false;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Checks if a hostname points to a loopback, private, or link-local metadata address.
 * Used to block SSRF if any server-side check inspects URLs.
 */
export function isPrivateOrUnsafeHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().trim();
  if (
    lower === 'localhost' ||
    lower === '0.0.0.0' ||
    lower === '::1' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower);
  if (ipv4) {
    const [, a, b] = ipv4.map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true;
  }
  return false;
}

export function normalizeUrl(rawUrl: string): string | null {
  try {
    let candidate = rawUrl.trim().replace(/[).,;'">\]]+$/g, '');
    // Handle defanged URLs like hxxps://example[.]com
    candidate = candidate
      .replace(/^hxxps:\/\//i, 'https://')
      .replace(/^hxxp:\/\//i, 'http://')
      .replace(/\[\.\]/g, '.');

    if (!/^https?:\/\//i.test(candidate)) {
      if (/^www\./i.test(candidate)) {
        candidate = `https://${candidate}`;
      } else {
        return null;
      }
    }

    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }

    parsed.hostname = parsed.hostname.toLowerCase();
    parsed.hash = '';
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (TRACKING_PARAMS.has(key.toLowerCase())) {
        parsed.searchParams.delete(key);
      }
    }
    parsed.searchParams.sort();

    // Trim trailing slash only on root empty path
    if (parsed.pathname === '/') {
      return `${parsed.protocol}//${parsed.host}${parsed.search}`;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export function extractUrls(text: string): {
  urls: string[];
  rawCount: number;
} {
  const urlRegex = /\b(?:https?|hxxps?):\/\/[^\s<>"'`]+|\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+[^\s<>"'`]*/gi;
  const rawMatches = text.match(urlRegex) ?? [];
  const normalizedSet = new Set<string>();
  for (const raw of rawMatches) {
    const normalized = normalizeUrl(raw);
    if (normalized) {
      normalizedSet.add(normalized);
    }
  }
  return {
    urls: Array.from(normalizedSet),
    rawCount: rawMatches.length,
  };
}

function collectMatches(text: string, patterns: RegExp[]): string[] {
  const found = new Set<string>();
  for (const pattern of patterns) {
    const re = new RegExp(pattern.source, pattern.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      found.add(m[0].trim().toLowerCase());
      if (found.size >= 15) break;
    }
  }
  return Array.from(found);
}

function extractDomainFromEmail(addr?: string): string | null {
  if (!addr) return null;
  const match = /@([a-z0-9.-]+\.[a-z]{2,})/i.exec(addr);
  return match ? match[1].toLowerCase() : null;
}

export function parseRawEmailHeaders(text: string): EmailHeadersParsed | undefined {
  const hasHeaderLines = /^(from|reply-to|subject|authentication-results|received):/im.test(text);
  if (!hasHeaderLines) return undefined;

  const getHeader = (name: string): string | undefined => {
    const regex = new RegExp(`^${name}:\\s*(.+)$`, 'im');
    const match = regex.exec(text);
    return match ? match[1].trim() : undefined;
  };

  const authResults = getHeader('authentication-results');
  const extractAuth = (mech: string): EmailHeadersParsed['spf'] => {
    if (!authResults) return 'unknown';
    const r = new RegExp(`${mech}=(pass|fail|softfail|neutral|none)`, 'i').exec(authResults);
    if (!r) return 'unknown';
    return r[1].toLowerCase() as EmailHeadersParsed['spf'];
  };

  const receivedMatches = text.match(/^received:/gim) ?? [];

  return {
    from: getHeader('from'),
    reply_to: getHeader('reply-to'),
    subject: getHeader('subject'),
    date: getHeader('date'),
    return_path: getHeader('return-path'),
    authentication_results: authResults,
    spf: extractAuth('spf'),
    dkim: extractAuth('dkim') as EmailHeadersParsed['dkim'],
    dmarc: extractAuth('dmarc') as EmailHeadersParsed['dmarc'],
    received_count: receivedMatches.length,
  };
}

export function analyzeDomainFlags(urls: string[], text: string): string[] {
  const flags = new Set<string>();
  const lowerText = text.toLowerCase();

  for (const urlStr of urls) {
    try {
      const parsed = new URL(urlStr);
      const host = parsed.hostname.toLowerCase();

      if (parsed.protocol === 'http:') {
        flags.add(`Insecure HTTP link: ${host}`);
      }
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
        flags.add(`Direct IP address URL: ${host}`);
      }
      if (isPrivateOrUnsafeHost(host)) {
        flags.add(`Internal or loopback target blocked from fetching: ${host}`);
      }
      if (host.includes('xn--')) {
        flags.add(`Punycode/IDN domain detected (possible lookalike): ${host}`);
      }
      const parts = host.split('.');
      if (parts.length >= 4) {
        flags.add(`Excessive subdomains: ${host}`);
      }
      for (const tld of SUSPICIOUS_TLDS) {
        if (host.endsWith(tld)) {
          flags.add(`High-abuse top-level domain (${tld}): ${host}`);
        }
      }
      if (parsed.username || parsed.password) {
        flags.add(`Embedded credentials syntax in URL: ${host}`);
      }
      if (/(bit\.ly|tinyurl\.com|t\.co|rb\.gy|cutt\.ly|is\.gd)/i.test(host)) {
        flags.add(`URL shortener hides final destination: ${host}`);
      }

      // Brand impersonation heuristic
      for (const [brand, officialDomains] of Object.entries(KNOWN_BRAND_DOMAINS)) {
        const claimsBrand = lowerText.includes(brand) || host.includes(brand);
        if (!claimsBrand) continue;
        const isOfficial = officialDomains.some(
          (d) => host === d || host.endsWith(`.${d}`)
        );
        if (host.includes(brand) && !isOfficial) {
          flags.add(`Possible ${brand} impersonation domain: ${host}`);
        }
      }
    } catch {
      // skip malformed url
    }
  }

  return Array.from(flags);
}

export function extractIndicators(
  rawText: string,
  providedHeaders?: Partial<EmailHeadersParsed>
): { indicators: ExtractedIndicators; sanitizedContent: string } {
  const redaction = redactSensitiveContent(rawText);
  const { urls, rawCount } = extractUrls(rawText);

  const domains = Array.from(
    new Set(
      urls
        .map((u) => {
          try {
            return new URL(u).hostname.toLowerCase();
          } catch {
            return null;
          }
        })
        .filter((d): d is string => Boolean(d))
    )
  );

  const emailMatches = rawText.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) ?? [];
  const emails = Array.from(new Set(emailMatches.map((e) => e.toLowerCase()))).slice(0, 15);

  const phoneMatches = rawText.match(/(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s-]?)\d{3}[\s-]?\d{4}/g) ?? [];
  const phones = Array.from(new Set(phoneMatches.map((p) => p.trim()))).slice(0, 10);

  const parsedHeaders = parseRawEmailHeaders(rawText);
  const headers: EmailHeadersParsed | undefined =
    parsedHeaders || (providedHeaders && (providedHeaders.from || providedHeaders.subject || providedHeaders.reply_to))
      ? {
          received_count: parsedHeaders?.received_count ?? 0,
          spf: parsedHeaders?.spf ?? 'unknown',
          dkim: parsedHeaders?.dkim ?? 'unknown',
          dmarc: parsedHeaders?.dmarc ?? 'unknown',
          ...parsedHeaders,
          ...Object.fromEntries(
            Object.entries(providedHeaders ?? {}).filter(([, v]) => v !== undefined && v !== '')
          ),
        }
      : undefined;

  const senderAnomalies: string[] = [];
  if (headers) {
    const fromDomain = extractDomainFromEmail(headers.from);
    const replyDomain = extractDomainFromEmail(headers.reply_to);
    const returnDomain = extractDomainFromEmail(headers.return_path);

    if (fromDomain && replyDomain && fromDomain !== replyDomain) {
      senderAnomalies.push(`Reply-To domain (${replyDomain}) differs from sender domain (${fromDomain})`);
    }
    if (fromDomain && returnDomain && fromDomain !== returnDomain) {
      senderAnomalies.push(`Return-Path domain (${returnDomain}) differs from sender domain (${fromDomain})`);
    }
    if (headers.spf === 'fail' || headers.spf === 'softfail') {
      senderAnomalies.push(`SPF authentication returned ${headers.spf}`);
    }
    if (headers.dkim === 'fail') {
      senderAnomalies.push('DKIM signature verification failed');
    }
    if (headers.dmarc === 'fail') {
      senderAnomalies.push('DMARC alignment verification failed');
    }
    if (fromDomain) {
      for (const [brand, officialDomains] of Object.entries(KNOWN_BRAND_DOMAINS)) {
        const claimsInSubjectOrFrom =
          (headers.from ?? '').toLowerCase().includes(brand) ||
          (headers.subject ?? '').toLowerCase().includes(brand);
        const isOfficial = officialDomains.some(
          (d) => fromDomain === d || fromDomain.endsWith(`.${d}`)
        );
        if (claimsInSubjectOrFrom && !isOfficial) {
          senderAnomalies.push(`Sender mentions "${brand}" but sends from ${fromDomain}`);
        }
      }
    }
  }

  return {
    sanitizedContent: redaction.sanitized,
    indicators: {
      urls,
      deduplicated_count: urls.length,
      raw_url_count: rawCount,
      domains,
      emails,
      phones,
      suspicious_phrases: collectMatches(rawText, SCAM_PHRASE_PATTERNS),
      payment_mentions: collectMatches(rawText, PAYMENT_PATTERNS),
      credential_requests: collectMatches(rawText, CREDENTIAL_PATTERNS),
      urgency_markers: collectMatches(rawText, URGENCY_PATTERNS),
      sender_anomalies: senderAnomalies,
      domain_flags: analyzeDomainFlags(urls, rawText),
      headers,
      redaction_summary: {
        redacted_count: redaction.redactedCount,
        types: redaction.types,
      },
    },
  };
}
