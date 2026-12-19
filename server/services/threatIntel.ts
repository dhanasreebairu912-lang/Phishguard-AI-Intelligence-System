import type { ThreatIntelResult, ThreatProviderName } from '../../src/types/phishguard.ts';

const REQUEST_TIMEOUT_MS = 6000;

export function getThreatProviderReadiness() {
  return {
    virusTotal: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
    googleSafeBrowsing: Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()),
    urlhaus: Boolean(process.env.URLHAUS_AUTH_KEY?.trim()),
  };
}

function makeResult(
  provider: ThreatProviderName,
  url: string,
  state: ThreatIntelResult['state'],
  summary: string,
  evidence: string[],
  startMs: number,
  rawStatusCode?: number
): ThreatIntelResult {
  return {
    provider,
    url,
    state,
    summary,
    evidence,
    checked_at: new Date().toISOString(),
    latency_ms: Math.max(1, Date.now() - startMs),
    raw_status_code: rawStatusCode,
  };
}

async function checkVirusTotal(url: string): Promise<ThreatIntelResult> {
  const start = Date.now();
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey) {
    return makeResult(
      'VirusTotal',
      url,
      'PROVIDER_UNAVAILABLE',
      'VIRUSTOTAL_API_KEY is not configured. Result cannot be treated as clean.',
      ['Add VIRUSTOTAL_API_KEY to server environment variables to enable live VirusTotal checks.'],
      start
    );
  }

  try {
    const urlId = Buffer.from(url).toString('base64url');
    const res = await fetch(`https://www.virustotal.com/api/v3/urls/${encodeURIComponent(urlId)}`, {
      method: 'GET',
      headers: { 'x-apikey': apiKey, Accept: 'application/json' },
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });

    if (res.status === 401 || res.status === 403) {
      return makeResult('VirusTotal', url, 'AUTH_FAILURE', 'VirusTotal rejected API credentials.', [`HTTP ${res.status}`], start, res.status);
    }
    if (res.status === 429) {
      return makeResult('VirusTotal', url, 'RATE_LIMITED', 'VirusTotal request quota exceeded.', ['HTTP 429 rate limit reached'], start, res.status);
    }
    if (res.status === 404) {
      return makeResult(
        'VirusTotal',
        url,
        'NO_KNOWN_THREAT',
        'URL is not currently present in VirusTotal database. Unknown does not mean safe.',
        ['No prior scan record found (HTTP 404).'],
        start,
        res.status
      );
    }
    if (!res.ok) {
      return makeResult('VirusTotal', url, 'PROVIDER_UNAVAILABLE', `VirusTotal returned HTTP ${res.status}.`, [`HTTP ${res.status}`], start, res.status);
    }

    const data = (await res.json()) as {
      data?: { attributes?: { last_analysis_stats?: Record<string, number> } };
    };
    const stats = data.data?.attributes?.last_analysis_stats ?? {};
    const malicious = Number(stats.malicious ?? 0);
    const suspicious = Number(stats.suspicious ?? 0);
    const harmless = Number(stats.harmless ?? 0);

    if (malicious > 0) {
      return makeResult(
        'VirusTotal',
        url,
        'MALICIOUS',
        `${malicious} security vendor(s) flagged this URL as malicious.`,
        [`malicious: ${malicious}`, `suspicious: ${suspicious}`, `harmless: ${harmless}`],
        start,
        res.status
      );
    }
    if (suspicious > 0) {
      return makeResult(
        'VirusTotal',
        url,
        'SUSPICIOUS',
        `${suspicious} security vendor(s) flagged this URL as suspicious.`,
        [`suspicious: ${suspicious}`, `harmless: ${harmless}`],
        start,
        res.status
      );
    }
    return makeResult(
      'VirusTotal',
      url,
      'NO_KNOWN_THREAT',
      'No security vendors currently flag this URL. Absence of detections does not guarantee safety.',
      [`malicious: 0`, `suspicious: 0`, `harmless: ${harmless}`],
      start,
      res.status
    );
  } catch (err) {
    const isTimeout = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    return makeResult(
      'VirusTotal',
      url,
      isTimeout ? 'TIMEOUT' : 'PROVIDER_UNAVAILABLE',
      isTimeout ? 'VirusTotal request timed out.' : 'Unable to reach VirusTotal API.',
      [err instanceof Error ? err.message : 'Network error'],
      start
    );
  }
}

async function checkGoogleSafeBrowsing(url: string): Promise<ThreatIntelResult> {
  const start = Date.now();
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  if (!apiKey) {
    return makeResult(
      'Google Safe Browsing',
      url,
      'PROVIDER_UNAVAILABLE',
      'GOOGLE_SAFE_BROWSING_API_KEY is not configured. Result cannot be treated as clean.',
      ['Add GOOGLE_SAFE_BROWSING_API_KEY (or Web Risk API for commercial use) in server env.'],
      start
    );
  }

  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`;
    const body = {
      client: { clientId: 'phishguard', clientVersion: '1.0.0' },
      threatInfo: {
        threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: [{ url }],
      },
    };
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });

    if (res.status === 401 || res.status === 403) {
      return makeResult('Google Safe Browsing', url, 'AUTH_FAILURE', 'Google Safe Browsing rejected credentials.', [`HTTP ${res.status}`], start, res.status);
    }
    if (res.status === 429) {
      return makeResult('Google Safe Browsing', url, 'RATE_LIMITED', 'Google Safe Browsing rate limit exceeded.', ['HTTP 429'], start, res.status);
    }
    if (!res.ok) {
      return makeResult('Google Safe Browsing', url, 'PROVIDER_UNAVAILABLE', `Google Safe Browsing returned HTTP ${res.status}.`, [`HTTP ${res.status}`], start, res.status);
    }

    const data = (await res.json()) as {
      matches?: Array<{ threatType?: string; platformType?: string }>;
    };
    const matches = data.matches ?? [];
    if (matches.length > 0) {
      const types = Array.from(new Set(matches.map((m) => m.threatType || 'UNKNOWN')));
      return makeResult(
        'Google Safe Browsing',
        url,
        'MALICIOUS',
        `Matched Safe Browsing threat list: ${types.join(', ')}.`,
        matches.map((m) => `${m.threatType ?? 'THREAT'} (${m.platformType ?? 'ANY'})`),
        start,
        res.status
      );
    }
    return makeResult(
      'Google Safe Browsing',
      url,
      'NO_KNOWN_THREAT',
      'No match found in Google Safe Browsing lists. Newly created scams may not be listed yet.',
      ['0 threat matches returned.'],
      start,
      res.status
    );
  } catch (err) {
    const isTimeout = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    return makeResult(
      'Google Safe Browsing',
      url,
      isTimeout ? 'TIMEOUT' : 'PROVIDER_UNAVAILABLE',
      isTimeout ? 'Google Safe Browsing request timed out.' : 'Unable to reach Google Safe Browsing API.',
      [err instanceof Error ? err.message : 'Network error'],
      start
    );
  }
}

async function checkURLhaus(url: string): Promise<ThreatIntelResult> {
  const start = Date.now();
  const authKey = process.env.URLHAUS_AUTH_KEY?.trim();
  if (!authKey) {
    return makeResult(
      'URLhaus',
      url,
      'PROVIDER_UNAVAILABLE',
      'URLHAUS_AUTH_KEY is not configured. Result cannot be treated as clean.',
      ['Obtain an abuse.ch Auth-Key and set URLHAUS_AUTH_KEY in server environment variables.'],
      start
    );
  }

  try {
    const form = new URLSearchParams({ url });
    const res = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Auth-Key': authKey,
      },
      body: form.toString(),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });

    if (res.status === 401 || res.status === 403) {
      return makeResult('URLhaus', url, 'AUTH_FAILURE', 'URLhaus rejected Auth-Key.', [`HTTP ${res.status}`], start, res.status);
    }
    if (res.status === 429) {
      return makeResult('URLhaus', url, 'RATE_LIMITED', 'URLhaus request limit exceeded.', ['HTTP 429'], start, res.status);
    }
    if (!res.ok) {
      return makeResult('URLhaus', url, 'PROVIDER_UNAVAILABLE', `URLhaus returned HTTP ${res.status}.`, [`HTTP ${res.status}`], start, res.status);
    }

    const data = (await res.json()) as {
      query_status?: string;
      threat?: string;
      url_status?: string;
      tags?: string[];
    };

    if (data.query_status === 'ok') {
      const evidence = [
        `status: ${data.url_status ?? 'unknown'}`,
        `threat: ${data.threat ?? 'malware_download'}`,
        ...(data.tags?.length ? [`tags: ${data.tags.join(', ')}`] : []),
      ];
      return makeResult(
        'URLhaus',
        url,
        'MALICIOUS',
        `URLhaus listed this URL (${data.threat ?? 'known threat'}).`,
        evidence,
        start,
        res.status
      );
    }
    return makeResult(
      'URLhaus',
      url,
      'NO_KNOWN_THREAT',
      'URL not found in URLhaus database. This does not mean the URL is safe.',
      [`query_status: ${data.query_status ?? 'no_results'}`],
      start,
      res.status
    );
  } catch (err) {
    const isTimeout = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    return makeResult(
      'URLhaus',
      url,
      isTimeout ? 'TIMEOUT' : 'PROVIDER_UNAVAILABLE',
      isTimeout ? 'URLhaus request timed out.' : 'Unable to reach URLhaus API.',
      [err instanceof Error ? err.message : 'Network error'],
      start
    );
  }
}

/**
 * Checks up to 5 deduplicated URLs across VirusTotal, Google Safe Browsing,
 * and URLhaus in parallel. Never visits or fetches the untrusted target URL.
 */
export async function checkUrlsAcrossProviders(urls: string[]): Promise<ThreatIntelResult[]> {
  const limited = urls.slice(0, 5);
  if (limited.length === 0) return [];

  const tasks: Promise<ThreatIntelResult>[] = [];
  for (const url of limited) {
    tasks.push(checkVirusTotal(url));
    tasks.push(checkGoogleSafeBrowsing(url));
    tasks.push(checkURLhaus(url));
  }
  return Promise.all(tasks);
}
