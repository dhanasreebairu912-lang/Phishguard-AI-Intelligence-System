# PhishGuard Security, API & Provider Guide

## Verdict Model
PhishGuard exposes strictly three user-facing verdicts:

1. **CONFIRMED_SCAM** — Established only after authorized human review (or an explicit independent verification policy). AI predictions and memory matches alone never set this status.
2. **UNVERIFIED_REPORT** — Suspicious indicators exist, sources disagree, checks failed/timed out, or a new scam pattern requires human verification.
3. **NOT_CONFIRMED** — Available evidence did not establish fraud. This **does not mean SAFE**.

## API Endpoints
- `GET /health` — Service liveness check.
- `GET /api/readiness` — Indicates which server-side threat intelligence and AI providers are configured (never reveals keys).
- `POST /api/analyze` — Analyze pasted email, message, or document content.
- `POST /api/qr/scan` — Inspect decoded QR payload without visiting or opening URLs.
- `POST /api/upload` — Multipart upload (default max 10 MB, configurable via `MAX_UPLOAD_SIZE_BYTES`) with extension, MIME, magic-byte, and ZIP-bomb checks.
- `GET /api/reports` — List analyzed reports.
- `GET /api/reports/:id` — Retrieve full report.
- `GET /api/reports/:id/evidence` — Retrieve evidence breakdown and provider outcomes.
- `POST /api/reports/:id/review` — Record human-review decision and optionally retain sanitized pattern into verified memory (`CONFIRMED_SCAM` only).

## Third-Party Threat Intelligence Restrictions
1. **VirusTotal** — Free public API is rate-limited (typically 4 req/min, 500/day) and restricted from certain commercial workflows. Obtain `VIRUSTOTAL_API_KEY` from your VirusTotal account.
2. **Google Safe Browsing vs. Web Risk** — Safe Browsing v4 Lookup API is intended for non-commercial use. For commercial SaaS deployments, switch to **Google Web Risk** (paid per-call API). Set `GOOGLE_SAFE_BROWSING_API_KEY` on the server.
3. **URLhaus (abuse.ch)** — Requires an abuse.ch `Auth-Key` set via `URLHAUS_AUTH_KEY`. Respect fair-use rate limits.

## Critical Safety Controls
- Uploaded files are processed in memory/temporary storage and deleted immediately after extraction.
- Secrets, OTPs, PINs, card numbers, SSNs, and Aadhaar-like IDs are redacted before storage or LLM dispatch.
- Failed or unavailable threat-intelligence responses (`PROVIDER_UNAVAILABLE`, `RATE_LIMITED`, `AUTH_FAILURE`, `TIMEOUT`) are never treated as clean.
- Untrusted URLs are never fetched by the backend or automatically opened in the UI.
- Memory similarity is strictly capped and never used as standalone proof of fraud.
- Do not consider the system production-ready until full integration testing, security auditing, and held-out accuracy benchmarking are completed.
