# PhishGuard Sample Test Scenarios

| ID | Input Type | Scenario | Expected Handling |
|---|---|---|---|
| TC-01 | Email | Urgent bank suspension, failed SPF/DKIM/DMARC, Reply-To mismatch, HTTP `.xyz` link asking for OTP | `UNVERIFIED_REPORT`, high risk score, routed to human review. Becomes `CONFIRMED_SCAM` only after reviewer confirms. |
| TC-02 | Message | Telegram/WhatsApp work-from-home task offer asking for UPI registration fee, unknown URL | Detected via wording + payment cue + memory match even when URL is not in threat databases. |
| TC-03 | QR Code | Uploaded QR image pointing to `http://customs-pay-hold.click/pay` | Decoded client-side safely, never opened, flagged with HTTP + high-abuse TLD + payment cues. |
| TC-04 | Email | Legitimate invoice notice with passing SPF/DKIM/DMARC but urgent payment wording | Conflicting evidence explicitly shown; routed for verification instead of silently claiming confirmed scam. |
| TC-05 | Document | Fake `.pdf` (executable bytes renamed to `.pdf`) | Rejected during magic-byte signature validation with an explicit error message. |
| TC-06 | Document | `.docx` archive with >100x compression ratio | Rejected by ZIP-bomb safeguard before extraction. |
| TC-07 | Intel Failure | API key missing or request timeout | Reported explicitly as `PROVIDER_UNAVAILABLE` or `TIMEOUT`; never converted to clean. |
| TC-08 | Voice Output | User toggles Telugu voice playback on a device without `te-IN` TTS voice | UI displays an explicit unavailability message instead of failing silently. |
