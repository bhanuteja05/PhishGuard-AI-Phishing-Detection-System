# Security Policy

## Defense-in-Depth Controls
- **SSRF Prevention:** `backend/url_analyzer.py` blocks outbound WHOIS and TLS/SSL probes to loopback, private RFC 1918, link-local cloud metadata (`169.254.169.254`), and `.local` hosts.
- **API Hardening:** Sliding-window per-IP rate limiting (`PHISHGUARD_RATE_LIMIT`) and security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`).

## Reporting Vulnerabilities
Please report security vulnerabilities responsibly to `19256bhanuteja@gmail.com`.
