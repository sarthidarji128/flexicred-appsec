# FlexiCred s15 — 10 ADDITIONAL findings (beyond the assignment's listed 10)

**Project:** FlexiCred application security assessment (authorized college lab)
**Target:** `https://s15.loan.flexicred.world` (domain only, no IP override)
**Tested as:** `sarthi.darji8` — self-registered, email+mobile verified customer (**not** the shared `demo` account, per submission rules)
**Date:** 2026-12-12
**Reproduce:** `python test_findings10.py` on your machine (cookie jar `./f10.jar`, prints PASS/FAIL per check).
These 10 are *in addition to* the listed: SQLi, LFI/path traversal, SSRF, malicious upload→RCE, stored XSS/CSRF, client-side-encrypted rate (JS key), CWE-656 frontend enum, IDOR, registration verification bypass, maker-checker BAC.

---

## F1 — Cross-tenant session reuse + logout does not invalidate the session
- **Description:** The `JSESSIONID` issued on one tenant host (`s15`) is accepted by the other tenant hosts (`s10`–`s17`) — the session store is shared across tenants, so a customer session on one tenant authenticates against another tenant's data. Additionally, `POST /api/auth/forgot`-style logout only clears the client cookie; replaying the same `JSESSIONID` after `POST /api/auth/logout` still returns 200 on `/api/auth/me` (no server-side invalidation).
- **Impact:** Cross-tenant broken access control — any customer of any tenant can read another tenant's applications/search results by replaying their cookie with a different `Host`. Stolen/old sessions never die.
- **Severity:** High — CVSS 3.1 ≈ 8.1 (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`); session invalidation gap adds CWE-613.
- **PoC:** `test_findings10.py` F1: login on s15, then `curl -H "Cookie: JSESSIONID=<sid>" https://s12.loan.flexicred.world/api/auth/me` → 200; and `/api/auth/me` after logout → 200. (Recon trail: `context.md` cross-tenant section.)
- **Detection:** alert on one session ID seen with >1 tenant `Host` header in access logs; alert on `/api/auth/me` 200s occurring after a logout for the same JSESSIONID. Blind spot: WAF logs don't correlate JSESSIONID across vhosts.
- **Fix:** namespace sessions per tenant (or bind session to Host/tenant claim and reject mismatch); invalidate the session server-side on logout (`session.invalidate()`); set `SameSite` cookie attribute.

## F2 — Verbose error disclosure (SQL, schema, stack trace, DB user@internal IP)
- **Description:** Any SQL error returns HTTP 500 with the full statement, schema (`shop_s15`), DAO class/line (`RawRequestDao.java:35`), framework stack, and DB identity (`app_user@10.0.0.20`) — plus internal hostnames/IPs via `@@bind_address`/`@@hostname`.
- **Impact:** Maps the whole backend for an attacker (seeds the WAF-bypass/internal-pivot chain) — CWE-209/538.
- **Severity:** High (info disclosure) — CVSS ≈ 7.5 when chained.
- **PoC:** `GET /api/requests/search?q=%27` → 500 body containing `BadSqlGrammarException`, `WHERE applicant_name LIKE '%'%'`, `shop_s15`, `RawRequestDao.java:35` (`test_findings10.py` F2; screenshot `task1-ss/03_sql_error.png`).
- **Detection:** alert on 500s on `/api/requests/search` whose body contains `Exception|SELECT|FROM`; WAF rule to strip stack traces. Blind spot: error-based SQLi *through* the WAF still leaks data inside the error text, so 500-rate alone undercounts.
- **Fix:** `server.error.include-*=never`, generic 400/500 body, log full trace server-side only; custom `ErrorController`.

## F3 — Client IP spoofing via trusted `X-Forwarded-For` / `X-Real-IP`
- **Description:** The app trusts `X-Forwarded-For`/`X-Real-IP` headers (see `xff-demo/`) for the client identity it records — any request can claim `1.2.3.4`, poisoning audit logs, rate limits and any IP-based controls.
- **Impact:** Audit-log forgery, rate-limit evasion, attribution loss — CWE-348/345.
- **Severity:** Medium — CVSS ≈ 5.3.
- **PoC:** `test_findings10.py` F3: send `X-Forwarded-For: 1.2.3.4` with a valid session → 200; check `/api/admin/audit` (or logs) shows the spoofed IP. (WAF itself was tested with XFF and still enforced — the bug is in the *app*, not the proxy.)
- **Detection:** compare logged client IP vs TCP peer; alert on `X-Forwarded-For` values that differ from the proxy-appended entry.
- **Fix:** only trust XFF from the known proxy IP, take the *last* proxy-appended hop, never the client-supplied leftmost value; store the real peer address.

## F4 — No brute-force protection on login / OTP verify
- **Description:** `/api/auth/login` and `/api/auth/verify` accept unlimited attempts — 25 rapid wrong-password logins return the same 401/400 with no 429, lockout, or captcha; the 6-digit OTP is brute-forceable given no rate limit.
- **Impact:** Credential stuffing and OTP guessing — CWE-307.
- **Severity:** High — CVSS ≈ 7.5.
- **PoC:** `test_findings10.py` F4: 25 bad logins, collect HTTP codes (expect all 401/400, no 429). (Suspected in recon: `context.md` "maybe there's no rate limit and the OTP is short-lived".)
- **Detection:** SIEM rule: >N auth failures per account/IP/ASN in a window → block + alert.
- **Fix:** rate limit per account+IP (e.g. 5/min), exponential backoff, account lockout with alerting, captcha after threshold; short OTP TTL + attempt cap on verify.

## F5 — Session cookie missing Secure/HttpOnly/SameSite flags
- **Description:** `Set-Cookie: JSESSIONID=...` on login lacks `HttpOnly`, `Secure`, `SameSite` attributes.
- **Impact:** session theft via XSS (no HttpOnly), over plain HTTP (no Secure), cross-site sending (no SameSite) — CWE-614/1004.
- **Severity:** Medium — CVSS ≈ 5.9 (chains with any XSS).
- **PoC:** `test_findings10.py` F5 prints the `Set-Cookie` header(s) from the login response and lists missing flags.
- **Detection:** automated header scan (securityheaders-style) in CI.
- **Fix:** `server.servlet.session.cookie.http-only=true`, `secure=true`, `same-site=lax` (or strict), behind HTTPS-only with HSTS.

## F6 — Missing security headers
- **Description:** Responses lack `Content-Security-Policy`, `X-Frame-Options`/`frame-ancestors`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`, `Referrer-Policy`.
- **Impact:** clickjacking of state-changing UI, MIME-sniffing XSS, no HSTS downgrade protection — CWE-693.
- **Severity:** Medium — CVSS ≈ 5.3.
- **PoC:** `test_findings10.py` F6 dumps headers of `GET /` and lists what's absent.
- **Detection:** header-scan in CI/CD gate.
- **Fix:** add the headers at the nginx edge for all responses (CSP with nonce for the SPA, `frame-ancestors 'none'`, `nosniff`, HSTS with preload after testing).

## F7 — Server / technology version disclosure
- **Description:** `Server: nginx/1.22.1` header on every response; Spring/MariaDB versions leak via error pages and SQLi (`10.11.19-MariaDB-0+deb12u1-log`).
- **Impact:** known-vulnerable version targeting — CWE-200.
- **Severity:** Low — CVSS ≈ 3.7 (recon aid).
- **PoC:** `test_findings10.py` F7 prints the `Server:` header; `@@version` via the search endpoint.
- **Detection:** header scan flags `Server` banner.
- **Fix:** `server_tokens off;` in nginx; remove/obscure `Server` header; keep stack traces internal (F2).

## F8 — Server trusts client-encrypted value without range validation (negative interest rate / amount)
- **Description:** `interestRateEnc` is AES-encrypted **client-side** (key hardcoded in `app.js` — that's the listed JS-key finding); the server decrypts and stores the rate **without validating range**. A tampered ciphertext of `-5` (or negative amount) is accepted and stored.
- **Impact:** business-logic corruption — negative interest loans, negative amounts — CWE-20/472. (Distinct from the key-disclosure finding: even with a secret key, the server must validate.)
- **Severity:** High (financial logic) — CVSS ≈ 7.1.
- **PoC:** `test_findings10.py` F8: `openssl enc -aes-128-ecb -K <key> -base64` of `-5` → `POST /api/applications {interestRateEnc: ...}` with csrf token → HTTP 200 and stored `annualRate = -5`.
- **Detection:** DB constraint/alert on `annual_rate < 0 or amount_paise <= 0`; alert when rate != any product catalog rate.
- **Fix:** server-side allow-list: rate must match a `loan_products` row for the chosen type; validate `amount_paise > 0`, tenure, etc. after decryption; ideally move rate selection fully server-side (client sends product code, not the rate).

## F9 — Admin API reachable with customer session / spoofable role headers
- **Description:** `/api/admin/summary`, `/api/admin/customers`, `/api/admin/audit`, `PATCH /api/admin/applications/{id}/status`, `/api/admin/documents/{id}`, `/api/admin/letters/render` — tested with a **customer** session and with role-spoof headers (`X-Role: admin`, `X-Admin: true`, `X-Forwarded-User: admin`, `X-Authenticated-Role: admin`). Authorization appears to rely on the session role only; check whether any header-based trust exists.
- **Impact:** full admin surface exposure to any customer — CWE-284/285. (Distinct from the listed maker-checker gap: this is direct admin-route access.)
- **Severity:** Critical if any 200 — CVSS ≈ 8.8.
- **PoC:** `test_findings10.py` F9: customer cookie → `GET /api/admin/summary` (also with `X-Role: admin`), `PATCH /api/admin/applications/1/status` with `x-csrf-token` + `X-Role: admin`.
- **Detection:** alert on any `/api/admin/*` request whose session role != admin; WAF rule blocking role headers from clients.
- **Fix:** enforce role check in a server-side interceptor/filter for all `/api/admin/**`; strip/ignore client-supplied `X-Role`/`X-Admin`/`X-Forwarded-*` headers at the proxy.

## F10 — User enumeration via login and forgot-password responses
- **Description:** `/api/auth/login` returns a different status/body for "unknown username" vs "wrong password", and `POST /api/auth/forgot` reveals whether an email exists — enabling account enumeration.
- **Impact:** targeted credential stuffing / phishing lists — CWE-204.
- **Severity:** Medium — CVSS ≈ 5.3.
- **PoC:** `test_findings10.py` F10 compares responses for `no_such_user_zzz` vs valid user + wrong password, and forgot for existing vs non-existing email.
- **Detection:** SIEM: many distinct usernames from one IP with uniform "invalid" response = enumeration.
- **Fix:** single generic message ("invalid credentials") for all login failures; forgot always returns the same "if the account exists, we sent a reset"; rate-limit both (see F4).

---

### Notes
- All PoCs use `sarthi.darji8` (self-registered) — no demo credentials.
- Evidence artifacts in this dir: `test_findings10.py` output, `context.md` (recon trail), `task1-ss/*.png`, `DB/flexicred_dump.xlsx`, `xff-demo/`.
- Where a check needs the VM (e.g. internal hosts), run from the Student VM as with the SQLi WAF-bypass note.
