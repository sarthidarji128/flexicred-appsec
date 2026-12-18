# Finding 05 — Stored HTML/Script Injection (Loan app → Admin app)

**Project:** FlexiCred application security assessment (authorized college lab)
**Write path (source):** Customer loan app — `POST /api/applications`, field `purpose`
**Execution sink (effect):** Internal Admin app — loan-request review page `/admin/loan-requests/{id}`
**Vulnerable sink (bundle):** `u.jsx("p",{dangerouslySetInnerHTML:{__html:te.purpose||"None provided"}})`
**Tested as:** `sarthi.darji8` — self-registered, verified customer (**not** the shared `demo` account)
**Stored PoC record:** reference `FC-2026-17FF` (id 153)
**Assessment date:** 2026-12-10

---

## Finding name
Stored cross-site scripting / HTML injection via the customer-controlled `purpose` field, rendered unsanitized in the loan officer's (admin) review console.

## Description
When a customer submits a loan application, the `purpose` field is stored verbatim and later rendered in the **admin** review page using React's `dangerouslySetInnerHTML` — i.e. the string is injected into the officer's DOM as live HTML with **no sanitization or encoding**:

```js
// admin review component (from the production JS bundle)
u.jsx("p",{dangerouslySetInnerHTML:{__html:te.purpose||"None provided"}})
```

This is a classic **stored, cross-privilege** injection: a low-privilege customer writes the payload; it executes/renders in the browser of a high-privilege loan officer who opens the request — the "effect visible on Admin app" required by the task.

A perimeter **nginx WAF** inspects the request body and blocks the common script-execution vectors, but it does **not** fix the sink. Two sub-results:

1. **Script-execution vector (`<img onerror>`, `<svg onload>`, etc.) is blocked at ingress.** The WAF blocks `on\w+=` event handlers, `javascript:`, inline `style=`, and dangerous tags (`<img> <svg> <script> <iframe> <style> <base> <form> <meta> <marquee>`), **case-insensitively and after JSON-`\uXXXX` unicode normalization** (confirmed: fully `\u`-escaped payloads were still 403'd). So direct `alert()`-style XSS is held off by the WAF — a compensating control, not a fix.
2. **HTML-injection vector bypasses the WAF and reaches the admin DOM.** Plain tags are allowed (`<h1>`, `<b>`, `<a href=//external>`). A stored `<a href=//attacker.example>` + heading is rendered as **live, clickable HTML inside the officer's console** — defacement + a phishing link to an attacker-controlled "officer verification portal". No JavaScript needed; the WAF is fully bypassed.

Because the sink is `dangerouslySetInnerHTML`, the moment the WAF is bypassed by any means (a missed handler token, the internal-IP pivot from Finding 01-A that removes the WAF from the path, or a WAF misconfiguration), the same field yields **full JavaScript execution** in the officer's authenticated session.

## Impact
- **Admin-session compromise (on WAF bypass):** script execution in the loan officer's session → theft of the officer's session cookie / CSRF token (`fetch('/api/auth/me')`), and abuse of admin actions the officer can perform (approve/reject loans, change status, read every applicant's PII).
- **Confirmed today, no JavaScript, WAF bypassed:** stored HTML injection defaces the officer's review page and plants a **phishing hyperlink** to an attacker-controlled portal — credential-harvesting against staff, triggered simply by an officer opening the malicious application.
- **Stored & cross-privilege:** the payload persists in the database and fires for *any* officer who views the request; the attacker only needs a normal customer account.

## Severity
**High** — CVSS 3.1 **8.0** `AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:L`
(Stored, scope-changed from customer to admin; requires an officer to open the request. Rises to **Critical** for the full-script-execution variant once the WAF is bypassed.)

## Demonstration evidence / Proof-of-Concept
> All actions performed as the registered account `sarthi.darji8` (not demo). Admin login is broken in this build (DB grant), so the admin-side effect is shown by a **faithful reproduction of the exact production sink** fed the **exact stored value** fetched live from the server.

**Step 1 — store the payload as a customer** (`POST /api/applications`):
```json
{ "type":"Personal","amount":50000,"tenureMonths":12,"repaymentFrequency":"Monthly",
  "repaymentMethod":"Net Banking","repaymentAccount":"demo",
  "purpose":"<h1>KYC RE-VERIFICATION REQUIRED</h1><a href=//attacker.example/verify>Open secure officer verification portal</a>",
  "confirmAccuracy":true,"acceptTerms":true,"consentProcessing":true,"noGuarantee":true }
```
→ HTTP 200, stored as reference **FC-2026-17FF**.

**Step 2 — confirm unsanitized storage** (`GET /api/applications`): `purpose` is returned **verbatim**, tags intact. *(screenshot `task5-ss/02_server_proof.png`)*

**Step 3 — admin-side effect:** the review sink renders the stored value as live HTML — the injected heading displays and the phishing link is clickable, versus the safe `textContent` behaviour side-by-side. *(screenshot `task5-ss/01_admin_render.png`)*

**WAF findings (evidence of the blocked script vector):**
- `<img src=x onerror=alert(1)>` → **403** (WAF). `<svg onload=…>`, `<iframe onload=…>`, `<details ontoggle=…>`, `<x onclick=…>` → all 403 (`on\w+=` blocked generically).
- Fully `\u`-escaped payload (`<img…onerror=…`) → still **403** (WAF decodes JSON unicode).
- `<a href=//attacker.example>…</a>`, `<h1>…</h1>` → **200**, stored and rendered → the working WAF-bypass vector.

## Detection query
```sql
-- Stored payloads sitting in the DB (and the officers who may trigger them):
SELECT id, reference, owner_id, purpose
FROM shop_s15.loan_requests
WHERE purpose REGEXP '<[a-zA-Z]|on[a-z]+=|javascript:|href=|&#';

-- Ingress attempts (WAF 403s on the write path):
SELECT ts, user, status FROM flexicred_access_log
WHERE path='/api/applications' AND method='POST' AND status=403;
```
**Documented blind spot:** the DB regex above flags *any* markup, so legitimate text containing `<`/`&` produces false positives; conversely a payload built only from whitelisted-looking tokens (e.g. a bare `<a href>`), or inserted via a path the WAF does not inspect, will **not** appear as a 403 in the proxy log — only DB-content inspection catches the stored HTML injection, and it cannot tell a benign `<a>` from a malicious one without rendering context.

## Fix
**Root cause:** customer-controlled data rendered via `dangerouslySetInnerHTML` with no sanitization. The WAF is a compensating control only.

1. **Never use `dangerouslySetInnerHTML` for user data (primary fix).** Render `purpose` as text so React escapes it:
   ```jsx
   // VULNERABLE:
   // <p dangerouslySetInnerHTML={{ __html: te.purpose || "None provided" }} />
   // FIXED:
   <p>{te.purpose || "None provided"}</p>
   ```
2. **Sanitize on output if HTML really is required** (it is not here) — run through DOMPurify with a strict allowlist before rendering: `dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(te.purpose, {ALLOWED_TAGS:[], ALLOWED_ATTR:[]}) }}`.
3. **Validate/encode on input** server-side — reject or HTML-encode markup in `purpose` before persistence (defense in depth; do not rely on it alone).
4. **Harden headers for the admin app** — a strict `Content-Security-Policy` (no inline scripts, restricted `connect-src`/`img-src`) limits script-execution and beacon impact; set `HttpOnly` + `SameSite` on the officer session cookie so a successful XSS cannot read it directly.
5. **Keep the WAF as secondary** — it currently blocks the `on…=` script vector but not HTML injection, and is bypassed entirely via the internal-IP pivot (Finding 01-A). Fix the sink.

> Exact remediation patch will be provided against the shared source once the admin review component is available; the change is the one-line `dangerouslySetInnerHTML` → `{te.purpose}` replacement above (plus DOMPurify if any formatting must be preserved).
