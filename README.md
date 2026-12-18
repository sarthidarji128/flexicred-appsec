# FlexiCred — Web Application Security Assessment (Offensive / AppSec)

> Authorized security assessment of **FlexiCred**, a synthetic fintech "loan application"
> platform used as a controlled college security lab. This repository is the offensive
> (red‑team / application‑security) half of the engagement; the defensive (blue‑team / SIEM)
> half lives in a companion repo, **flexicred-defence**.

[![Type](https://img.shields.io/badge/engagement-authorized%20lab-blue)](#authorization--scope)
[![Focus](https://img.shields.io/badge/focus-web%20appsec-critical)](#findings-summary)
[![Status](https://img.shields.io/badge/findings-14%2B%20documented-success)](#findings-summary)

---

## TL;DR

A grey‑box web assessment of a Spring Boot + React lending application. Working, reproducible
proof‑of‑concepts were built for **error‑based & UNION SQL injection**, **stored cross‑privilege
XSS / HTML injection**, **path traversal in an admin template feature**, plus **10 additional
findings** (broken access control, missing brute‑force protection, IP spoofing via
`X-Forwarded-For`, insecure cookies/headers, and more). Every finding ships with a CVSS score,
an impact write‑up, a scripted PoC, screenshots, and a concrete remediation.

All work was performed against an **authorized lab target**, from a **self‑registered test
account** (never shared/demo credentials), and this repo is **sanitized** — see
[Responsible disclosure & data handling](#responsible-disclosure--data-handling).

---

## Authorization & scope

- **Engagement type:** authorized college security lab (educational, bounded scope).
- **Target:** `*.loan.flexicred.world` — a purpose‑built, synthetic fintech app. All customer
  records are lab‑generated test data, not real people.
- **Tester identity:** a self‑registered, email‑ + mobile‑verified **customer** account —
  explicitly *not* the shared `demo` account, to prove the issues are reachable by any ordinary user.
- **Rules of engagement:** read‑only proof where possible; no destructive actions; findings
  demonstrated with the minimum data needed to prove impact.

> ⚠️ This material is published for **educational and portfolio** purposes. Do not use these
> techniques against systems you are not explicitly authorized to test.

---

## Findings summary

| # | Finding | Class (CWE) | Severity | CVSS 3.1 | PoC |
|---|---------|-------------|----------|----------|-----|
| 01 | Error‑based **SQL injection** in loan‑request search (`q`), incl. "empty input" tenant leak | CWE‑89 | **Critical** | 8.8 | [docs/01-sqli](docs/01-sqli/TASK1_SQLi_PoC.md) |
| 01‑A | **UNION** data exfiltration via internal‑origin (WAF‑bypass) pivot | CWE‑89 | Critical | — | [docs/recon/DATA_DUMP_URLS.md](docs/recon/DATA_DUMP_URLS.md) |
| 03‑04 | **Path traversal / LFI** in admin "generate letter from template" | CWE‑22 | High | — | [docs/03-04-lfi-ssrf](docs/03-04-lfi-ssrf/) |
| 05 | **Stored cross‑privilege XSS / HTML injection** (customer → loan‑officer admin DOM) | CWE‑79 | High→Critical | 7.1 / 8.0 | [docs/05-stored-xss](docs/05-stored-xss/TASK5_StoredXSS_PoC.md) |
| F1 | Cross‑tenant session reuse + logout doesn't invalidate session | CWE‑613 | High | 8.1 | [docs/additional-findings](docs/additional-findings/findings10.md) |
| F2 | Verbose error disclosure (SQL, schema, stack, DB user@internal IP) | CWE‑209/538 | High | 7.5 | ↑ |
| F3 | Client‑IP spoofing via trusted `X-Forwarded-For` / `X-Real-IP` | CWE‑348 | Medium | 5.3 | [tools/xff-demo](tools/xff-demo/) |
| F4 | No brute‑force protection on login / OTP verify | CWE‑307 | High | 7.5 | ↑ |
| F5 | Session cookie missing `Secure`/`HttpOnly`/`SameSite` | CWE‑614/1004 | Medium | 5.9 | ↑ |
| F6 | Missing security headers (CSP, HSTS, `nosniff`, frame options) | CWE‑693 | Medium | 5.3 | ↑ |
| F7–F10 | Version disclosure, IDOR, registration‑verification bypass, maker‑checker BAC… | various | Med–High | — | [docs/additional-findings](docs/additional-findings/findings10.md) |

> The assignment listed 10 target vulnerability classes; `findings10.md` documents **10 more**
> discovered beyond that list, each with detection guidance and a fix.

---

## What this demonstrates (for reviewers)

**Offensive AppSec**
- Manual SQLi discovery → confirmation → error‑based extraction (`EXTRACTVALUE`/`UPDATEXML`) →
  UNION dump, including working **WAF analysis and bypass reasoning** (the WAF is treated as a
  compensating control, not a fix).
- Stored XSS reasoned from the **actual production JS bundle** (`dangerouslySetInnerHTML` sink),
  with an honest WAF caveat and a faithful sink reproduction.
- Chaining: verbose errors → internal IP/host discovery → internal‑origin pivot that removes the
  WAF from the path.

**Engineering rigor (for the "core developer" reviewer)**
- Every PoC is a **runnable script** (`tools/`), not just a screenshot.
- Findings map to **CWE** and **CVSS 3.1** vectors.
- Each finding carries **Detection** (what a SOC should alert on) and **Fix** (concrete
  config/code change) sections — the same findings are what the companion
  **flexicred-defence** repo detects.
- Clean separation of recon, tooling, evidence, and reporting.

---

## Repository layout

```
docs/
  01-sqli/            SQL injection: full PoC + runbook + screenshots
  03-04-lfi-ssrf/     Path traversal / LFI in the admin template feature
  05-stored-xss/      Stored XSS / HTML injection + WAF bypass test matrix
  additional-findings/ 10 extra findings (BAC, brute force, headers, IDOR, …)
  recon/              Enumeration & data‑dump methodology (payloads, no raw data)
tools/                Reproducible PoC scripts (SQLi, XSS, recon, XFF spoof demo)
  xff-demo/           Minimal server + spoofer proving X-Forwarded-For trust
samples/              Redacted, illustrative data samples (no real dump)
presentations/        Slide decks summarizing Task 1 (SQLi) and Task 5 (XSS)
```

### How to reproduce
```bash
# Example: Task 1 SQLi PoC (reads creds/host from the top of the script)
python3 tools/task1_sqli.py
# 10 additional findings, PASS/FAIL per check:
python3 tools/test_findings10.py
```
> Scripts expect a valid lab session; host/credentials at the top of each file are **placeholders**
> in this public copy.

---

## Responsible disclosure & data handling

This is a **sanitized** copy prepared for publication:

- 🔒 **Credentials removed** — the test password is shown as `REDACTED_PASSWORD`; live session
  cookies and cookie jars are not included.
- 🔒 **Internal infrastructure masked** — real edge/internal IPs are replaced with RFC‑5737 /
  RFC‑1918 placeholders (`203.0.113.10`, `10.0.0.20`). The public lab hostname is kept for context.
- 🔒 **No raw data dump** — extracted customer/account tables, the full enumeration transcript,
  and the DB exports are **excluded**. `samples/` contains only a fully‑redacted illustration of
  the data *shape*.
- The screenshots are error pages / mechanism evidence (e.g. row‑count leaks, 500 pages), not
  bulk PII.

---

*Companion repository: **flexicred-defence** — blue‑team detections (Elastic SIEM alerts, Sysmon
integration) built for several of the findings above.*
