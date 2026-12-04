# Synthfy Passive Exposure Scorecard (`synthfy-passive-exposure-scorecard`)

An open, deterministic **`0–100` passive posture checker** for evaluating the public web security, email authentication (`SPF` / `DMARC`), and AI-search / Generative Engine Optimization (`GEO`) readiness of any business domain — built with **zero third-party dependencies** using Python 3's standard library.

Maintained by **[SYNTHFY LLC](https://synthfy.us)** (`7011 Harwin Dr, Suite 198-B, Houston, TX 77036 · +1 (281) 971-7002`).

---

## Non-Intrusive Passive Pledge

`synthfy_scorecard.py` performs **100% passive, public-surface verification only** — identical to a normal visitor opening a homepage and checking public DNS records:

1. **`1` normal `GET /`** — records HTTP status, response time, six standard browser security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), server banner headers (`X-Powered-By`), and `application/ld+json` (`JSON-LD`) structured data count.
2. **`1` normal `GET /robots.txt`** — checks whether major AI search crawlers (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `Google-Extended`, `PerplexityBot`) are unintentionally blocked from indexing and recommending the business.
3. **`1` normal `GET /llms.txt`** — verifies whether a valid plain-text/Markdown `/llms.txt` business summary is published (`HTTP 200`, excluding HTML catch-all 404 pages).
4. **Public DNS resolution (`MX`, `SPF`, `_dmarc`)** — queries public `TXT` and `MX` records via local `dig` (with automatic Google DNS-over-HTTPS fallback).
5. **`1` standard `ssl` TLS handshake** — reads public X.509 certificate validity and days remaining prior to expiration.

**Zero port scanning, zero directory brute-forcing, zero credential testing, and zero exploit probing are ever performed.**

---

## Deterministic `0–100` Scoring Rubric

Every domain starts at **`100` points** (clamped to a floor of `10` and ceiling of `100`):

| Check | Condition | Deduction |
| :--- | :--- | :---: |
| **DMARC (`_dmarc.<domain>`)** | Missing record | **`−25`** |
| **DMARC (`_dmarc.<domain>`)** | Monitor-only (`p=none`) | **`−15`** |
| **SPF (`v=spf1`)** | Missing, `+all`, or `?all` | **`−15`** |
| **SPF (`v=spf1`)** | Softfail (`~all`) | **`−5`** |
| **Browser Security Headers (of 6)** | `0–1` present / `2–3` present / `4` present | **`−20` / `−10` / `−5`** |
| **TLS / SSL Certificate** | Invalid/expired or `< 14` days remaining | **`−20`** |
| **TLS / SSL Certificate** | `14–34` days remaining | **`−10`** |
| **`/llms.txt` AI Summary** | Missing or HTML catch-all | **`−12`** |
| **Homepage `JSON-LD` Schema** | `0` `application/ld+json` blocks found | **`−8`** |
| **Version Banner Leak** | `X-Powered-By` header exposed | **`−5`** |

### Letter Grades
- **`A`:** `85–100` (Strong baseline across email auth, TLS, headers & AI-search visibility)
- **`B`:** `75–84`
- **`C`:** `60–74`
- **`D`:** `42–59`
- **`F`:** `< 42` (High spoofing, browser-header, certificate, or AI-discovery exposure)

---

## Quick Start (Zero Dependencies — Python 3.8+)

```bash
# Executive Markdown report (default)
python3 synthfy_scorecard.py synthfy.us

# Machine-readable JSON output
python3 synthfy_scorecard.py synthfy.us --json

# Save report directly to disk
python3 synthfy_scorecard.py example.com -o scorecard-example.md
```

---

## Remediation Safety Standard (4-Part `.BEFORE` Snapshot Gate)

When **SYNTHFY LLC** performs authorized DNS, security-header, TLS, or SEO/GEO remediation for a client following written scope approval, our engineering team enforces a mandatory **4-Part Pre-Work `.BEFORE` Snapshot** before modifying a single byte:

1. **Full Website File Archive (`.BEFORE`)**
2. **Database Snapshot (`.BEFORE`)**
3. **Verbatim DNS Zone Export (`.BEFORE`)**
4. **Visual, Form/Checkout & Passive Scorecard Baseline (`synthfy_scorecard.py --json`)**

---

## About SYNTHFY LLC

**SYNTHFY LLC** delivers 24/7 AI Voice Receptionists & Cloud IVR ([app.synthfy.us](https://app.synthfy.us)), Virtual Business Numbers ([mybiznumber.com](https://mybiznumber.com)), AI-First Accounting & Multi-Entity ERP ([synthfyerp.com](https://synthfyerp.com)), and Passive Website Security + 4-AI Search (`GEO`) Engineering ([synthfy.us](https://synthfy.us)).

- **Entity:** SYNTHFY LLC
- **Address:** 7011 Harwin Dr, Suite 198-B, Houston, TX 77036, USA
- **Phone:** +1 (281) 971-7002
- **Website:** [https://synthfy.us](https://synthfy.us)
- **License:** [MIT](./LICENSE)
