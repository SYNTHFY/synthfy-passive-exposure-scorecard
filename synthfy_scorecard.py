#!/usr/bin/env python3
"""
Synthfy Passive Exposure Scorecard CLI (`synthfy_scorecard.py`)
===============================================================
Zero-dependency Python 3 passive domain posture checker maintained by SYNTHFY LLC.

Methodology (100% Passive — Zero Intrusive Probes):
  1. One normal HTTPS `GET /` (status, load time, 6 browser security headers, JSON-LD count)
  2. One normal `GET /robots.txt` (AI crawler access check: GPTBot, OAI-SearchBot, ClaudeBot, Google-Extended, PerplexityBot)
  3. One normal `GET /llms.txt` (verifies real text/markdown summary vs HTML catch-all)
  4. Public DNS lookup (`MX`, `SPF` TXT, `_dmarc` TXT) via `dig` with Google DNS-over-HTTPS fallback
  5. Standard `ssl` TLS handshake expiry date & days remaining

Maintained by SYNTHFY LLC · 7011 Harwin Dr, Suite 198-B, Houston, TX 77036 · +1 (281) 971-7002 · https://synthfy.us
License: MIT
"""
import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"
USER_AGENT = f"Mozilla/5.0 (compatible; SynthfyPassiveScorecard/{VERSION}; +https://synthfy.us)"


def build_http_ssl_context() -> ssl.SSLContext:
    cafile = os.environ.get("SSL_CERT_FILE")
    if cafile and os.path.exists(cafile):
        return ssl.create_default_context(cafile=cafile)
    return ssl.create_default_context()

SECURITY_HEADERS = [
    ("strict-transport-security", "Strict-Transport-Security (HSTS)"),
    ("content-security-policy", "Content-Security-Policy (CSP)"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
]

AI_BOTS = ["GPTBot", "OAI-SearchBot", "ClaudeBot", "Google-Extended", "PerplexityBot"]


def normalize_domain(raw: str) -> str:
    cleaned = raw.strip().lower()
    cleaned = re.sub(r"^https?://", "", cleaned)
    cleaned = cleaned.split("/", 1)[0].split(":", 1)[0]
    if cleaned.startswith("www."):
        cleaned = cleaned[4:]
    if not cleaned or "." not in cleaned:
        raise ValueError(f"Invalid domain: {raw!r}")
    return cleaned


def query_dns_dig(name: str, rtype: str):
    dig_bin = shutil.which("dig")
    if not dig_bin:
        return None
    try:
        proc = subprocess.run(
            [dig_bin, "+time=4", "+tries=1", "+short", name, rtype],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        if proc.returncode != 0:
            return None
        records = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            # Concatenate multi-chunk quoted TXT strings ("v=spf1 " "include:...")
            if rtype.upper() == "TXT" and line.startswith('"'):
                chunks = re.findall(r'"([^"]*)"', line)
                records.append("".join(chunks) if chunks else line.strip('"'))
            else:
                records.append(line)
        return records
    except Exception:
        return None


def query_dns_doh(name: str, rtype: str):
    url = "https://dns.google/resolve?" + urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=8, context=build_http_ssl_context()) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        answers = payload.get("Answer") or []
        out = []
        for ans in answers:
            if ans.get("type") in (15, 16):  # MX=15, TXT=16
                data = str(ans.get("data", "")).strip()
                if data.startswith('"'):
                    chunks = re.findall(r'"([^"]*)"', data)
                    out.append("".join(chunks) if chunks else data.strip('"'))
                else:
                    out.append(data)
        return out
    except Exception:
        return None


def resolve_records(name: str, rtype: str):
    recs = query_dns_dig(name, rtype)
    if recs is not None:
        return recs, "dig"
    recs = query_dns_doh(name, rtype)
    return (recs if recs is not None else []), "doh"


def check_dns_email_auth(domain: str) -> dict:
    mx_recs, dns_source = resolve_records(domain, "MX")
    txt_recs, _ = resolve_records(domain, "TXT")
    dmarc_recs, _ = resolve_records(f"_dmarc.{domain}", "TXT")

    spf_matches = [r for r in txt_recs if r.lower().startswith("v=spf1")]
    if not spf_matches:
        spf_status = "MISSING"
        spf_raw = None
    else:
        spf_raw = spf_matches[0]
        low = spf_raw.lower()
        if "-all" in low:
            spf_status = "-all"
        elif "~all" in low:
            spf_status = "~all"
        elif "?all" in low:
            spf_status = "?all"
        elif "+all" in low:
            spf_status = "+all"
        else:
            spf_status = "SET"

    dmarc_matches = [r for r in dmarc_recs if r.lower().startswith("v=dmarc1")]
    if not dmarc_matches:
        dmarc_status = "MISSING"
        dmarc_raw = None
    else:
        dmarc_raw = dmarc_matches[0]
        m = re.search(r"\bp\s*=\s*([a-zA-Z]+)", dmarc_raw, re.IGNORECASE)
        dmarc_status = f"p={m.group(1).lower()}" if m else "SET"

    return {
        "dns_resolver": dns_source,
        "mx_count": len(mx_recs),
        "spf": spf_status,
        "spf_record": spf_raw,
        "dmarc": dmarc_status,
        "dmarc_record": dmarc_raw,
    }


def check_tls_expiry(domain: str, timeout: float = 8.0) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                not_after_raw = cert.get("notAfter", "")
                exp_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                now_utc = datetime.now(timezone.utc)
                days_left = (exp_dt.date() - now_utc.date()).days
                issuer = dict(x[0] for x in cert.get("issuer", []) if x)
                return {
                    "tls_valid": True,
                    "tls_not_after": exp_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "tls_days_left": days_left,
                    "tls_issuer": issuer.get("organizationName") or issuer.get("commonName") or "Unknown CA",
                }
    except Exception as exc:
        return {
            "tls_valid": False,
            "tls_not_after": None,
            "tls_days_left": None,
            "tls_error": f"{type(exc).__name__}: {exc}",
        }


def passive_get(url: str, timeout: float = 15.0, max_bytes: int = 600_000) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=build_http_ssl_context()) as resp:
            raw = resp.read(max_bytes)
            elapsed = round(time.monotonic() - t0, 3)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return {
                "ok": True,
                "status": resp.status,
                "final_url": resp.geturl(),
                "elapsed_seconds": elapsed,
                "headers": headers,
                "body": raw.decode("utf-8", errors="replace"),
            }
    except urllib.error.HTTPError as exc:
        elapsed = round(time.monotonic() - t0, 3)
        headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return {
            "ok": False,
            "status": exc.code,
            "final_url": exc.geturl() or url,
            "elapsed_seconds": elapsed,
            "headers": headers,
            "body": "",
        }
    except Exception as exc:
        return {
            "ok": False,
            "status": None,
            "final_url": url,
            "elapsed_seconds": round(time.monotonic() - t0, 3),
            "headers": {},
            "body": "",
            "error": f"{type(exc).__name__}: {exc}",
        }


def parse_robots_blocked_bots(robots_text: str) -> list:
    blocked = []
    current_agents = []
    rules_by_agent = {}
    for raw_ln in robots_text.splitlines():
        ln = raw_ln.split("#", 1)[0].strip()
        if not ln or ":" not in ln:
            continue
        k, v = [p.strip() for p in ln.split(":", 1)]
        kl = k.lower()
        if kl == "user-agent":
            current_agents.append(v.lower())
            rules_by_agent.setdefault(v.lower(), [])
        elif kl in ("disallow", "allow") and current_agents:
            for ag in current_agents:
                rules_by_agent.setdefault(ag, []).append((kl, v))
        else:
            current_agents = []

    # Reset group splitting properly on non-UA lines followed by UA lines
    groups = []
    cur_uas, cur_rules, in_rules = [], [], False
    for raw_ln in robots_text.splitlines():
        ln = raw_ln.split("#", 1)[0].strip()
        if not ln or ":" not in ln:
            continue
        k, v = [p.strip() for p in ln.split(":", 1)]
        kl = k.lower()
        if kl == "user-agent":
            if in_rules and cur_uas:
                groups.append((cur_uas, cur_rules))
                cur_uas, cur_rules = [], []
            in_rules = False
            cur_uas.append(v.lower())
        elif kl in ("disallow", "allow"):
            in_rules = True
            cur_rules.append((kl, v))
    if cur_uas:
        groups.append((cur_uas, cur_rules))

    for bot in AI_BOTS:
        bl = bot.lower()
        matched_rules = None
        for uas, rules in groups:
            if bl in uas:
                matched_rules = rules
                break
        if matched_rules is None:
            for uas, rules in groups:
                if "*" in uas:
                    matched_rules = rules
                    break
        if matched_rules:
            disallows_root = any(kind == "disallow" and val.strip() == "/" for kind, val in matched_rules)
            allows_root = any(kind == "allow" and val.strip() == "/" for kind, val in matched_rules)
            if disallows_root and not allows_root:
                blocked.append(bot)
    return blocked


def compute_score(report: dict) -> tuple:
    """
    Official Synthfy Deterministic 0-100 Passive Exposure Score (floor 10, ceiling 100):
      - DMARC: MISSING (-25), p=none (-15)
      - SPF: MISSING / +all / ?all (-15), ~all (-5)
      - Security headers present (of 6): 0-1 (-20), 2-3 (-10), 4 (-5)
      - TLS: invalid or < 14 days (-20), 14-34 days (-10)
      - /llms.txt not PRESENT: -12
      - No JSON-LD on homepage (jsonld_count == 0): -8
      - X-Powered-By header exposed: -5
    Grades: 85+ A, 75-84 B, 60-74 C, 42-59 D, <42 F.
    """
    score = 100
    deductions = []

    dm = report["dns"]["dmarc"]
    if dm == "MISSING":
        score -= 25
        deductions.append(("DMARC missing", -25))
    elif dm == "p=none":
        score -= 15
        deductions.append(("DMARC monitor-only (p=none)", -15))

    spf = report["dns"]["spf"]
    if spf in ("MISSING", "+all", "?all"):
        score -= 15
        deductions.append((f"SPF {spf}", -15))
    elif spf == "~all":
        score -= 5
        deductions.append(("SPF softfail (~all)", -5))

    hdr_count = len(report["http"]["headers_present"])
    if hdr_count <= 1:
        score -= 20
        deductions.append((f"Security headers ({hdr_count}/6)", -20))
    elif hdr_count <= 3:
        score -= 10
        deductions.append((f"Security headers ({hdr_count}/6)", -10))
    elif hdr_count == 4:
        score -= 5
        deductions.append((f"Security headers ({hdr_count}/6)", -5))

    tls_valid = report["tls"]["tls_valid"]
    tls_days = report["tls"]["tls_days_left"]
    if not tls_valid or tls_days is None or tls_days < 14:
        score -= 20
        deductions.append(("TLS invalid or <14 days remaining", -20))
    elif tls_days < 35:
        score -= 10
        deductions.append((f"TLS expires in {tls_days} days (<35d)", -10))

    if report["geo"]["llms_txt"] != "PRESENT":
        score -= 12
        deductions.append(("/llms.txt missing", -12))

    if report["geo"]["jsonld_count"] == 0:
        score -= 8
        deductions.append(("No JSON-LD structured data on homepage", -8))

    if report["http"]["x_powered_by"]:
        score -= 5
        deductions.append(("X-Powered-By version header exposed", -5))

    final_score = max(10, min(100, score))
    grade = (
        "A" if final_score >= 85 else
        "B" if final_score >= 75 else
        "C" if final_score >= 60 else
        "D" if final_score >= 42 else "F"
    )
    return final_score, grade, deductions


def audit_domain(raw_domain: str) -> dict:
    domain = normalize_domain(raw_domain)
    checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    dns_info = check_dns_email_auth(domain)
    tls_info = check_tls_expiry(domain)

    home = passive_get(f"https://{domain}/")
    parsed_final = urllib.parse.urlsplit(home["final_url"])
    origin = f"{parsed_final.scheme or 'https'}://{parsed_final.netloc or domain}"

    hk = home["headers"]
    present = [key for key, _ in SECURITY_HEADERS if key in hk]
    missing = [label for key, label in SECURITY_HEADERS if key not in hk]

    jsonld_blocks = re.findall(
        r'<script[^>]+type=["\']?application/ld\+json["\']?[^>]*>(.*?)</script>',
        home["body"],
        flags=re.IGNORECASE | re.DOTALL,
    )

    robots_res = passive_get(f"{origin}/robots.txt", timeout=10.0, max_bytes=150_000)
    robots_ct = robots_res["headers"].get("content-type", "").lower()
    robots_present = bool(robots_res["status"] == 200 and "html" not in robots_ct)
    blocked_ai_bots = parse_robots_blocked_bots(robots_res["body"]) if robots_present else []

    llms_res = passive_get(f"{origin}/llms.txt", timeout=10.0, max_bytes=150_000)
    llms_ct = llms_res["headers"].get("content-type", "").lower()
    llms_body = llms_res["body"].strip()
    llms_is_real = bool(
        llms_res["status"] == 200
        and "html" not in llms_ct
        and len(llms_body) > 0
        and not llms_body.lower().startswith("<!doctype")
        and not llms_body.lower().startswith("<html")
    )

    report = {
        "tool": "synthfy-passive-exposure-scorecard",
        "version": VERSION,
        "domain": domain,
        "checked_at_utc": checked_at,
        "methodology": "100% passive: 1 GET /, 1 GET /robots.txt, 1 GET /llms.txt, public DNS (MX/SPF/DMARC), and 1 TLS handshake.",
        "http": {
            "status": home["status"],
            "final_url": home["final_url"],
            "elapsed_seconds": home["elapsed_seconds"],
            "headers_present": present,
            "headers_missing": missing,
            "headers_ratio": f"{len(present)}/6",
            "server": hk.get("server"),
            "x_powered_by": hk.get("x-powered-by"),
        },
        "dns": dns_info,
        "tls": tls_info,
        "geo": {
            "robots_txt": "PRESENT" if robots_present else "MISSING",
            "blocked_ai_crawlers": blocked_ai_bots,
            "llms_txt": "PRESENT" if llms_is_real else "MISSING",
            "jsonld_count": len(jsonld_blocks),
        },
    }
    score, grade, deductions = compute_score(report)
    report["score"] = score
    report["grade"] = grade
    report["score_label"] = f"{score}/100 ({grade})"
    report["deductions"] = [{"reason": r, "points": p} for r, p in deductions]
    return report


def format_markdown(rep: dict) -> str:
    d = rep["domain"]
    tls = rep["tls"]
    tls_str = (
        f"Valid ({tls['tls_days_left']} days remaining · expires `{tls['tls_not_after']}`)"
        if tls["tls_valid"]
        else f"INVALID (`{tls.get('tls_error', 'unreachable')}`)"
    )
    bots_str = (
        "None blocked (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `Google-Extended`, `PerplexityBot` allowed)"
        if not rep["geo"]["blocked_ai_crawlers"]
        else "Blocked: " + ", ".join(f"`{b}`" for b in rep["geo"]["blocked_ai_crawlers"])
    )
    lines = [
        f"# Synthfy Passive Exposure Scorecard — `{d}`",
        "",
        f"- **Score:** **{rep['score_label']}**",
        f"- **Checked (UTC):** `{rep['checked_at_utc']}`",
        f"- **Method:** {rep['methodology']}",
        "",
        "## Summary Posture",
        "",
        "| Check | Result |",
        "| :--- | :--- |",
        f"| **Overall Score** | **{rep['score_label']}** |",
        f"| **Homepage HTTP** | `{rep['http']['status']}` in `{rep['http']['elapsed_seconds']}s` (`{rep['http']['final_url']}`) |",
        f"| **TLS / SSL Certificate** | {tls_str} |",
        f"| **Browser Security Headers** | `{rep['http']['headers_ratio']}`"
        + (f" (missing: {', '.join(rep['http']['headers_missing'])})" if rep["http"]["headers_missing"] else " (all 6 present)") + " |",
        f"| **DMARC (`_dmarc.{d}`)** | `{rep['dns']['dmarc']}` |",
        f"| **SPF (`{d}` TXT)** | `{rep['dns']['spf']}` (MX count: `{rep['dns']['mx_count']}`) |",
        f"| **`/llms.txt` (AI Summary)** | `{rep['geo']['llms_txt']}` |",
        f"| **Homepage JSON-LD Blocks** | `{rep['geo']['jsonld_count']}` |",
        f"| **`/robots.txt` AI Crawlers** | `{rep['geo']['robots_txt']}` — {bots_str} |",
        "",
    ]
    if rep["deductions"]:
        lines.append("## Score Deductions")
        lines.append("")
        for item in rep["deductions"]:
            lines.append(f"- `{item['points']}` pts — {item['reason']}")
        lines.append("")
    else:
        lines.append("## Score Deductions")
        lines.append("")
        lines.append("- `0` deductions — full `100/100 (A)` passive posture.")
        lines.append("")

    lines.extend([
        "---",
        "Generated by **SYNTHFY LLC** · 7011 Harwin Dr, Suite 198-B, Houston, TX 77036 · +1 (281) 971-7002 · https://synthfy.us",
    ])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Synthfy Passive Exposure Scorecard — 100% non-intrusive website, email auth & AI-search (GEO) checker."
    )
    parser.add_argument("domain", help="Domain or URL to check (e.g. synthfy.us)")
    parser.add_argument("--json", action="store_true", help="Emit JSON report instead of Markdown")
    parser.add_argument("-o", "--output", help="Optional file path to save the output report")
    args = parser.parse_args()

    try:
        rep = audit_domain(args.domain)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(2)

    rendered = json.dumps(rep, indent=2) if args.json else format_markdown(rep)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
    print(rendered)


if __name__ == "__main__":
    main()
