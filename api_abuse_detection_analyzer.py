#!/usr/bin/env python3
"""API Abuse Detection Analyzer.

Reads a declared API traffic summary (per-endpoint counters exported from
your gateway/WAF/logs) and detects abuse patterns: credential stuffing,
password spraying, scraping, BOLA/IDOR probing, enumeration and resource
abuse. Every finding maps to the OWASP API Security Top 10 (2023) with a
concrete fix. It never sends traffic to an API.

Dependency-free: Python 3.10+ standard library only. No network code.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path

VERSION = "1.0.0"

ENDPOINT_FIELDS = {"path", "method", "requests", "unique_ips", "auth_failures",
                   "auth_successes", "success_after_failures", "not_found", "forbidden",
                   "distinct_object_ids", "distinct_user_agents", "avg_response_bytes",
                   "rate_limit_hits", "rate_limit_enforced", "business_critical",
                   "deprecated"}
TOP_FIELDS = {"name", "window_hours", "controls", "endpoints"}
CONTROL_FIELDS = {"mfa_enforced", "bot_management", "object_authorization_tests",
                  "centralized_logging", "alerting"}
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
NUMERIC = ("requests", "unique_ips", "auth_failures", "auth_successes",
           "success_after_failures", "not_found", "forbidden", "distinct_object_ids",
           "distinct_user_agents", "avg_response_bytes", "rate_limit_hits")
SEVERITY_DEDUCTION = {"critical": 18, "high": 12, "medium": 7, "low": 3}


class InputError(ValueError):
    pass


def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def validate(data):
    if not isinstance(data, dict):
        raise InputError("top level must be a JSON object")
    unknown = set(data) - TOP_FIELDS
    if unknown:
        raise InputError(f"unknown top-level field(s): {', '.join(sorted(unknown))}")
    if not isinstance(data.get("endpoints"), list) or not data["endpoints"]:
        raise InputError("'endpoints' must be a non-empty list")
    if "window_hours" in data and (not _is_num(data["window_hours"]) or data["window_hours"] <= 0):
        raise InputError("'window_hours' must be a positive number")
    if "name" in data and not isinstance(data["name"], str):
        raise InputError("'name' must be a string")
    controls = data.get("controls", {})
    if not isinstance(controls, dict) or set(controls) - CONTROL_FIELDS:
        raise InputError(f"'controls' must be an object with fields {sorted(CONTROL_FIELDS)}")
    for k, v in controls.items():
        if not isinstance(v, bool):
            raise InputError(f"controls.{k} must be true or false")
    seen = set()
    for i, e in enumerate(data["endpoints"]):
        where = f"endpoints[{i}]"
        if not isinstance(e, dict):
            raise InputError(f"{where} must be an object")
        unknown = set(e) - ENDPOINT_FIELDS
        if unknown:
            raise InputError(f"{where}: unknown field(s): {', '.join(sorted(unknown))}")
        if not isinstance(e.get("path"), str) or not e["path"].startswith("/"):
            raise InputError(f"{where}: 'path' must be a string starting with '/'")
        method = e.get("method", "GET")
        if method not in METHODS:
            raise InputError(f"{where}: 'method' must be one of: {', '.join(sorted(METHODS))}")
        key = (method, e["path"])
        if key in seen:
            raise InputError(f"duplicate endpoint: {method} {e['path']}")
        seen.add(key)
        if not _is_num(e.get("requests")) or e["requests"] < 0:
            raise InputError(f"{where} ({e['path']}): 'requests' must be a non-negative number")
        for f in NUMERIC:
            if f in e and (not _is_num(e[f]) or e[f] < 0):
                raise InputError(f"{where} ({e['path']}): '{f}' must be a non-negative number")
        for f in ("rate_limit_enforced", "business_critical", "deprecated"):
            if f in e and not isinstance(e[f], bool):
                raise InputError(f"{where} ({e['path']}): '{f}' must be true or false")
    return data


def metrics(e):
    req = float(e["requests"])
    def ratio(n):
        return round(float(n) / req, 4) if req else 0.0
    auth_total = float(e.get("auth_failures", 0)) + float(e.get("auth_successes", 0))
    return {
        "requests": req,
        "requests_per_ip": round(req / float(e["unique_ips"]), 1) if e.get("unique_ips") else None,
        "auth_failure_rate": round(float(e.get("auth_failures", 0)) / auth_total, 4) if auth_total else 0.0,
        "not_found_rate": ratio(e.get("not_found", 0)),
        "forbidden_rate": ratio(e.get("forbidden", 0)),
        "probe_rate": ratio(float(e.get("not_found", 0)) + float(e.get("forbidden", 0))),
        "object_ids_per_1000_requests": round(1000 * float(e.get("distinct_object_ids", 0)) / req, 1) if req else 0.0,
    }


def grade(score):
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"


def verdict(score):
    return ("CLEAN" if score >= 90 else "WATCH" if score >= 75
            else "ABUSE SIGNALS" if score >= 60 else "ACTIVE ABUSE LIKELY" if score >= 40 else "SEVERE ABUSE")


def analyze(data):
    validate(data)
    controls = data.get("controls", {})
    findings, rows = [], []

    def add(e, m, pattern, severity, owasp, evidence, fix):
        findings.append({"endpoint": f"{e.get('method', 'GET')} {e['path']}", "pattern": pattern,
                         "severity": severity, "owasp_api_top10_2023": owasp,
                         "evidence": evidence, "fix": fix})

    for e in data["endpoints"]:
        m = metrics(e)
        rows.append({"endpoint": f"{e.get('method', 'GET')} {e['path']}", **m})
        req = m["requests"]
        failures = float(e.get("auth_failures", 0))
        # Credential stuffing: many failures, high failure rate, many source IPs.
        if failures >= 100 and m["auth_failure_rate"] >= 0.30 and float(e.get("unique_ips", 0)) >= 50:
            sev = "critical" if float(e.get("success_after_failures", 0)) > 0 else "high"
            add(e, m, "credential_stuffing", sev, "API2:2023 Broken Authentication",
                f"{int(failures)} auth failures ({m['auth_failure_rate']:.0%} failure rate) from "
                f"{int(e.get('unique_ips', 0))} IPs"
                + (f", with {int(e['success_after_failures'])} success(es) after failures - possible account takeover."
                   if e.get("success_after_failures") else "."),
                "Rate-limit and challenge login attempts per IP/account, screen passwords against breached-password lists, "
                "enforce MFA, and force resets + session revocation for accounts that succeeded after failure bursts.")
        # Password spraying: broad IPs, few attempts each, still many failures.
        elif failures >= 100 and float(e.get("unique_ips", 0)) >= 200 and m["auth_failure_rate"] >= 0.15:
            add(e, m, "password_spraying", "high", "API2:2023 Broken Authentication",
                f"{int(failures)} auth failures spread across {int(e.get('unique_ips', 0))} IPs "
                f"({m['auth_failure_rate']:.0%} failure rate) - low-and-slow pattern that per-IP limits miss.",
                "Add global/velocity limits across IPs, breached-password screening, MFA, and alerting on failure-rate shifts.")
        # BOLA / IDOR probing: many distinct object ids + 403/404 probing.
        if float(e.get("distinct_object_ids", 0)) >= 100 and m["probe_rate"] >= 0.20:
            add(e, m, "bola_probing", "critical" if not controls.get("object_authorization_tests") else "high",
                "API1:2023 Broken Object Level Authorization",
                f"{int(e['distinct_object_ids'])} distinct object IDs touched with a {m['probe_rate']:.0%} "
                f"403/404 probe rate - sequential/random ID enumeration against other users' objects.",
                "Enforce per-object authorization on every request (never trust client-supplied IDs), use unguessable IDs, "
                "add object-access anomaly alerts, and cover BOLA cases in automated tests.")
        # Enumeration: 404-heavy traffic without the object-id signal.
        elif req >= 500 and m["not_found_rate"] >= 0.30:
            add(e, m, "endpoint_enumeration", "medium", "API9:2023 Improper Inventory Management",
                f"{m['not_found_rate']:.0%} of {int(req)} requests returned 404 - route/parameter discovery scanning.",
                "Return uniform errors, rate-limit 404-heavy clients, keep an API inventory so shadow/deprecated routes are removed.")
        # Scraping: high volume, few user agents or extreme per-IP volume, mostly successful.
        ua = e.get("distinct_user_agents")
        if req >= 10000 and ((ua is not None and ua <= 3) or (m["requests_per_ip"] or 0) >= 5000):
            add(e, m, "scraping", "high" if e.get("business_critical") else "medium",
                "API4:2023 Unrestricted Resource Consumption",
                f"{int(req)} requests, {m['requests_per_ip']} requests/IP, "
                f"{ua if ua is not None else 'undeclared'} distinct user agent(s) - bulk harvesting pattern.",
                "Per-client quotas and pagination caps, bot management/fingerprinting, signed or authenticated access for bulk data, "
                "and contractual/technical throttling of harvesters.")
        # Resource abuse: huge responses at volume.
        if req >= 1000 and float(e.get("avg_response_bytes", 0)) >= 1_000_000:
            add(e, m, "resource_abuse", "medium", "API4:2023 Unrestricted Resource Consumption",
                f"Average response {int(e['avg_response_bytes'])} bytes across {int(req)} requests - bandwidth/cost exhaustion risk.",
                "Cap page sizes and export sizes, compress, cache, and put expensive endpoints behind quotas and timeouts.")
        # Missing rate limiting on a busy or sensitive endpoint.
        if e.get("rate_limit_enforced") is False and (req >= 5000 or failures >= 50 or e.get("business_critical")):
            add(e, m, "missing_rate_limiting", "high", "API4:2023 Unrestricted Resource Consumption",
                f"No rate limiting declared on an endpoint with {int(req)} requests in the window"
                + (" (business-critical)." if e.get("business_critical") else "."),
                "Enforce per-IP and per-account rate limits with 429 responses and alerting before abuse scales.")
        elif req >= 10000 and float(e.get("rate_limit_hits", 0)) == 0 and e.get("rate_limit_enforced"):
            add(e, m, "rate_limit_never_trips", "low", "API4:2023 Unrestricted Resource Consumption",
                f"{int(req)} requests and zero rate-limit hits - limits may be set too high to matter.",
                "Review limit thresholds against legitimate p95 client behaviour and test that limits actually trip.")
        # Sensitive business flow hammered.
        if e.get("business_critical") and req >= 5000 and m["probe_rate"] >= 0.10:
            add(e, m, "sensitive_flow_abuse", "high", "API6:2023 Unrestricted Access to Sensitive Business Flows",
                f"Business-critical flow took {int(req)} requests with a {m['probe_rate']:.0%} error/probe rate.",
                "Add flow-specific controls: CAPTCHA/step-up, velocity checks, device fingerprinting and manual-review queues.")
        # Deprecated endpoint still receiving traffic.
        if e.get("deprecated") and req > 0:
            add(e, m, "deprecated_endpoint_traffic", "medium", "API9:2023 Improper Inventory Management",
                f"Deprecated endpoint still received {int(req)} requests - old versions usually miss current auth fixes.",
                "Sunset the version, redirect legitimate clients, and monitor until traffic reaches zero.")
    # Global control gaps (only when abuse signals make them matter).
    if findings and not controls.get("centralized_logging"):
        findings.append({"endpoint": "(global)", "pattern": "no_centralized_logging", "severity": "medium",
                         "owasp_api_top10_2023": "API10:2023 Unsafe Consumption of APIs (logging/monitoring)",
                         "evidence": "Abuse signals present but centralized API logging is not declared.",
                         "fix": "Ship gateway/auth logs centrally with alerting on the patterns in this report."})
    if findings and not controls.get("alerting"):
        findings.append({"endpoint": "(global)", "pattern": "no_alerting", "severity": "medium",
                         "owasp_api_top10_2023": "API10:2023 Unsafe Consumption of APIs (logging/monitoring)",
                         "evidence": "Abuse signals present but alerting is not declared; detection depends on someone looking.",
                         "fix": "Alert on auth-failure rate, probe rate, and per-client volume anomalies with an on-call path."})
    if any(f["pattern"] in ("credential_stuffing", "password_spraying") for f in findings) \
            and not controls.get("mfa_enforced"):
        findings.append({"endpoint": "(global)", "pattern": "mfa_not_enforced", "severity": "high",
                         "owasp_api_top10_2023": "API2:2023 Broken Authentication",
                         "evidence": "Credential attacks detected and MFA is not declared as enforced.",
                         "fix": "Enforce MFA (phishing-resistant where possible) so stuffed passwords alone cannot take accounts."})
    deduction = sum(SEVERITY_DEDUCTION[f["severity"]] for f in findings)
    score = max(0, 100 - deduction)
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (sev_rank[f["severity"]], f["endpoint"], f["pattern"]))
    return {"tool": "api-abuse-detection-analyzer", "version": VERSION,
            "name": data.get("name", "unnamed API"), "window_hours": data.get("window_hours"),
            "score": score, "grade": grade(score), "verdict": verdict(score),
            "endpoints_analyzed": len(rows),
            "total_requests": int(sum(r["requests"] for r in rows)),
            "endpoints": rows, "findings": findings,
            "summary": (f"{len(rows)} endpoint(s), {int(sum(r['requests'] for r in rows))} requests; "
                        f"{len(findings)} finding(s), "
                        f"{sum(1 for f in findings if f['severity'] == 'critical')} critical.")}


def render_text(r):
    lines = [f"API Abuse Detection Analyzer v{r['version']}",
             f"API: {r['name']}  Window: {r['window_hours']} hour(s)" if r["window_hours"] else f"API: {r['name']}",
             f"Abuse-resistance score: {r['score']}/100  Grade: {r['grade']}  Verdict: {r['verdict']}",
             r["summary"], "", "Findings (most severe first):"]
    if not r["findings"]:
        lines.append("  None. No abuse pattern crossed its detection threshold in this window.")
    for f in r["findings"]:
        lines.append(f"  [{f['severity'].upper()}] {f['pattern']} on {f['endpoint']}")
        lines.append(f"      Evidence: {f['evidence']}")
        lines.append(f"      OWASP API Security Top 10 (2023): {f['owasp_api_top10_2023']}")
        lines.append(f"      Fix: {f['fix']}")
    lines += ["", "Declared-summary analysis only: this tool reads counters you export and never sends traffic to an API."]
    return "\n".join(lines) + "\n"


def render_csv(r):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "pattern", "endpoint", "evidence", "owasp_api_top10_2023", "fix"])
    for f in r["findings"]:
        w.writerow([f["severity"], f["pattern"], f["endpoint"], f["evidence"],
                    f["owasp_api_top10_2023"], f["fix"]])
    return buf.getvalue()


def main(argv=None):
    p = argparse.ArgumentParser(description="Detect API abuse patterns in a declared traffic summary (JSON in, no traffic sent).")
    p.add_argument("input", help="Path to the API traffic summary JSON file")
    p.add_argument("--format", choices=("text", "json", "csv"), default="text")
    p.add_argument("--output", help="Write the report to this file instead of stdout")
    p.add_argument("--fail-below", type=float, metavar="SCORE",
                   help="Exit 1 if the abuse-resistance score is below SCORE (CI gate)")
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = p.parse_args(argv)
    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except FileNotFoundError:
        print(f"error: input file not found: {args.input}", file=sys.stderr); return 2
    except json.JSONDecodeError as e:
        print(f"error: invalid JSON in {args.input}: {e}", file=sys.stderr); return 2
    try:
        result = analyze(data)
    except InputError as e:
        print(f"error: {e}", file=sys.stderr); return 2
    out = {"text": render_text, "json": lambda r: json.dumps(r, indent=2) + "\n",
           "csv": render_csv}[args.format](result)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    if args.fail_below is not None and result["score"] < args.fail_below:
        print(f"fail-below: score {result['score']} is below {args.fail_below}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
