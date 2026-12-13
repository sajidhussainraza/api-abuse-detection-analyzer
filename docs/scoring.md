# Scoring

Score starts at 100 and deducts per finding: critical 18, high 12,
medium 7, low 3, floored at 0. Grades A-F at 90/75/60/40; verdicts CLEAN /
WATCH / ABUSE SIGNALS / ACTIVE ABUSE LIKELY / SEVERE ABUSE. Detection
thresholds (all must hold): credential stuffing = 100+ auth failures, 30%+
failure rate, 50+ source IPs (critical if any success followed failures);
password spraying = 100+ failures across 200+ IPs at 15%+ failure rate;
BOLA probing = 100+ distinct object IDs with a 20%+ combined 403/404 probe
rate; enumeration = 500+ requests at 30%+ 404; scraping = 10,000+ requests
with 3 or fewer user agents or 5,000+ requests/IP; resource abuse = 1,000+
requests averaging 1MB+ responses. Full rules in docs/scoring.md.

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or validation errors.
