<p align="center">
  <img src="assets/banner.svg" alt="API Abuse Detection Analyzer banner" width="1280">
</p>

<h1 align="center">API Abuse Detection Analyzer</h1>

<p align="center"><strong>API abuse hides in counters you already have. This dependency-free Python CLI reads a declared per-endpoint traffic summary from your gateway, WAF or logs, detects credential stuffing, password spraying, scraping, BOLA probing, enumeration and resource abuse, and maps every finding to the OWASP API Security Top 10 (2023) with a concrete fix.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Features

- Pattern detection for credential stuffing, password spraying, scraping, BOLA/IDOR probing, enumeration, resource abuse, sensitive-flow abuse and deprecated-endpoint traffic.
- Evidence-first findings: the exact counters and rates that crossed each documented threshold.
- OWASP API Security Top 10 (2023) mapping and a concrete fix per finding.
- Global control-gap findings (MFA, centralized logging, alerting) raised only when abuse signals make them matter.
- Text, JSON and CSV output, a `--fail-below` CI gate, strict input validation.
- Reads counters you export; never sends traffic to an API. Python 3.10+ standard library only.

> Only assess systems and data you own or have permission to assess. This
> tool only reads a JSON file you declare: it has no network code at all.
> All shipped samples are synthetic.

## Quick start

```bash
python3 api_abuse_detection_analyzer.py examples/sample-weak.json
python3 api_abuse_detection_analyzer.py examples/sample-mixed.json --format json
python3 api_abuse_detection_analyzer.py examples/sample-strong.json --format csv --fail-below 60
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or
validation errors. Use `--output report.txt` to write the report to a file
instead of stdout.

## Input format

```json
{
  "name": "retail API (synthetic)",
  "window_hours": 24,
  "controls": {"mfa_enforced": true, "centralized_logging": true, "alerting": true},
  "endpoints": [
    {"path": "/api/login", "method": "POST", "requests": 12000, "unique_ips": 9000,
     "auth_failures": 700, "auth_successes": 10500, "success_after_failures": 0,
     "distinct_user_agents": 1800, "rate_limit_hits": 90, "rate_limit_enforced": true}
  ]
}
```

Export per-endpoint counters for one window (24h is a good default) from your gateway/WAF/log platform. Only `path` and `requests` are required; every extra counter sharpens detection. `success_after_failures` counts accounts that authenticated shortly after a failure burst - the single strongest account-takeover signal here. Unknown fields and invalid values are rejected with a
specific error message. See [docs/model.md](docs/model.md) for the model and
[docs/scoring.md](docs/scoring.md) for exact scoring rules.

## Examples

| Sample | What it shows |
|---|---|
| `examples/sample-strong.json` | A well-run setup; expect a high score and few or no findings. |
| `examples/sample-mixed.json` | A realistic partial setup with the most common gaps. |
| `examples/sample-weak.json` | A neglected setup; expect a low score and a prioritized fix list. |

Each sample ships with generated `-output.txt`, `-output.json` and
`-output.csv` reports so you can see the exact output before running anything.

## Documentation

- [docs/scoring.md](docs/scoring.md) - exact scoring rules and thresholds.
- [docs/model.md](docs/model.md) - the model behind the checks and its assumptions.
- [docs/lab-guide.md](docs/lab-guide.md) - how to use it in a lab or CI pipeline.

## Tests

```bash
python3 tests/run_tests.py
```

## Author

Sajid Hussain Raza - cybersecurity lecturer, AI security engineer and red
teamer, Cyber Legends (Lahore).

## License

MIT - see [LICENSE](LICENSE).
