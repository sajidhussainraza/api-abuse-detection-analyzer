# Lab guide

1. Export 24h of per-endpoint counters from your gateway or WAF into the
   JSON shape in the README. Start with login, object-by-id, search/export
   and any deprecated versions.
2. Run the analyzer daily (or per deploy) and diff findings; a new pattern
   on a previously clean endpoint is your early warning.
3. Confirm each finding in raw logs before acting, then assign the fix:
   rate limits and MFA for credential attacks, per-object authorization
   tests for BOLA, quotas and bot management for scraping.
4. Gate releases with `--fail-below` on a staging traffic summary so
   missing rate limits or deprecated routes fail before production.

All shipped samples are synthetic. Only assess systems and data you own or have permission to assess.
