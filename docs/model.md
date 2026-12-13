# Detection model

Each pattern is a conjunction of counters, never a single spike, so normal
growth rarely trips it. Credential stuffing is volume plus failure rate
plus IP spread; spraying is the same attack slowed down and spread wider,
which is why it has its own rule. BOLA probing needs both object-ID breadth
and authorization-error rate, separating attackers enumerating other users'
objects from clients with a buggy integration. Scraping needs volume plus
automation fingerprints (user-agent poverty or extreme per-IP volume).
Findings state their evidence so an analyst can confirm or dismiss them in
the raw logs, and every fix is written to be assignable as a ticket.
Thresholds are documented constants, not a black box: tune them by editing
the rule table and its tests together.
