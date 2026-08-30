# Observability Market Scan (informational only — no RFP issued)

Date: 2024-08-30. Owner: R. Iyer (SRE). Status: filed for reference.

Scope: review whether the current observability stack (Datadog) remains
fit-for-purpose given a 240-host fleet expected to grow ~15% in 2025.

## Vendors reviewed

- Datadog (incumbent): integrated APM/logs/metrics/synthetics; current
  Enterprise tier covers 240 hosts at 128,400/year.
- New Relic: comparable feature set; quoted 142,000/year for equivalent
  user count and host volume.
- Honeycomb: stronger on tracing/exemplars; weaker on synthetics; quoted
  76,000/year for tracing-only deployment.
- Grafana Cloud: open-source-friendly, lower per-host but higher
  integration effort; estimate 95,000/year all-in.

Conclusion: no action recommended this cycle. Re-scan Q3 2025.
