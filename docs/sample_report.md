# Agentic intrusion hunt report

Inputs: web (2241 records), spn sign-ins (14 records), audit (4 records), process (43 records)

## Linked activity

Same entity showing up in more than one detector. Start with these.

| Entity | Detectors | First seen | Last seen |
|---|---|---|---|
| 203.0.113.66 | artex-default-ua, spn-credential-testing, web-burst | 2026-12-10T09:20:00Z | 2026-12-10T10:06:02Z |

## Findings (chronological)

| Start (UTC) | Severity | Detector | Entity | Summary | ATT&CK |
|---|---|---|---|---|---|
| 2026-12-10T09:20:00Z | high | artex-default-ua | 203.0.113.66 | 14 requests with ARTEX default user-agent | T1595.002 |
| 2026-12-10T09:20:11Z | high | web-burst | 203.0.113.66 | 472 requests over 94s; busiest 60s had 327 distinct paths and 453 client errors | T1595.003, T1190 |
| 2026-12-10T09:26:00Z | high | webshell-command-chain | WEB-01 | 13 distinct commands under w3wp.exe in 138s | T1505.003, T1059 |
| 2026-12-10T09:31:00Z | high | secret-sweep | LNX-APP-02 | 5 kinds of secret files read in 188s | T1552.001, T1552.004 |
| 2026-12-10T09:40:00Z | medium | web-burst | 203.0.113.77 | 423 requests over 42s; busiest 60s had 298 distinct paths and 397 client errors | T1595.003, T1190 |
| 2026-12-10T10:02:00Z | high | spn-credential-testing | 203.0.113.66 | Sign-ins for 6 apps from one IP, 5 bad-secret failures, then success as Invoice-Sync | T1078.004, T1110 |
| 2026-12-10T10:09:12Z | critical | credential-then-role | Invoice-Sync | Invoice-Sync added credentials to Invoice-Sync then assigned Global Administrator to Invoice-Sync 2 min later (self-assignment) | T1098.001, T1098.003 |
| 2026-12-10T10:30:00Z | medium | slow-enumeration | 203.0.113.88 | 170 requests over 17 min (~10/min); 151 distinct paths and 119 client errors in the busiest 15 min | T1595.003, T1190 |

## Notes

- These are behaviors, not proof that ARTEX was used. Red teams and scanners can look the same.
- Add your own scanners with `--allow-ip` or web-burst will flag them.
- The IPs change a lot in these campaigns, so pivot on what was targeted, not just the IP.
