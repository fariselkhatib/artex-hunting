# artex-hunting

![tests](https://github.com/fariselkhatib/artex-hunting/actions/workflows/tests.yml/badge.svg)

Detections for ARTEX, the open-source AI pentest framework that threat actors started using in August 2026, and for agentic attack tools like it in general.

Quick background if you haven't followed it: ARTEX runs a planner agent that decides what to do next, worker agents that run normal tools (nmap, sqlmap, curl, Impacket), and a reporter. It came out on GitHub in July as a pentest tool. The original repo is gone, but forks are everywhere. Nothing it does is new. It's the same techniques, just fast and parallel, and Microsoft's and the FBI's reporting both say operators change their user-agents and IPs constantly.

So there are two parts here. The Sigma rules catch the obvious stuff. The Python analyzer looks at behavior, which is harder to change than a user-agent.

## Sigma rules

```
web     ARTEX default user-agent (artex-enrich/, norma/)              high
web     UA with "authorized" / "security-scan" in it                  medium
win     IIS/Tomcat spawning cmd/powershell with recon or download     high
linux   php-fpm/apache/nginx/java spawning a shell                    medium
linux   cat/grep/base64 on shadow, .env, cloud creds, SSH keys        medium
win     curl/certutil/PowerShell to webhook.site                      high
entra   SPN sign-in with invalid/expired secret (7000215/7000222)    low
entra   app assigns Global Administrator                              critical
proxy   server talking to LLM APIs or xcai.pro                        low
```

The "authorized" UA rule comes from the FBI noting that operators copy the victim's domain into the UA and add friendly words to look like an approved scan. The single-SPN-failure and LLM API rules are low on purpose, because on their own they're noisy.

Same setup as my [detection-as-code](https://github.com/fariselkhatib/detection-as-code) repo: every rule is tested against true and false positive events and converted to Splunk, plus Defender KQL for the process rules. See [docs/queries.md](docs/queries.md).

## The analyzer

```bash
python -m artex_hunt --web web.jsonl --spn spn_signins.jsonl \
  --audit entra_audit.jsonl --proc process_events.jsonl \
  --allow-ip <your scanner> --md report.md
```

It looks for:

- one IP hitting 100+ different paths with 50+ errors in any 60 seconds (sliding window, so a burst that crosses a minute boundary still counts)
- the same breadth spread over 15 minutes, for operators who throttle the agent to stay under the burst threshold
- one IP signing in as 3+ different apps with bad-secret errors (worse if one then works)
- the same identity adding a credential to an app and then assigning a role within an hour (critical if it's Global Admin or it assigned itself)
- a web server process running 10+ different commands in 5 minutes
- 3+ kinds of secret files read on one host in 10 minutes

The thresholds mostly come from Microsoft's hunting guidance. It also counts near-duplicate requests in a burst (same path twice within 2 seconds), which is what you get when two sub-agents overlap. And if an IP shows up in more than one detector, the report groups it, so the web scan and the app login from the same IP read as one campaign instead of separate alerts.

Field formats are in [docs/schemas.md](docs/schemas.md). Splunk and Sentinel versions of web-burst, slow-enumeration and spn-credential-testing are in [docs/splunk.md](docs/splunk.md) and [docs/sentinel.md](docs/sentinel.md), with tests that keep their thresholds in sync with the Python.

## Test scenario

`tools/make_samples.py` builds a fake day (same output every run): about 2,000 normal events, plus an attack where the enrichment pass uses the default UA, then fuzzing with a disguised UA, a web shell on IIS, a secret sweep on Linux, a switch to a new IP, stolen app secrets tried against 6 apps, the app that worked giving itself Global Admin, and later a throttled scan from a third IP with a normal browser user-agent.

```
09:20  high      artex-default-ua        203.0.113.66  14 requests with default UA
09:20  high      web-burst               203.0.113.66  472 requests in 94s, 327 paths in the busiest minute
09:26  high      webshell-command-chain  WEB-01        13 commands under w3wp.exe in 138s
09:31  high      secret-sweep            LNX-APP-02    5 kinds of secrets in 188s
09:40  medium    web-burst               203.0.113.77  new IP, generic UA, same behavior
10:02  high      spn-credential-testing  203.0.113.66  6 apps, 5 failures, Invoice-Sync worked
10:09  critical  credential-then-role    Invoice-Sync  gave itself Global Admin 2 min later
10:30  medium    slow-enumeration        203.0.113.88  170 requests over 17 min, ~10/min
```

The normal stuff stays quiet: users browsing, an uptime monitor, an app with a stale secret failing every hour, an admin who adds a credential and assigns a role 3 hours later, IIS log rotation, an admin reading one `.env`. My own scanner (`10.20.30.5`) does trip web-burst until it's allowlisted, which is what should happen. There's a test for each of these. The block above is condensed; the full report is in [docs/sample_report.md](docs/sample_report.md).

```bash
pip install -r requirements.txt
python -m pytest -v
```

## Be careful with

A hit means "behaves like an agentic tool," not "this was ARTEX." Red teams and aggressive scanners look the same.

The thresholds are from published guidance, not tuned to any real environment. Slowing the agent down gets past web-burst, and slow-enumeration only covers up to a 15-minute spread, so a patient enough operator still gets under both. The credential-then-role and secret-sweep checks don't depend on speed, so those are the ones I'd trust most.

The test data is built from public reporting, not captured ARTEX traffic.

I left IP addresses out of [iocs/](iocs/) on purpose. They go stale fast. Use the FBI and Microsoft documents directly:

- Microsoft, [What defenders need to know about ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) (Nov 25, 2026)
- FBI, [FLASH-20261113-001](https://www.ic3.gov/csa/2026/261113.pdf) (Nov 13, 2026) and [PSA I-120526-PSA](https://www.ic3.gov/PSA/2026/PSA261205) (Dec 5, 2026)
- Dark Reading, [FBI: Artex Won't Wait for Human-Speed Containment Measures](https://www.darkreading.com/identity-access-management-security/fbi-artex-human-speed-containment-measures)

MIT license.
