# Splunk versions of the analyzer detectors

SPL for the two detectors you'd most want running in a SIEM instead of as a script:
`web-burst` (plus its slow cousin) and `spn-credential-testing`. Same thresholds as the
Python in `artex_hunt/detectors.py`, and a test keeps the two in sync.

I wrote these against the Splunk docs and haven't run them on a live Splunk instance yet,
so expect to adjust field names. Every query starts with a block of `eval`s that maps your
fields to the names the rest of the query uses. Change that block, not the logic.

## Field mapping

| Name used below | IIS (W3C) | Apache/Nginx (`access_combined`) | Entra SPN sign-ins (Azure Monitor / Graph add-on) |
|---|---|---|---|
| `ip` | `c_ip` | `clientip` | `properties.ipAddress` |
| `path` | `cs_uri_stem` | `uri_path` | n/a |
| `status` | `sc_status` | `status` | n/a |
| `ua` | `cs_User_Agent` | `useragent` | n/a |
| `app` | n/a | n/a | `properties.servicePrincipalName` (or `properties.appId`) |
| `code` | n/a | n/a | `properties.status.errorCode` |

Use the real client IP. Behind a load balancer or CDN that usually means `X-Forwarded-For`, not `c_ip`.

## web-burst

100+ distinct paths and 50+ client errors from one IP in any 60 seconds.

```spl
index=web (sourcetype=iis OR sourcetype=access_combined)
| eval ip=coalesce(c_ip, clientip), path=coalesce(cs_uri_stem, uri_path),
       status=tonumber(coalesce(sc_status, status)), ua=coalesce(cs_User_Agent, useragent)
| search NOT ip IN ("10.20.30.5")
| eval client_err=if(status>=400 AND status<500, 1, 0)
| sort 0 _time
| streamstats time_window=60s dc(path) as paths_60s sum(client_err) as errors_60s by ip
| where paths_60s>=100 AND errors_60s>=50
| streamstats current=f last(_time) as prev_hit by ip
| eval new_burst=if(isnull(prev_hit) OR _time-prev_hit>120, 1, 0)
| streamstats sum(new_burst) as burst_id by ip
| stats min(_time) as first_hit max(_time) as last_hit max(paths_60s) as peak_paths
        max(errors_60s) as peak_errors values(ua) as user_agents by ip burst_id
| eval artex_default_ua=if(match(mvjoin(user_agents, " "), "(artex-enrich/|norma/)"), "yes", "no"),
       severity=if(artex_default_ua="yes", "high", "medium")
| convert ctime(first_hit) ctime(last_hit)
| table first_hit last_hit ip severity peak_paths peak_errors artex_default_ua user_agents
```

How it lines up with the Python version:

- `streamstats time_window=60s` is the sliding window. It needs events in time order, which is why there's a `sort 0 _time` first (the `0` removes the default 10,000-row limit).
- The `burst_id` lines merge hits less than 2 minutes apart into one row, so a long flood is one result instead of hundreds. Bursts from the same IP more than 2 minutes apart stay separate.
- `first_hit` is when the threshold was first crossed, not the first request of the burst. The Python report starts a bit earlier, at the start of the qualifying window.
- Put your own scanners in the `NOT ip IN (...)` line, the same job `--allow-ip` does.

## slow-enumeration

Same breadth over 15 minutes. Change the window and the names, and drop anything that also
qualified as a burst:

```spl
... same first five lines as web-burst ...
| sort 0 _time
| streamstats time_window=60s dc(path) as paths_60s sum(client_err) as errors_60s by ip
| eventstats max(eval(if(paths_60s>=100 AND errors_60s>=50, 1, 0))) as had_burst by ip
| where had_burst=0
| streamstats time_window=15m dc(path) as paths_15m sum(client_err) as errors_15m by ip
| where paths_15m>=100 AND errors_15m>=50
| stats min(_time) as first_hit max(_time) as last_hit max(paths_15m) as peak_paths
        max(errors_15m) as peak_errors count as hits values(ua) as user_agents by ip
```

This version skips an IP entirely if it ever burst in the search window. The Python version
is finer-grained and only skips the stretch that burst. For hunting that difference rarely
matters, since an IP that burst is already in front of you.

## spn-credential-testing

One IP signing in as 3+ service principals within an hour, with at least one invalid
(7000215) or expired (7000222) secret. High severity if one of them then succeeds.

```spl
index=azure sourcetype="azure:monitor:aad" category=ServicePrincipalSignInLogs
| eval ip='properties.ipAddress', app='properties.servicePrincipalName',
       code=tostring('properties.status.errorCode')
| search NOT ip IN ("10.1.2.3")
| eval bad_secret=if(code="7000215" OR code="7000222", 1, 0)
| sort 0 _time
| streamstats time_window=1h dc(app) as apps_1h sum(bad_secret) as bad_1h by ip
| eventstats max(eval(if(apps_1h>=3 AND bad_1h>=1, 1, 0))) as tripped by ip
| where tripped=1
| eval fail_t=if(bad_secret=1, _time, null()), ok_t=if(code="0", _time, null()),
       ok_app=if(code="0", app, null())
| stats min(_time) as first_seen max(_time) as last_seen max(apps_1h) as peak_apps
        sum(bad_secret) as failures min(fail_t) as first_fail max(ok_t) as last_success
        values(app) as apps_seen values(ok_app) as succeeded_as by ip
| eval severity=if(isnotnull(last_success) AND last_success>first_fail, "high", "medium")
| convert ctime(first_seen) ctime(last_seen) ctime(first_fail) ctime(last_success)
| table first_seen last_seen ip severity peak_apps failures apps_seen succeeded_as
```

Notes:

- The `stats` at the end covers every event from a tripped IP in the search range, not only the hour that tripped it. Keep the time picker tight (a day or two) when hunting.
- Error codes come in as numbers in some add-ons and strings in others, hence the `tostring()`.
- If your add-on puts SPN sign-ins in the same sourcetype as user sign-ins, filter on `properties.servicePrincipalId=*` or the category field so user logins don't get mixed in.

## Making them alerts

For a scheduled search, run every 5 minutes over the last 20 minutes (the last 75 minutes for
`spn-credential-testing`, so a full hour of lookback fits). Throttle on `ip` for an hour so
one burst doesn't page you twelve times.
