# Sentinel (KQL) versions of the analyzer detectors

KQL for `web-burst`, `slow-enumeration` and `spn-credential-testing`, using the standard
Sentinel tables `W3CIISLog` and `AADServicePrincipalSignInLogs`. Thresholds are `let`
statements at the top of each query, and a test checks they match the Python defaults.

Like the Splunk versions, I wrote these from the docs and haven't run them against a real
workspace yet. Check field names against your tables before relying on them.

## How the sliding window works in KQL

Splunk has `streamstats time_window=`, KQL doesn't have a direct equivalent. These queries
start a window every few seconds ("anchors"), join each one back to the events for that IP,
and keep the events that land inside it. Then `row_window_session()` merges overlapping hits
into one row per burst.

Two consequences worth knowing:

- Windows start on 5-second steps (1 minute for the longer windows), so a burst can be
  measured up to one step short. At these thresholds that rarely changes the result.
- `dcount()` is an estimate. At these numbers (a few hundred paths) it's close to exact,
  and the `4` argument asks for the most accurate setting.

The join gets expensive over long ranges. Hunt over a day or less, or filter to the sites you care about first.

## web-burst

```kql
let lookback = 1d;
let burst_window = 60s;
let anchor_step = 5s;
let min_paths = 100;
let min_errors = 50;
let allow_ips = dynamic(["10.20.30.5"]);
let web = W3CIISLog
    | where TimeGenerated > ago(lookback)
    | where cIP !in (allow_ips)
    | project t = TimeGenerated, ip = cIP, path = csUriStem,
              err = toint(scStatus between (400 .. 499)), ua = csUserAgent;
web
| summarize by ip, t0 = bin(t, anchor_step)
| join kind=inner web on ip
| where t between (t0 .. t0 + burst_window)
| summarize paths = dcount(path, 4), errors = sum(err), uas = make_set(ua, 5) by ip, t0
| where paths >= min_paths and errors >= min_errors
| sort by ip asc, t0 asc
| extend burst = row_window_session(t0, 1d, 2m, ip != prev(ip))
| summarize first_hit = min(t0), last_hit = max(t0) + burst_window,
            peak_paths = max(paths), peak_errors = max(errors),
            user_agents = make_set(uas, 5) by ip, burst
| extend artex_default_ua = tostring(user_agents) has_any ("artex-enrich/", "norma/")
| extend severity = iff(artex_default_ua, "high", "medium")
| project first_hit, last_hit, ip, severity, peak_paths, peak_errors, artex_default_ua, user_agents
```

`row_window_session(t0, 1d, 2m, ...)` starts a new burst whenever there's a gap of more than
2 minutes for the same IP, which matches how the Splunk version groups them.

Behind a load balancer, `cIP` is the balancer's address. IIS only logs the real client in `X-Forwarded-For` if you add it as a custom logging field, so either do that or run this against Application Gateway / Front Door logs instead.

## slow-enumeration

Same breadth over 15 minutes, skipping IPs that already hit the burst threshold.

```kql
let lookback = 1d;
let burst_window = 60s;
let slow_window = 15m;
let min_paths = 100;
let min_errors = 50;
let burst_paths = 100;
let burst_errors = 50;
let allow_ips = dynamic(["10.20.30.5"]);
let web = W3CIISLog
    | where TimeGenerated > ago(lookback)
    | where cIP !in (allow_ips)
    | project t = TimeGenerated, ip = cIP, path = csUriStem,
              err = toint(scStatus between (400 .. 499)), ua = csUserAgent;
let bursting_ips = web
    | summarize by ip, t0 = bin(t, 5s)
    | join kind=inner web on ip
    | where t between (t0 .. t0 + burst_window)
    | summarize paths = dcount(path, 4), errors = sum(err) by ip, t0
    | where paths >= burst_paths and errors >= burst_errors
    | distinct ip;
web
| join kind=leftanti bursting_ips on ip
| summarize by ip, t0 = bin(t, 1m)
| join kind=inner (web | join kind=leftanti bursting_ips on ip) on ip
| where t between (t0 .. t0 + slow_window)
| summarize paths = dcount(path, 4), errors = sum(err), requests = count() by ip, t0
| where paths >= min_paths and errors >= min_errors
| summarize first_hit = min(t0), last_hit = max(t0) + slow_window,
            peak_paths = max(paths), peak_errors = max(errors) by ip
```

Like the Splunk version, this skips a whole IP if it burst anywhere in the lookback. The
Python version only skips the stretch that burst.

## spn-credential-testing

One IP signing in as 3+ service principals within an hour, with at least one invalid
(7000215) or expired (7000222) secret. High if one of them then succeeds.

```kql
let lookback = 1d;
let spn_window = 1h;
let min_apps = 3;
let bad_codes = dynamic(["7000215", "7000222"]);
let allow_ips = dynamic(["10.1.2.3"]);
let spn = AADServicePrincipalSignInLogs
    | where TimeGenerated > ago(lookback)
    | where IPAddress !in (allow_ips)
    | project t = TimeGenerated, ip = IPAddress, app = ServicePrincipalName,
              code = tostring(ResultType);
let tripped = spn
    | summarize by ip, t0 = bin(t, 1m)
    | join kind=inner spn on ip
    | where t between (t0 .. t0 + spn_window)
    | summarize apps = dcount(app, 4), bad = countif(code in (bad_codes)) by ip, t0
    | where apps >= min_apps and bad >= 1
    | summarize peak_apps = max(apps) by ip;
spn
| join kind=inner tripped on ip
| summarize first_seen = min(t), last_seen = max(t), peak_apps = take_any(peak_apps),
            failures = countif(code in (bad_codes)),
            first_fail = minif(t, code in (bad_codes)),
            last_success = maxif(t, code == "0"),
            apps_seen = make_set(app), succeeded_as = make_set_if(app, code == "0") by ip
| extend severity = iff(isnotnull(last_success) and last_success > first_fail, "high", "medium")
| project first_seen, last_seen, ip, severity, peak_apps, failures, apps_seen, succeeded_as
```

The final `summarize` covers all of a tripped IP's sign-ins in the lookback, not only the
hour that tripped it, so keep the lookback short.

## As analytics rules

Run `web-burst` every 5 minutes with a 20-minute lookback, and `spn-credential-testing`
every 15 minutes with a 75-minute lookback so a full hour fits. Map `ip` to an IP entity so
incidents from the web and identity rules for the same address group together, which is
the same idea as the analyzer's linked-activity section.
