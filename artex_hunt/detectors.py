"""Behavioral detectors for agentic offensive frameworks (ARTEX and similar).

User-agents and IPs change constantly, so these look at behavior instead: lots of parallel
requests, retries, and the next step starting right after the last one worked. Thresholds are
from Microsoft's ARTEX hunting guidance where they gave one.

All inputs are lists of dicts with an ISO 8601 "ts" field. See docs/schemas.md.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
ARTEX_DEFAULT_UA_PREFIXES = ("artex-enrich/", "norma/")
WEB_SERVER_PARENTS = ("w3wp.exe", "php-fpm", "php-cgi.exe", "httpd", "apache2", "nginx",
                      "java", "java.exe", "tomcat9.exe", "node")
SECRET_KINDS = {
    "shadow": ("/etc/shadow",),
    "env": (".env",),
    "cloud-creds": (".aws/credentials", ".azure/", "gcloud/credentials", "accesstokens.json"),
    "private-key": ("id_rsa", "id_ed25519", ".pem", ".pfx"),
    "app-config": ("web.config", "appsettings.json", "wp-config.php", "config.php"),
}
CRED_OPS = {"Add service principal credentials",
            "Update application - Certificates and secrets management",
            "Update application \u2013 Certificates and secrets management"}
ROLE_OPS = {"Add member to role", "Add eligible member to role"}
BAD_SECRET_CODES = {"7000215", "7000222"}


@dataclass
class Finding:
    detector: str
    severity: str
    entity: str          # IP, host, or identity the finding is about
    start: str
    end: str
    summary: str
    mitre: list[str]
    evidence: dict = field(default_factory=dict)


def ts(r: dict) -> datetime:
    return datetime.fromisoformat(r["ts"].replace("Z", "+00:00"))


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _allowed(rec: dict, allow_ips: set[str], key: str) -> bool:
    return rec.get(key, "") in allow_ips


# --- 1. Machine-speed web enumeration ----------------------------------------

def _is_client_error(r: dict) -> bool:
    return 400 <= int(r["status"]) < 500


def _sliding_episodes(recs: list[dict], times: list[datetime], window: timedelta,
                      min_paths: int, min_errors: int) -> list[list]:
    """Slide a time window over one client's sorted requests. Return [first, last, peak_paths,
    peak_errors] for each stretch where the window held min_paths distinct paths and
    min_errors client errors. Overlapping qualifying windows merge into one stretch."""
    paths, errors, lo = Counter(), 0, 0
    episodes = []
    for hi, r in enumerate(recs):
        paths[r["path"]] += 1
        errors += _is_client_error(r)
        while times[hi] - times[lo] > window:
            old = recs[lo]
            paths[old["path"]] -= 1
            if not paths[old["path"]]:
                del paths[old["path"]]
            errors -= _is_client_error(old)
            lo += 1
        if len(paths) >= min_paths and errors >= min_errors:
            if episodes and lo <= episodes[-1][1]:
                ep = episodes[-1]
                ep[1], ep[2], ep[3] = hi, max(ep[2], len(paths)), max(ep[3], errors)
            else:
                episodes.append([lo, hi, len(paths), errors])
    return episodes


def web_bursts(web: list[dict], allow_ips: set[str] = frozenset(),
               min_paths: int = 100, min_errors: int = 50,
               window: timedelta = timedelta(seconds=60)) -> list[Finding]:
    """One client IP hitting 100+ distinct paths with 50+ client errors inside any 60 seconds
    (Microsoft's published threshold). Uses a sliding window, so a burst that crosses a minute
    boundary still counts. Overlapping windows that all meet the threshold are merged into one
    finding. Also reports duplicate requests that land within two seconds of each other, which
    is what overlapping sub-agents look like."""
    by_ip = defaultdict(list)
    for r in web:
        if not _allowed(r, allow_ips, "client_ip"):
            by_ip[r["client_ip"]].append(r)

    out = []
    for ip, recs in by_ip.items():
        recs.sort(key=ts)
        times = [ts(r) for r in recs]
        for first, last, peak_paths, peak_errors in _sliding_episodes(
                recs, times, window, min_paths, min_errors):
            burst = recs[first:last + 1]
            last_seen, dupes = {}, 0
            for r in burst:
                key = (r.get("method", "GET"), r["path"])
                if key in last_seen and (ts(r) - last_seen[key]).total_seconds() <= 2:
                    dupes += 1
                last_seen[key] = ts(r)
            uas = Counter(r.get("user_agent", "") for r in burst)
            default_ua = any(ua.startswith(ARTEX_DEFAULT_UA_PREFIXES) for ua in uas)
            span = int((times[last] - times[first]).total_seconds())
            out.append(Finding(
                "web-burst", "high" if default_ua else "medium", ip,
                _iso(times[first]), _iso(times[last]),
                f"{len(burst)} requests over {span}s; busiest 60s had {peak_paths} distinct paths "
                f"and {peak_errors} client errors",
                ["T1595.003", "T1190"],
                {"requests": len(burst), "span_seconds": span, "peak_distinct_paths": peak_paths,
                 "peak_client_errors": peak_errors, "near_duplicate_requests": dupes,
                 "user_agents": dict(uas.most_common(3)), "artex_default_ua": default_ua}))
    out.sort(key=lambda f: f.start)
    return out


def slow_enumeration(web: list[dict], allow_ips: set[str] = frozenset(),
                     min_paths: int = 100, min_errors: int = 50,
                     window: timedelta = timedelta(minutes=15),
                     burst_paths: int = 100, burst_errors: int = 50) -> list[Finding]:
    """The same breadth as a web burst (100+ paths, 50+ client errors) spread over 15 minutes
    instead of one. Catches operators who throttle the agent to stay under burst thresholds.
    Stretches that also hit the 60-second burst threshold are left to web_bursts, so the
    same activity isn't reported twice."""
    by_ip = defaultdict(list)
    for r in web:
        if not _allowed(r, allow_ips, "client_ip"):
            by_ip[r["client_ip"]].append(r)

    out = []
    for ip, recs in by_ip.items():
        recs.sort(key=ts)
        times = [ts(r) for r in recs]
        for first, last, peak_paths, peak_errors in _sliding_episodes(
                recs, times, window, min_paths, min_errors):
            stretch = recs[first:last + 1]
            stretch_times = times[first:last + 1]
            if _sliding_episodes(stretch, stretch_times, timedelta(seconds=60),
                                 burst_paths, burst_errors):
                continue  # fast enough to be a burst; web_bursts reports it
            span_min = max((stretch_times[-1] - stretch_times[0]).total_seconds() / 60, 1 / 60)
            uas = Counter(r.get("user_agent", "") for r in stretch)
            default_ua = any(ua.startswith(ARTEX_DEFAULT_UA_PREFIXES) for ua in uas)
            out.append(Finding(
                "slow-enumeration", "high" if default_ua else "medium", ip,
                _iso(stretch_times[0]), _iso(stretch_times[-1]),
                f"{len(stretch)} requests over {span_min:.0f} min "
                f"(~{len(stretch) / span_min:.0f}/min); {peak_paths} distinct paths and "
                f"{peak_errors} client errors in the busiest 15 min",
                ["T1595.003", "T1190"],
                {"requests": len(stretch), "span_minutes": round(span_min, 1),
                 "requests_per_minute": round(len(stretch) / span_min, 1),
                 "peak_distinct_paths": peak_paths, "peak_client_errors": peak_errors,
                 "user_agents": dict(uas.most_common(3)), "artex_default_ua": default_ua}))
    out.sort(key=lambda f: f.start)
    return out


def default_user_agents(web: list[dict], allow_ips: set[str] = frozenset()) -> list[Finding]:
    by_ip = defaultdict(list)
    for r in web:
        if r.get("user_agent", "").startswith(ARTEX_DEFAULT_UA_PREFIXES) and not _allowed(r, allow_ips, "client_ip"):
            by_ip[r["client_ip"]].append(r)
    return [Finding("artex-default-ua", "high", ip, _iso(ts(rs[0])), _iso(ts(rs[-1])),
                    f"{len(rs)} requests with ARTEX default user-agent", ["T1595.002"],
                    {"user_agents": sorted({r["user_agent"] for r in rs}), "paths": len({r['path'] for r in rs})})
            for ip, rs in by_ip.items()]


# --- 2. Stolen app credential testing ----------------------------------------

def spn_credential_testing(signins: list[dict], allow_ips: set[str] = frozenset(),
                           min_apps: int = 3, window: timedelta = timedelta(hours=1)) -> list[Finding]:
    """Service principal sign-ins for 3+ applications from one IP within an hour, with
    invalid/expired secret failures. A success after those failures means a stolen secret worked."""
    by_ip = defaultdict(list)
    for r in signins:
        if not _allowed(r, allow_ips, "ip"):
            by_ip[r["ip"]].append(r)
    out = []
    for ip, recs in by_ip.items():
        recs.sort(key=ts)
        for i, first in enumerate(recs):
            win = [r for r in recs[i:] if ts(r) - ts(first) <= window]
            apps = {r["app_id"] for r in win}
            fails = [r for r in win if str(r["result_code"]) in BAD_SECRET_CODES]
            if len(apps) < min_apps or not fails:
                continue
            first_fail = min(ts(r) for r in fails)
            wins = [r for r in win if str(r["result_code"]) == "0" and ts(r) > first_fail]
            out.append(Finding(
                "spn-credential-testing", "high" if wins else "medium", ip,
                _iso(ts(win[0])), _iso(ts(win[-1])),
                f"Sign-ins for {len(apps)} apps from one IP, {len(fails)} bad-secret failures"
                + (f", then success as {', '.join(sorted({r['app_name'] for r in wins}))}" if wins else ""),
                ["T1078.004", "T1110"],
                {"apps": sorted({r["app_name"] for r in win}), "failures": len(fails),
                 "successful_apps": sorted({r["app_name"] for r in wins})}))
            break
    return out


# --- 3. Credential added, then privileged role, by the same identity --------

def cred_then_role(audit: list[dict], window: timedelta = timedelta(hours=1)) -> list[Finding]:
    recs = sorted(audit, key=ts)
    out = []
    for i, c in enumerate(recs):
        if c["operation"] not in CRED_OPS:
            continue
        for r in recs[i + 1:]:
            if ts(r) - ts(c) > window:
                break
            if r["operation"] in ROLE_OPS and r["actor"] == c["actor"]:
                self_assign = r["target"] == r["actor"]
                ga = r.get("role") == "Global Administrator"
                out.append(Finding(
                    "credential-then-role", "critical" if (ga or self_assign) else "high", c["actor"],
                    _iso(ts(c)), _iso(ts(r)),
                    f"{c['actor']} added credentials to {c['target']} then assigned "
                    f"{r.get('role', 'a role')} to {r['target']} "
                    f"{int((ts(r) - ts(c)).total_seconds() // 60)} min later"
                    + (" (self-assignment)" if self_assign else ""),
                    ["T1098.001", "T1098.003"],
                    {"credential_event": c["operation"], "role": r.get("role"), "self_assigned": self_assign,
                     "actor_type": c.get("actor_type", "")}))
                break
    return out


# --- 4. Web shell command chains and secret sweeps --------------------------

def _is_web_parent(parent: str) -> bool:
    name = parent.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name in WEB_SERVER_PARENTS


def webshell_command_chains(proc: list[dict], min_cmds: int = 10,
                            window: timedelta = timedelta(minutes=5)) -> list[Finding]:
    """Web/app server processes running 10+ distinct commands within 5 minutes."""
    by_host = defaultdict(list)
    for r in proc:
        if _is_web_parent(r["parent"]):
            by_host[r["host"]].append(r)
    out = []
    for host, recs in by_host.items():
        recs.sort(key=ts)
        for i, first in enumerate(recs):
            win = [r for r in recs[i:] if ts(r) - ts(first) <= window]
            cmds = {r["cmdline"] for r in win}
            if len(cmds) >= min_cmds:
                out.append(Finding(
                    "webshell-command-chain", "high", host, _iso(ts(win[0])), _iso(ts(win[-1])),
                    f"{len(cmds)} distinct commands under {win[0]['parent'].replace(chr(92), '/').rsplit('/', 1)[-1]} "
                    f"in {int((ts(win[-1]) - ts(win[0])).total_seconds())}s",
                    ["T1505.003", "T1059"], {"commands": sorted(cmds)[:15]}))
                break
    return out


def secret_sweeps(proc: list[dict], min_kinds: int = 3,
                  window: timedelta = timedelta(minutes=10)) -> list[Finding]:
    """Commands touching 3+ kinds of secret files on one host within 10 minutes."""
    def kinds(cmd: str) -> set[str]:
        c = cmd.lower()
        return {k for k, needles in SECRET_KINDS.items() if any(n in c for n in needles)}

    by_host = defaultdict(list)
    for r in proc:
        if kinds(r["cmdline"]):
            by_host[r["host"]].append(r)
    out = []
    for host, recs in by_host.items():
        recs.sort(key=ts)
        for i, first in enumerate(recs):
            win = [r for r in recs[i:] if ts(r) - ts(first) <= window]
            found = set().union(*(kinds(r["cmdline"]) for r in win))
            if len(found) >= min_kinds:
                out.append(Finding(
                    "secret-sweep", "high", host, _iso(ts(win[0])), _iso(ts(win[-1])),
                    f"{len(found)} kinds of secret files read in {int((ts(win[-1]) - ts(win[0])).total_seconds())}s",
                    ["T1552.001", "T1552.004"],
                    {"kinds": sorted(found), "commands": [r["cmdline"] for r in win][:10]}))
                break
    return out
