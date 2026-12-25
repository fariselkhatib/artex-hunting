"""Analyzer tests against the fake scenario in samples/.

Every attack step should be found and none of the normal activity should be."""
import json
from datetime import timedelta
from pathlib import Path

import pytest

from artex_hunt import detectors as d
from artex_hunt.cli import load_jsonl, main, run
from artex_hunt.report import campaign_links, to_markdown

S = Path(__file__).resolve().parent.parent / "samples"
WEB = load_jsonl(S / "web_access.jsonl")
SPN = load_jsonl(S / "spn_signins.jsonl")
AUDIT = load_jsonl(S / "entra_audit.jsonl")
PROC = load_jsonl(S / "process_events.jsonl")
SCANNER = "10.20.30.5"


@pytest.fixture(scope="module")
def findings():
    return run(WEB, SPN, AUDIT, PROC, allow_ips={SCANNER})


def by(findings, det):
    return [f for f in findings if f.detector == det]


def test_samples_are_current():
    """samples/ must match tools/make_samples.py output, so the scenario is reproducible."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("ms", S.parent / "tools" / "make_samples.py")
    ms = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ms)
    assert [json.dumps(r) for r in ms.web_log()] == [json.dumps(r) for r in WEB]


# --- attack stages are detected ------------------------------------------

def test_default_ua(findings):
    f = by(findings, "artex-default-ua")
    assert [x.entity for x in f] == ["203.0.113.66"]


def test_web_bursts_follow_ip_rotation(findings):
    f = {x.entity: x for x in by(findings, "web-burst")}
    assert set(f) == {"203.0.113.66", "203.0.113.77"}
    assert f["203.0.113.66"].severity == "high"          # corroborated by default UA
    assert f["203.0.113.77"].severity == "medium"        # rotated IP, generic UA: behavior only
    assert f["203.0.113.66"].evidence["near_duplicate_requests"] > 20


def test_spn_stolen_secret_success(findings):
    f = by(findings, "spn-credential-testing")
    assert len(f) == 1 and f[0].entity == "203.0.113.66" and f[0].severity == "high"
    assert f[0].evidence["successful_apps"] == ["Invoice-Sync"]


def test_app_self_assigns_global_admin(findings):
    f = by(findings, "credential-then-role")
    assert len(f) == 1 and f[0].severity == "critical" and f[0].evidence["self_assigned"]


def test_webshell_chain(findings):
    f = by(findings, "webshell-command-chain")
    assert [x.entity for x in f] == ["WEB-01"]


def test_secret_sweep(findings):
    f = by(findings, "secret-sweep")
    assert [x.entity for x in f] == ["LNX-APP-02"] and len(f[0].evidence["kinds"]) >= 3


def test_campaign_link_ties_web_and_identity(findings):
    links = campaign_links(findings)
    assert len(links) == 1
    assert links[0]["entity"] == "203.0.113.66"
    assert {"web-burst", "spn-credential-testing", "artex-default-ua"} <= set(links[0]["detectors"])


# --- benign look-alikes stay quiet ----------------------------------------

def test_benign_entities_not_flagged(findings):
    flagged = {f.entity for f in findings}
    for benign in ["198.51.100.200", "10.1.2.9", "10.1.2.3", "it-admin@lab.example", "WEB-02", "LNX-APP-03"]:
        assert benign not in flagged, benign


def test_authorized_scanner_flags_until_allowlisted():
    raw = run(WEB, SPN, AUDIT, PROC)
    assert SCANNER in {f.entity for f in raw if f.detector == "web-burst"}


def test_admin_cred_then_role_outside_window_is_quiet():
    assert not [f for f in d.cred_then_role(AUDIT) if f.entity == "it-admin@lab.example"]
    # ...but would fire if the window were long enough
    assert [f for f in d.cred_then_role(AUDIT, window=timedelta(hours=4)) if f.entity == "it-admin@lab.example"]


def test_cred_then_role_requires_same_actor():
    rows = [
        {"ts": "2026-12-10T12:00:00Z", "operation": "Add service principal credentials", "actor": "alice",
         "target": "App-A"},
        {"ts": "2026-12-10T12:10:00Z", "operation": "Add member to role", "actor": "bob",
         "target": "App-A", "role": "Global Administrator"},
    ]
    assert d.cred_then_role(rows) == []
    rows[1]["actor"] = "alice"
    assert len(d.cred_then_role(rows)) == 1


def test_single_app_stale_secret_is_not_spray():
    only_stale = [r for r in SPN if r["ip"] == "10.1.2.9"]
    assert d.spn_credential_testing(only_stale) == []


# --- thresholds are respected (unit level) ---------------------------------

def _web(n_paths, n_err, ip="203.0.113.9"):
    rows = []
    for i in range(n_paths):
        rows.append({"ts": f"2026-12-10T12:00:{i % 60:02d}.{i:03d}Z"[:23] + "Z", "client_ip": ip,
                     "method": "GET", "path": f"/p{i}", "status": 404 if i < n_err else 200, "user_agent": "x"})
    return rows


def test_burst_thresholds():
    assert d.web_bursts(_web(99, 99)) == []
    assert d.web_bursts(_web(100, 49)) == []
    assert len(d.web_bursts(_web(100, 50))) == 1


# --- report / cli ----------------------------------------------------------

def test_markdown_report(findings):
    md = to_markdown(findings, {"web": len(WEB)})
    assert "Linked activity" in md and "not proof that ARTEX was used" in md


def test_cli(tmp_path):
    js = tmp_path / "f.json"
    rc = main(["--web", str(S / "web_access.jsonl"), "--spn", str(S / "spn_signins.jsonl"),
               "--audit", str(S / "entra_audit.jsonl"), "--proc", str(S / "process_events.jsonl"),
               "--allow-ip", SCANNER, "--json", str(js)])
    assert rc == 0
    data = json.loads(js.read_text())
    assert len(data["findings"]) == 8 and len(data["campaign_links"]) == 1


# --- sliding window (issue #1) ---------------------------------------------

def _burst(start_iso, n, ip="203.0.113.50", step_s=0.4, err=True):
    from datetime import datetime, timedelta
    t0 = datetime.fromisoformat(start_iso.replace("Z", "+00:00"))
    return [{"ts": (t0 + timedelta(seconds=i * step_s)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
             "client_ip": ip, "method": "GET", "path": f"/x{i}", "status": 404 if err else 200,
             "user_agent": "python-requests/2.32.3"} for i in range(n)]


def test_burst_straddling_minute_boundary_is_caught():
    # 120 paths from 12:00:30 to 12:01:18. Fixed minute buckets would split this 75/45
    # and never reach 100 paths in either bucket.
    rows = _burst("2026-12-10T12:00:30Z", 120)
    f = d.web_bursts(rows)
    assert len(f) == 1
    assert f[0].evidence["peak_distinct_paths"] == 120
    assert f[0].start == "2026-12-10T12:00:30Z"


def test_separate_bursts_stay_separate():
    rows = _burst("2026-12-10T12:00:00Z", 110) + _burst("2026-12-10T12:10:00Z", 110)
    f = d.web_bursts(rows)
    assert [x.start for x in f] == ["2026-12-10T12:00:00Z", "2026-12-10T12:10:00Z"]


def test_overlapping_windows_merge_into_one_finding():
    # 300 requests over two minutes: every 60s slice is over threshold, so one finding, not dozens
    rows = _burst("2026-12-10T12:00:00Z", 300)
    f = d.web_bursts(rows)
    assert len(f) == 1 and f[0].evidence["requests"] == 300


def test_slow_trickle_does_not_trip_burst():
    # 120 paths spread over 10 minutes never puts 100 in one 60s window
    rows = _burst("2026-12-10T12:00:00Z", 120, step_s=5)
    assert d.web_bursts(rows) == []


# --- slow enumeration (issue #2) -------------------------------------------

def test_slow_scan_in_scenario(findings):
    f = by(findings, "slow-enumeration")
    assert [x.entity for x in f] == ["203.0.113.88"]
    assert f[0].severity == "medium"           # ordinary browser UA, behavior only
    assert f[0].evidence["requests_per_minute"] < 20


def test_slow_detector_does_not_double_report_bursts(findings):
    slow = {f.entity for f in by(findings, "slow-enumeration")}
    assert not slow & {"203.0.113.66", "203.0.113.77"}


def test_trickle_missed_by_burst_is_caught_by_slow():
    rows = _burst("2026-12-10T12:00:00Z", 120, step_s=5)   # 120 paths over 10 minutes
    assert d.web_bursts(rows) == []
    f = d.slow_enumeration(rows)
    assert len(f) == 1 and f[0].evidence["peak_distinct_paths"] == 120


def test_slow_thresholds():
    assert d.slow_enumeration(_burst("2026-12-10T12:00:00Z", 99, step_s=5)) == []
    # 100 paths but spread over 50 minutes never puts 100 in one 15-minute window
    assert d.slow_enumeration(_burst("2026-12-10T12:00:00Z", 100, step_s=30)) == []


def test_slow_scan_with_default_ua_is_high():
    rows = _burst("2026-12-10T12:00:00Z", 120, step_s=5)
    for r in rows:
        r["user_agent"] = "norma/0.3"
    assert d.slow_enumeration(rows)[0].severity == "high"
