"""Keep docs/sentinel.md in sync with the Python detectors' thresholds."""
import inspect
import re
from pathlib import Path

from artex_hunt import detectors as d

DOC = (Path(__file__).resolve().parent.parent / "docs" / "sentinel.md").read_text()
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def defaults(fn):
    return {k: v.default for k, v in inspect.signature(fn).parameters.items()
            if v.default is not inspect.Parameter.empty}


def lets(heading):
    section = DOC.split(f"## {heading}", 1)[1]
    block = re.search(r"```kql\n(.*?)```", section, re.S).group(1)
    out = {}
    for name, value in re.findall(r"^let (\w+) = ([^;\n]+);", block, re.M):
        m = re.fullmatch(r"(\d+)([smhd])", value.strip())
        out[name] = int(m.group(1)) * UNITS[m.group(2)] if m else value.strip()
    return out


def test_web_burst_lets_match():
    l, df = lets("web-burst"), defaults(d.web_bursts)
    assert int(l["min_paths"]) == df["min_paths"] and int(l["min_errors"]) == df["min_errors"]
    assert l["burst_window"] == df["window"].total_seconds()


def test_slow_enumeration_lets_match():
    l, df = lets("slow-enumeration"), defaults(d.slow_enumeration)
    assert int(l["min_paths"]) == df["min_paths"] and int(l["min_errors"]) == df["min_errors"]
    assert int(l["burst_paths"]) == df["burst_paths"] and int(l["burst_errors"]) == df["burst_errors"]
    assert l["slow_window"] == df["window"].total_seconds()
    assert l["burst_window"] == defaults(d.web_bursts)["window"].total_seconds()


def test_spn_lets_match():
    l, df = lets("spn-credential-testing"), defaults(d.spn_credential_testing)
    assert int(l["min_apps"]) == df["min_apps"]
    assert l["spn_window"] == df["window"].total_seconds()
    assert set(re.findall(r'"(\d+)"', l["bad_codes"])) == d.BAD_SECRET_CODES


def test_default_ua_prefixes_match():
    section = DOC.split("## web-burst", 1)[1]
    for prefix in d.ARTEX_DEFAULT_UA_PREFIXES:
        assert f'"{prefix}"' in section


def test_kql_brackets_balance():
    for block in re.findall(r"```kql\n(.*?)```", DOC, re.S):
        stripped = re.sub(r'"[^"]*"', '""', block)
        for a, b in ["()", "[]"]:
            assert stripped.count(a) == stripped.count(b)
