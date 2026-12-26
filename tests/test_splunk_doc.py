"""Keep docs/splunk.md in sync with the Python detectors' thresholds.

If someone changes a default in detectors.py and forgets the SPL (or the other way round),
this fails."""
import inspect
import re
from datetime import timedelta
from pathlib import Path

from artex_hunt import detectors as d

DOC = (Path(__file__).resolve().parent.parent / "docs" / "splunk.md").read_text()


def defaults(fn):
    return {k: v.default for k, v in inspect.signature(fn).parameters.items()
            if v.default is not inspect.Parameter.empty}


def spl_block(heading):
    section = DOC.split(f"## {heading}", 1)[1]
    return re.search(r"```spl\n(.*?)```", section, re.S).group(1)


def window_seconds(text):
    n, unit = re.fullmatch(r"(\d+)([smh])", text).groups()
    return int(n) * {"s": 1, "m": 60, "h": 3600}[unit]


def test_web_burst_thresholds_match():
    spl, df = spl_block("web-burst"), defaults(d.web_bursts)
    assert f"paths_60s>={df['min_paths']}" in spl
    assert f"errors_60s>={df['min_errors']}" in spl
    assert window_seconds(re.search(r"time_window=(\w+)", spl).group(1)) == df["window"].total_seconds()


def test_slow_enumeration_thresholds_match():
    spl, df = spl_block("slow-enumeration"), defaults(d.slow_enumeration)
    assert f"paths_15m>={df['min_paths']}" in spl and f"errors_15m>={df['min_errors']}" in spl
    assert f"paths_60s>={df['burst_paths']}" in spl and f"errors_60s>={df['burst_errors']}" in spl
    windows = [window_seconds(w) for w in re.findall(r"time_window=(\w+)", spl)]
    assert df["window"].total_seconds() in windows


def test_spn_thresholds_match():
    spl, df = spl_block("spn-credential-testing"), defaults(d.spn_credential_testing)
    assert f"apps_1h>={df['min_apps']}" in spl
    assert window_seconds(re.search(r"time_window=(\w+)", spl).group(1)) == df["window"].total_seconds()
    for code in d.BAD_SECRET_CODES:
        assert f'"{code}"' in spl


def test_default_ua_prefixes_match():
    spl = spl_block("web-burst")
    for prefix in d.ARTEX_DEFAULT_UA_PREFIXES:
        assert prefix in spl
