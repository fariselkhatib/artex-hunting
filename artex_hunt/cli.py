from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import detectors as d
from .report import to_json, to_markdown


def load_jsonl(path: str | None) -> list[dict]:
    if not path:
        return []
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def run(web, signins, audit, proc, allow_ips=frozenset()) -> list[d.Finding]:
    allow = set(allow_ips)
    findings = (d.default_user_agents(web, allow) + d.web_bursts(web, allow)
                + d.slow_enumeration(web, allow)
                + d.spn_credential_testing(signins, allow) + d.cred_then_role(audit)
                + d.webshell_command_chains(proc) + d.secret_sweeps(proc))
    # Corroboration: a burst from an IP that also used an ARTEX default UA (at any point) is
    # no longer "maybe a scanner".
    artex_ips = {f.entity for f in findings if f.detector == "artex-default-ua"}
    for f in findings:
        if f.detector in ("web-burst", "slow-enumeration") and f.entity in artex_ips and f.severity == "medium":
            f.severity = "high"
            f.evidence["corroborated_by"] = "artex-default-ua"
    return findings


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="artex_hunt",
                                description="Hunt for agentic offensive framework behavior (ARTEX and similar).")
    p.add_argument("--web", help="Web access log, JSON Lines")
    p.add_argument("--spn", help="Entra service principal sign-ins, JSON Lines")
    p.add_argument("--audit", help="Entra audit log, JSON Lines")
    p.add_argument("--proc", help="Process creation events, JSON Lines")
    p.add_argument("--allow-ip", action="append", default=[], help="Authorized scanner IP to ignore (repeatable)")
    p.add_argument("--md", help="Write Markdown report here (default: stdout)")
    p.add_argument("--json", help="Write JSON findings here")
    a = p.parse_args(argv)
    if not any([a.web, a.spn, a.audit, a.proc]):
        p.error("provide at least one of --web, --spn, --audit, --proc")

    web, spn, audit, proc = (load_jsonl(x) for x in (a.web, a.spn, a.audit, a.proc))
    findings = run(web, spn, audit, proc, a.allow_ip)
    md = to_markdown(findings, {"web": len(web), "spn sign-ins": len(spn), "audit": len(audit), "process": len(proc)})
    if a.md:
        Path(a.md).write_text(md, encoding="utf-8")
    elif not a.json:
        sys.stdout.write(md)
    if a.json:
        Path(a.json).write_text(to_json(findings), encoding="utf-8")
    print(f"{len(findings)} findings", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
