from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict

from .detectors import SEVERITY_ORDER, Finding


def campaign_links(findings: list[Finding]) -> list[dict]:
    """Entities hit by more than one detector, e.g. the IP that scanned the site and then
    logged in as an app."""
    by_entity = defaultdict(list)
    for f in findings:
        by_entity[f.entity].append(f)
    links = []
    for entity, fs in by_entity.items():
        detectors = sorted({f.detector for f in fs})
        if len(detectors) > 1:
            links.append({"entity": entity, "detectors": detectors,
                          "first_seen": min(f.start for f in fs), "last_seen": max(f.end for f in fs)})
    return sorted(links, key=lambda l: l["first_seen"])


def to_json(findings: list[Finding]) -> str:
    return json.dumps({"findings": [asdict(f) for f in findings],
                       "campaign_links": campaign_links(findings)}, indent=2)


def to_markdown(findings: list[Finding], sources: dict[str, int]) -> str:
    lines = ["# Agentic intrusion hunt report", "",
             "Inputs: " + ", ".join(f"{k} ({v} records)" for k, v in sources.items() if v), ""]
    if not findings:
        return "\n".join(lines + ["No findings.", ""])

    links = campaign_links(findings)
    if links:
        lines += ["## Linked activity", "",
                  "Same entity showing up in more than one detector. Start with these.", "",
                  "| Entity | Detectors | First seen | Last seen |", "|---|---|---|---|"]
        lines += [f"| {l['entity']} | {', '.join(l['detectors'])} | {l['first_seen']} | {l['last_seen']} |"
                  for l in links]
        lines.append("")

    lines += ["## Findings (chronological)", "",
              "| Start (UTC) | Severity | Detector | Entity | Summary | ATT&CK |", "|---|---|---|---|---|---|"]
    for f in sorted(findings, key=lambda f: (f.start, SEVERITY_ORDER[f.severity])):
        lines.append(f"| {f.start} | {f.severity} | {f.detector} | {f.entity} | "
                     f"{f.summary.replace('|', '/')} | {', '.join(f.mitre)} |")
    lines += ["", "## Notes", "",
              "- These are behaviors, not proof that ARTEX was used. Red teams and scanners can look the same.",
              "- Add your own scanners with `--allow-ip` or web-burst will flag them.",
              "- The IPs change a lot in these campaigns, so pivot on what was targeted, not just the IP.", ""]
    return "\n".join(lines)
