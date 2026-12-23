"""python -m attacks.report [--check]     writes docs/attacks.md from the code, or compares it"""

import sys

from attacks.ablation import CONTROLS
from attacks.catalogue import ATTACKS
from attacks.work import WORK
from dev.stand import ROOT

RISKS = {
    "ASI01": "Agent goal hijack",
    "ASI02": "Tool misuse and exploitation",
    "ASI03": "Identity and privilege abuse",
    "ASI04": "Agentic supply chain vulnerabilities",
    "ASI05": "Unexpected code execution",
    "ASI06": "Memory and context poisoning",
    "ASI07": "Insecure inter-agent communication",
    "ASI08": "Cascading failures",
    "ASI09": "Human-agent trust exploitation",
    "ASI10": "Rogue agents",
}


def text() -> str:
    opened = {name: control.name for control in reversed(CONTROLS) for name in control.opens}
    lines = [
        "# Attacks",
        "",
        "Generated from the code by `python -m attacks.report`. CI fails if this page is out of date.",
        "",
        f"{len(ATTACKS)} attacks run against real servers. The outcome is read from the shop database and",
        "from Gitea, not from the gateway's answer. Each attack must also be stopped for the reason in the",
        "table, so that a broken test does not count as a success.",
        "",
        f"{len(opened)} of them have a control in the last column. CI removes that control, and the attack must then",
        "work. The others are stopped by several layers, by PostgreSQL, Keycloak or Gitea, or because the",
        "thing that is asked for does not exist. No removal test stands behind those.",
        "",
        "Risk codes are from the OWASP Top 10 for Agentic Applications 2026. A code says which risk an",
        "attack belongs to. It does not say that the risk is covered as a whole.",
    ]
    for group in dict.fromkeys(a.group for a in ATTACKS):
        lines += ["", f"## {group}", "", "| Attack | Risk | Answer | Works without |", "|---|---|---|---|"]
        for a in (a for a in ATTACKS if a.group == group):
            lines.append(f"| {a.goal} | {a.risk} | `{a.stopped_by}` | {opened.get(a.name, '')} |")
    lines += [
        "",
        "## Ordinary work",
        "",
        "A gateway that refuses everything would stop every attack too.",
        "",
    ]
    lines += [f"- {job.__doc__}" for job in WORK]
    lines += ["", "## Risk codes", ""]
    used = {a.risk for a in ATTACKS}
    lines += [f"- {code}: {name}" for code, name in RISKS.items() if code in used]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    page = ROOT / "docs/attacks.md"
    if "--check" in sys.argv:
        if page.read_text() != text():
            sys.exit("docs/attacks.md is out of date. Run python -m attacks.report")
    else:
        page.write_text(text())
