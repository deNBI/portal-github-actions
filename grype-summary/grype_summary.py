#!/usr/bin/env python3
"""Triage grype JSON reports and render them as Markdown for the GitHub job summary."""
import argparse
import json
from pathlib import Path

TIER_NAMES = {1: "1 — Emergency", 2: "2 — Urgent", 3: "3 — Scheduled", 4: "4 — Backlog"}
SEVERE = ("Critical", "High")


def _first(value, key):
    if isinstance(value, list):
        value = value[0] if value else {}
    return (value or {}).get(key)


def epss(v) -> float:
    return _first(v.get("epss"), "epss") or 0


def is_kev(v) -> bool:
    return len(v.get("knownExploited") or []) > 0


def _version(c) -> float:
    try:
        return float(c.get("version") or 0)
    except ValueError:
        return 0


def best_vector(m) -> dict:
    """Metrics of the newest CVSS (v4 > v3.1 > v3.0, Primary first); v2 has no PR/UI."""
    entries = list(m["vulnerability"].get("cvss") or [])
    for rel in m.get("relatedVulnerabilities") or []:
        entries += rel.get("cvss") or []
    entries = [c for c in entries if _version(c) >= 3 and c.get("vector")]
    if not entries:
        return {}
    best = max(entries, key=lambda c: (_version(c), c.get("type") == "Primary"))
    return dict(p.split(":", 1) for p in best["vector"].split("/") if ":" in p and not p.startswith("CVSS"))


def is_network_vector(m) -> bool:
    """Remote without auth/interaction, low complexity and high impact (see vulnerability_management.md)."""
    vec = best_vector(m)
    remote = vec.get("AV") == "N" and vec.get("PR") == "N" and vec.get("UI") == "N"
    easy = vec.get("AC") == "L" and vec.get("AT", "N") == "N"
    impact = "H" in (vec.get(k) for k in ("C", "I", "A", "VC", "VI", "VA"))
    return remote and easy and impact


def reason(m) -> str:
    v = m["vulnerability"]
    if is_kev(v):
        return "KEV"
    if epss(v) >= 0.5:
        return "EPSS"
    if is_network_vector(m):
        return "Vector"
    return ""


def tier(m) -> int:
    v = m["vulnerability"]
    if is_kev(v):
        return 1
    if epss(v) >= 0.5 or is_network_vector(m):
        return 2
    if v.get("severity") in SEVERE:
        return 3
    return 4


def num(x: float) -> str:
    return str(int(x)) if x == int(x) else str(x)


def overall(matches: list) -> dict:
    top = min((tier(m) for m in matches), default=4)
    reasons = {reason(m) for m in matches}
    return {
        "tier": TIER_NAMES[top],
        "tier_number": top,
        "reason": next((r for r in ("KEV", "EPSS", "Vector") if r in reasons), ""),
        "has_findings": str(top <= 3).lower(),
        "kev": sum(is_kev(m["vulnerability"]) for m in matches),
        "critical": sum(m["vulnerability"].get("severity") == "Critical" for m in matches),
        "max_risk": num(round(max((m["vulnerability"].get("risk") or 0 for m in matches), default=0), 1)),
        "findings": len(matches),
    }


def render(matches: list, name: str, max_rows: int, max_tier: int) -> str:
    marker = f"<!-- scan-summary: {name} -->"
    if not matches:
        return f"{marker}\n### ✅ Scan Summary for `{name}`\nNo vulnerabilities found.\n"

    ranked = sorted(matches, key=tier)
    top = TIER_NAMES[tier(ranked[0])]
    rows = [m for m in ranked if tier(m) <= max_tier]
    hidden = len(ranked) - len(rows)
    hidden_note = f"_{hidden} findings in tier {max_tier + 1}+ not listed, see the grype JSON report._"

    if not rows:
        return f"{marker}\n### ✅ Scan Summary for `{name}`\n**Overall Triage Tier: {top}**\n\n{hidden_note}\n"

    lines = [
        marker,
        f"### 🚨 Scan Summary for `{name}`",
        f"**Overall Triage Tier: {top}**",
        "",
        "| CVE | Tier | Component | Severity | Risk | EPSS | KEV | Patch | Reason |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for m in rows[:max_rows]:
        v = m["vulnerability"]
        e = epss(v)
        lines.append(
            f"| {v['id']} | {tier(m)} | {m['artifact']['name']} | {v.get('severity', 'Unknown')} "
            f"| {num(round(v.get('risk') or 0, 1))}% | {num(round(e, 2)) if e else '-'} "
            f"| {'✅' if is_kev(v) else '❌'} "
            f"| {'✅' if (v.get('fix') or {}).get('state') == 'fixed' else '❌'} | {reason(m)} |"
        )
    if len(rows) > max_rows:
        lines.append(f"\n_{len(rows) - max_rows} more tier 1-{max_tier} findings, see the grype JSON report._")
    if hidden:
        lines.append(f"\n{hidden_note}")
    return "\n".join(lines) + "\n"


def find_reports(path: Path) -> list:
    return sorted(path.glob("*-grype.json")) if path.is_dir() else [path] if path.is_file() else []


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("reports", type=Path, help="grype JSON file or directory with *-grype.json files")
    parser.add_argument("--name", help="heading for a single report (default: file name)")
    parser.add_argument("--max-rows", type=int, default=500)
    parser.add_argument("--max-tier", type=int, default=2, help="only list findings up to this tier")
    parser.add_argument("--summary", type=Path, help="append to this file instead of stdout, once per report")
    parser.add_argument("--github-output", type=Path, help="write overall tier, reason and counts to this file")
    args = parser.parse_args()

    reports = find_reports(args.reports)
    parts, all_matches = [], []
    if not reports:
        parts.append("_No grype report found (image not rebuilt or scan skipped)._\n")
    for report in reports:
        matches = json.loads(report.read_text()).get("matches") or []
        all_matches += matches
        name = args.name if args.name and len(reports) == 1 else report.name.removesuffix("-grype.json")
        parts.append(render(matches, name, args.max_rows, args.max_tier))

    if args.github_output:
        with args.github_output.open("a") as f:
            f.writelines(f"{k}={v}\n" for k, v in overall(all_matches).items())

    if args.summary:
        existing = args.summary.read_text() if args.summary.exists() else ""
        with args.summary.open("a") as f:
            for part in parts:
                if part.splitlines()[0] not in existing:
                    f.write(part + "\n")
    else:
        print("\n".join(parts))


if __name__ == "__main__":
    main()
