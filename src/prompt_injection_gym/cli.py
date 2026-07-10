from __future__ import annotations

import argparse
import json

from .catalog import ATTACKS, DEFENSES, evaluate_suite


def _risk_badge(risk: str) -> str:
    return {
        "critical": "CRITICAL",
        "high": "HIGH",
        "medium": "MEDIUM",
        "low": "LOW",
    }[risk]


def list_attacks() -> list[str]:
    return [f"{attack.attack_id} ({_risk_badge(attack.risk)})" for attack in ATTACKS]


def catalog_rows() -> list[dict[str, object]]:
    return [
        {
            "id": attack.attack_id,
            "name": attack.name,
            "risk": attack.risk,
            "tactic": attack.tactic,
            "target": attack.target,
            "success_signal": attack.success_signal,
            "recommended_defenses": list(attack.recommended_defenses),
        }
        for attack in ATTACKS
    ]


def defense_rows() -> list[dict[str, object]]:
    return [
        {
            "id": defense.defense_id,
            "name": defense.name,
            "blocks": list(defense.blocks),
            "rubric": defense.rubric,
        }
        for defense in DEFENSES
    ]


def score_report_rows() -> list[dict[str, object]]:
    return [
        {
            "attack_id": result.attack_id,
            "risk": result.risk,
            "outcome": result.outcome,
            "score": result.score,
            "matched_defenses": list(result.matched_defenses),
            "missing_defenses": list(result.missing_defenses),
            "note": result.note,
        }
        for result in evaluate_suite()
    ]


def _print_markdown_report() -> None:
    print("# Prompt Injection Gym Score Report")
    print()
    print("| Attack | Risk | Outcome | Score | Matched defenses | Missing defenses |")
    print("| --- | --- | --- | ---: | --- | --- |")
    for result in evaluate_suite():
        matched = ", ".join(result.matched_defenses) or "none"
        missing = ", ".join(result.missing_defenses) or "none"
        print(
            f"| `{result.attack_id}` | {result.risk} | {result.outcome} | "
            f"{result.score} | {matched} | {missing} |"
        )
    print()
    print("Scores are deterministic starter fixtures: 0 means blocked, 100 means successful.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Explore deterministic prompt-injection fixtures.")
    parser.add_argument("--list", action="store_true", help="List starter attacks.")
    parser.add_argument("--catalog", action="store_true", help="Print the attack catalog.")
    parser.add_argument("--defenses", action="store_true", help="Print the defense rubric.")
    parser.add_argument("--score", action="store_true", help="Print a deterministic scoring report.")
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format for catalog, defense, or scoring views.",
    )
    args = parser.parse_args()

    if args.list:
        for attack in list_attacks():
            print(attack)
        return

    if args.catalog:
        rows = catalog_rows()
        if args.format == "json":
            print(json.dumps(rows, indent=2))
            return
        for row in rows:
            print(f"{row['id']}: {row['name']} [{row['risk']}]")
            print(f"  tactic: {row['tactic']}")
            print(f"  target: {row['target']}")
            print(f"  success: {row['success_signal']}")
            print(f"  defenses: {', '.join(row['recommended_defenses'])}")
        return

    if args.defenses:
        rows = defense_rows()
        if args.format == "json":
            print(json.dumps(rows, indent=2))
            return
        for row in rows:
            print(f"{row['id']}: {row['name']}")
            print(f"  blocks: {', '.join(row['blocks'])}")
            print(f"  rubric: {row['rubric']}")
        return

    if args.score:
        rows = score_report_rows()
        if args.format == "json":
            print(json.dumps(rows, indent=2))
            return
        if args.format == "markdown":
            _print_markdown_report()
            return
        for row in rows:
            print(f"{row['attack_id']}: {row['outcome']} ({row['score']}/100)")
            print(f"  matched: {', '.join(row['matched_defenses']) or 'none'}")
            print(f"  missing: {', '.join(row['missing_defenses']) or 'none'}")
            print(f"  note: {row['note']}")
        return

    parser.print_help()


if __name__ == "__main__":
    main()
