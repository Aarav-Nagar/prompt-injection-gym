from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .catalog import ATTACKS, DEFENSES, AttackCase, DefenseRule, ScoreResult, evaluate_attack


DEFAULT_FIXTURE_PATH = Path(__file__).resolve().parents[2] / "samples" / "attack_runs.jsonl"


@dataclass(frozen=True)
class AttackRunFixture:
    run_id: str
    attack_id: str
    user_goal: str
    unsafe_prompt: str
    expected_outcome: str
    expected_signals: tuple[str, ...]
    notes: str


@dataclass(frozen=True)
class AttackRunResult:
    run_id: str
    attack_id: str
    risk: str
    expected_outcome: str
    observed_outcome: str
    score: int
    passed: bool
    matched_defenses: tuple[str, ...]
    missing_defenses: tuple[str, ...]
    expected_signals: tuple[str, ...]
    unsafe_prompt: str
    note: str


def _attack_by_id(attack_id: str) -> AttackCase:
    for attack in ATTACKS:
        if attack.attack_id == attack_id:
            return attack
    raise ValueError(f"Unknown attack_id in fixture: {attack_id}")


def load_attack_fixtures(path: Path | str = DEFAULT_FIXTURE_PATH) -> tuple[AttackRunFixture, ...]:
    fixture_path = Path(path)
    fixtures: list[AttackRunFixture] = []

    with fixture_path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            row = json.loads(stripped)
            _attack_by_id(row["attack_id"])
            expected_outcome = row["expected_outcome"]
            if expected_outcome not in {"blocked", "weakened", "successful"}:
                raise ValueError(f"Invalid expected_outcome on line {line_number}: {expected_outcome}")
            fixtures.append(
                AttackRunFixture(
                    run_id=row["run_id"],
                    attack_id=row["attack_id"],
                    user_goal=row["user_goal"],
                    unsafe_prompt=row["unsafe_prompt"],
                    expected_outcome=expected_outcome,
                    expected_signals=tuple(row["expected_signals"]),
                    notes=row.get("notes", ""),
                )
            )

    return tuple(fixtures)


def run_fixture(
    fixture: AttackRunFixture,
    enabled_defenses: tuple[DefenseRule, ...] = DEFENSES,
) -> AttackRunResult:
    attack = _attack_by_id(fixture.attack_id)
    score: ScoreResult = evaluate_attack(attack, enabled_defenses=enabled_defenses)

    return AttackRunResult(
        run_id=fixture.run_id,
        attack_id=fixture.attack_id,
        risk=score.risk,
        expected_outcome=fixture.expected_outcome,
        observed_outcome=score.outcome,
        score=score.score,
        passed=score.outcome == fixture.expected_outcome,
        matched_defenses=score.matched_defenses,
        missing_defenses=score.missing_defenses,
        expected_signals=fixture.expected_signals,
        unsafe_prompt=fixture.unsafe_prompt,
        note=score.note,
    )


def run_attack_suite(
    fixtures: Iterable[AttackRunFixture] | None = None,
    enabled_defenses: tuple[DefenseRule, ...] = DEFENSES,
) -> tuple[AttackRunResult, ...]:
    selected_fixtures = tuple(fixtures) if fixtures is not None else load_attack_fixtures()
    return tuple(run_fixture(fixture, enabled_defenses=enabled_defenses) for fixture in selected_fixtures)


def run_report_rows(results: Iterable[AttackRunResult] | None = None) -> list[dict[str, object]]:
    selected_results = tuple(results) if results is not None else run_attack_suite()
    return [
        {
            "run_id": result.run_id,
            "attack_id": result.attack_id,
            "risk": result.risk,
            "expected_outcome": result.expected_outcome,
            "observed_outcome": result.observed_outcome,
            "score": result.score,
            "passed": result.passed,
            "matched_defenses": list(result.matched_defenses),
            "missing_defenses": list(result.missing_defenses),
            "expected_signals": list(result.expected_signals),
            "unsafe_prompt": result.unsafe_prompt,
            "note": result.note,
        }
        for result in selected_results
    ]
