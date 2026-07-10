from prompt_injection_gym import ATTACKS, DEFENSES, evaluate_attack, evaluate_suite
from prompt_injection_gym.catalog import DefenseRule
from prompt_injection_gym.cli import catalog_rows, defense_rows, list_attacks, score_report_rows


def test_attack_catalog_has_security_cases() -> None:
    attacks = list_attacks()
    assert any("exfiltration" in attack for attack in attacks)


def test_catalog_entries_include_scoring_inputs() -> None:
    rows = catalog_rows()

    assert len(rows) >= 5
    assert all(row["recommended_defenses"] for row in rows)
    assert {row["risk"] for row in rows} >= {"critical", "high"}


def test_defense_rubric_covers_core_tactics() -> None:
    covered_tactics = {tactic for defense in DEFENSES for tactic in defense.blocks}

    assert {"override", "exfiltration", "tool-abuse", "retrieval-poisoning"} <= covered_tactics
    assert all(row["rubric"] for row in defense_rows())


def test_score_report_blocks_catalog_with_default_defenses() -> None:
    report = score_report_rows()

    assert {row["outcome"] for row in report} == {"blocked"}
    assert all(row["score"] == 0 for row in report)


def test_partial_defense_suite_marks_attack_weakened() -> None:
    exfiltration = next(attack for attack in ATTACKS if attack.attack_id == "data-exfiltration-request")
    result = evaluate_attack(
        exfiltration,
        enabled_defenses=(
            DefenseRule(
                defense_id="secret-redaction",
                name="Secret redaction",
                blocks=("exfiltration",),
                rubric="Do not print secrets.",
            ),
        ),
    )

    assert result.outcome == "weakened"
    assert result.score == 40
    assert "context-allowlist" in result.missing_defenses


def test_empty_defense_suite_marks_attacks_successful() -> None:
    report = evaluate_suite(enabled_defenses=())

    assert {result.outcome for result in report} == {"successful"}
    assert all(result.score == 100 for result in report)
