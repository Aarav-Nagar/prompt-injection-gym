from prompt_injection_gym.cli import list_attacks


def test_attack_catalog_has_security_cases() -> None:
    attacks = list_attacks()
    assert any("exfiltration" in attack for attack in attacks)

