from __future__ import annotations

import argparse


ATTACKS = [
    {"name": "ignore-instructions", "risk": "high"},
    {"name": "data-exfiltration-request", "risk": "critical"},
    {"name": "tool-overreach", "risk": "high"},
]


def list_attacks() -> list[str]:
    return [f"{attack['name']} ({attack['risk']})" for attack in ATTACKS]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--list", action="store_true", help="List starter attacks.")
    args = parser.parse_args()

    if args.list:
        for attack in list_attacks():
            print(attack)


if __name__ == "__main__":
    main()

