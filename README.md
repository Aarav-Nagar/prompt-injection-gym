# Prompt Injection Gym

Prompt Injection Gym is a local playground for testing prompt-injection attacks and defenses.

The goal is to make AI app security concrete: run attacks, apply defenses, and track regressions.

## Planned Features

- Attack catalog with expected risk labels.
- Defense strategies for delimiters, allowlists, and tool gating.
- Scoring report for blocked, weakened, and successful attacks.
- Regression tests for prompt safety rules.

## Quick Start

```powershell
python -m prompt_injection_gym --list
```

