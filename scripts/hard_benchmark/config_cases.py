"""Frozen package configuration cases and their finding checks."""

import json
from collections import Counter
from pathlib import Path


FIXTURES = Path(__file__).resolve().parents[2] / "internal/scan/supplychain/testdata/security_config.json"
HIGH = ("high", "critical")


def load_config_cases():
    cases = {}
    for case in json.loads(FIXTURES.read_text()):
        label = f"config:{case['name']}/{case['split']}"
        if label in cases:
            raise ValueError(f"{label}: duplicate configuration case")
        cases[label] = case
    return cases


def check_config_cases(cases, actual, baseline=False):
    counts, errors = Counter(), []
    for label, case in cases.items():
        findings = actual.get(label, [])
        if baseline:
            if any(path == case["path"] for _, _, path, _ in findings):
                errors.append(f"{label}: baseline already reports the configuration")
        elif case["split"] == "control":
            if any(rule == case["rule"] or severity in HIGH for rule, severity, _, _ in findings):
                errors.append(f"{label}: false alarm on benign configuration")
        else:
            locations = [(path, line) for rule, _, path, line in findings if rule == case["rule"]]
            if locations != [(case["path"], case["line"])]:
                errors.append(f"{label}: unexpected {case['rule']} locations {locations}")
        counts[case["split"]] += 1
    return dict(counts), errors
