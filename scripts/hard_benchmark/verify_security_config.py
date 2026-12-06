"""Verify the frozen package-configuration cases through the full CLI."""

import argparse
import os
import tempfile
from pathlib import Path

from config_cases import check_config_cases, load_config_cases
from run import fixture_results, materialize, scan_report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--baseline", action="store_true", help="verify the original misses")
    args = parser.parse_args()
    cases = load_config_cases()
    with tempfile.TemporaryDirectory(prefix="repyy-config-bench-") as tmp:
        env = {**os.environ, "REPYY_CACHE_DIR": str(Path(tmp) / "empty-intelligence-cache")}
        targets = {}
        for index, (label, case) in enumerate(cases.items()):
            directory = Path(tmp, str(index))
            materialize(directory, {case["path"]: case["body"]})
            targets[label] = directory
        report, _ = scan_report(str(args.binary.resolve()), env, targets.values())
        actual, _, issues = fixture_results(report, targets)
        if issues:
            raise SystemExit("\n".join(message for _, message in issues))
        counts, errors = check_config_cases(cases, actual, args.baseline)
        if errors:
            raise SystemExit("\n".join(errors))
    print("Configuration cases verified", dict(counts))


if __name__ == "__main__":
    main()
