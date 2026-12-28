"""Replay a synthetic authority comparison over the fields a profile publishes."""

import argparse
import json
from pathlib import Path
import sys


PROFILES = {
    "actions-only": ("actions",),
    "actions-and-max-items": ("actions", "max_items"),
}


def compare_field(field: str, parent: dict, child: dict) -> str:
    """Compare one published field, treating absent or malformed data as unknown."""
    before = parent.get(field)
    after = child.get(field)
    if field == "actions":
        if not all(
            isinstance(value, list) and all(isinstance(item, str) for item in value)
            for value in (before, after)
        ):
            return "unknown"
        before, after = set(before), set(after)
    elif not all(type(value) is int and value >= 0 for value in (before, after)):
        return "unknown"

    if after == before:
        return "equal"
    if after <= before:
        return "narrower"
    return "broader_or_incomparable"


def evaluate(data: dict) -> dict:
    """Report the projected comparison and what it establishes about full authority."""
    published_fields = PROFILES.get(data.get("comparator_profile"), ())
    parent, child = data["parent"], data["child"]
    uncovered_fields = sorted(set(PROFILES["actions-and-max-items"]) - set(published_fields))
    field_results = {
        field: compare_field(field, parent, child) for field in published_fields
    }
    results = field_results.values()

    projection = "unknown"
    if "broader_or_incomparable" in results:
        projection = "broader_or_incomparable"
    elif field_results and "unknown" not in results:
        projection = "narrower" if "narrower" in results else "equal"

    full_attenuation = "unknown"
    if projection == "broader_or_incomparable":
        full_attenuation = "refuted"
    elif not uncovered_fields and projection in ("equal", "narrower"):
        full_attenuation = "established"

    return {
        "published_comparison": projection,
        "field_comparisons": field_results,
        "uncovered_issuer_fields": uncovered_fields,
        "full_attenuation": full_attenuation,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "cases", nargs="?", type=Path, default=Path(__file__).with_name("cases.json")
    )
    args = parser.parse_args()
    cases = json.loads(args.cases.read_text(encoding="utf-8"))
    failures = 0
    for case in cases:
        actual = evaluate(case["input"])
        if actual == case["expected"]:
            print(f"PASS {case['id']}")
        else:
            failures += 1
            print(f"FAIL {case['id']}", file=sys.stderr)
            print(f"  expected {json.dumps(case['expected'], sort_keys=True)}", file=sys.stderr)
            print(f"  actual   {json.dumps(actual, sort_keys=True)}", file=sys.stderr)

    print(f"{len(cases) - failures}/{len(cases)} cases passed")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
