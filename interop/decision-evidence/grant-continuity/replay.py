"""Replay a small, synthetic authorization-continuity model."""

import json
from pathlib import Path
import sys


def evaluate(data: dict) -> dict:
    effect = data["effect"]
    approval = data["approval"]

    def eligible_at(time):
        return sorted(
            mandate["id"]
            for mandate in data["mandates"]
            if mandate["effect"] == effect["id"]
            and mandate["starts_at"] <= time
            and (mandate["revoked_at"] is None or time < mandate["revoked_at"])
        )

    eligible_at_approval = eligible_at(approval["at"])
    eligible_at_effect = eligible_at(effect["at"])
    approved = approval["mandate"]
    if (
        approval["effect"] != effect["id"]
        or approval["at"] > effect["at"]
        or approved not in eligible_at_approval
    ):
        raise ValueError("Approval must refer to an eligible mandate for this effect")

    selection = data["effect_selection"]
    recorded = (
        selection["mandate"]
        if selection is not None and selection["effect"] == effect["id"]
        else None
    )

    policy = data["policy"]
    if policy not in ("strict", "explicit_reselection"):
        raise ValueError(f"Unknown continuity policy: {policy}")

    allowed = []
    if approved in eligible_at_effect:
        allowed.append(approved)
    reselection = data["reselection"]
    if (
        policy == "explicit_reselection"
        and reselection is not None
        and reselection["effect"] == effect["id"]
        and reselection["from"] == approved
        and reselection["to"] in eligible_at_effect
        and approval["at"] < reselection["at"] <= effect["at"]
        and reselection["to"] not in allowed
    ):
        allowed.append(reselection["to"])

    if not allowed:
        continuity = "blocked"
    elif recorded is None:
        continuity = "undetermined"
    elif recorded in allowed:
        continuity = "permitted"
    else:
        continuity = "blocked"

    return {
        "eligible_at_approval": eligible_at_approval,
        "eligible_at_effect": eligible_at_effect,
        "approved_mandate": approved,
        "recorded_effect_mandate": recorded,
        "continuity": continuity,
    }


def main() -> int:
    cases = json.loads(Path(__file__).with_name("cases.json").read_text(encoding="utf-8"))
    failures = 0
    for case in cases:
        actual = evaluate(case["input"])
        if actual == case["expected"]:
            print(f"PASS {case['id']}")
        else:
            failures += 1
            print(f"FAIL {case['id']}", file=sys.stderr)
            print(f"  expected: {json.dumps(case['expected'])}", file=sys.stderr)
            print(f"  actual:   {json.dumps(actual)}", file=sys.stderr)
    print(f"{len(cases) - failures}/{len(cases)} cases passed")
    return int(failures > 0)


if __name__ == "__main__":
    sys.exit(main())
