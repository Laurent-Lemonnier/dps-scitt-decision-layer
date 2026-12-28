"""One allowance window. The accounting unit is a distinct accepted use."""
import json
from pathlib import Path


def evaluate(data):
    uses = {}
    for entry in data["observations"]:
        if entry["status"] != "accepted":
            continue
        key = entry["occurrence"]
        if key in uses and uses[key] != entry["request"]:
            return {"distinct_accepted": None, "outcome": "conflicting identity"}
        uses[key] = entry["request"]
    if len(uses) > data["limit"]:
        result = "exceeded"
    elif data["complete"]:
        result = "within limit"
    else:
        result = "undetermined"
    return {"distinct_accepted": len(uses), "outcome": result}


if __name__ == "__main__":
    cases = json.loads(Path(__file__).with_name("cases.json").read_text())
    for case in cases:
        if evaluate(case["input"]) != case["expected"]:
            raise SystemExit(case["id"])
    print(f"{len(cases)}/{len(cases)}")
