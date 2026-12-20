"""One step, two attempts, one authenticated response."""
import json
from pathlib import Path


def evaluate(data):
    response = data["response"]
    matches = [a for a in data["attempts"] if a["request"] == response["request"]
               and ("attempt" not in response or a["id"] == response["attempt"])]
    if not matches:
        link = "no matching attempt"
    elif len(matches) > 1:
        link = "ambiguous"
    elif matches[0]["id"] != data["current"]:
        link = "earlier attempt"
    else:
        link = "current attempt"
    return {"link": link, "apply_to_current": link == "current attempt"}


if __name__ == "__main__":
    cases = json.loads(Path(__file__).with_name("cases.json").read_text())
    for case in cases:
        if evaluate(case["input"]) != case["expected"]:
            raise SystemExit(case["id"])
    print(f"{len(cases)}/{len(cases)}")
