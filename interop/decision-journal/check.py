"""Read the fixed A/B fixtures offline, without importing their generator."""
import base64
import json
import sys
from pathlib import Path

from agent_action_capsule import canonical, parse, verify, producer_envelope
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import cbor2, hashlib, hmac

if not __debug__:
    raise RuntimeError("Enable assertions")
root = Path(__file__).parent
def read(name):
    return json.loads((root / name).read_bytes())

keys = read("keys.json")
digest = canonical.json_digest

def check(rows, approval):
    subject = approval.copy()
    reviewer.verify(bytes.fromhex(subject.pop("signature")), canonical.jcs(subject))
    assert subject["decision"] == "approve" and subject["by"] == plan["approver"]
    references = [
        {"type": "org.example.plan.v1", "digest_alg": "SHA-256",
         "digest": digest(plan), "citation_purpose": "acted_on"},
        {"type": "org.example.approval.v1", "digest_alg": "SHA-256",
         "digest": digest(approval), "citation_purpose": "ran_under"},
    ]
    for row in rows:
        cap = row["capsule"]
        parse.parse_capsule(cap)
        assert verify(cap).ok and canonical.compute_capsule_id(cap) == cap["capsule_id"]
        envelope = producer_envelope.verify_producer_envelope(
            cap["capsule_id"], base64.b64decode(row["envelope"], validate=True))
        assert envelope.ok and envelope.public_key == producer
        assert cap["references"] == references
        assert cap["effect"]["request_digest"] == digest(row["request"])
        assert cap["effect"]["response_digest"] == digest(row["response"])
    if subject["plan_sha256"] != digest(plan):
        return "wrong approval subject"
    seen = set()
    for row in rows:
        aid = row["capsule"]["action_id"]
        if aid not in expected:
            return "unplanned occurrence"
        if aid in seen:
            return "duplicate evidence"
        if row["request"] != expected[aid]["request"]:
            return "request mismatch"
        seen.add(aid)
    return "covered" if seen == expected.keys() else "incomplete evidence"

def sha(data):
    return hashlib.sha256(data).digest()

def verify_signature(key, header, payload, signature):
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys[key]))
    public.verify(signature, cbor2.dumps(["Signature1", header, b"", payload]))

def receipt(name, size, index):
    statement = (root / (name + ".cose")).read_bytes()
    signed = cbor2.loads(statement)
    assert signed.tag == 18
    header, unprotected, payload, signature = signed.value
    assert not unprotected and cbor2.loads(header)[1] == -19
    assert cbor2.loads(header)[15][1] == "example.org"
    verify_signature("issuer", header, payload, signature)
    leaf = sha(b"\x00" + statement)
    proof = cbor2.loads((root / (name + ".receipt")).read_bytes())
    assert proof.tag == 18
    protected, extra, detached, signature = proof.value
    fields = cbor2.loads(protected)
    assert fields[1] == -19 and fields[395] == 1 and detached is None
    assert (fields[-65537], fields[-65538]) == (size, index)
    n, i, path = cbor2.loads(extra[396][-1][0])
    assert (n, i) == (size, index)
    if size == 1:
        assert not path
        tree = leaf
    else:
        assert len(path) == 1 and len(path[0]) == 32
        tree = sha(b"\x01" + path[0] + leaf)
    verify_signature("log", protected, tree, signature)
    return json.loads(payload), leaf, tree, path

def opening(payload, number, detail):
    message = json.dumps([number, detail["journaux"]], sort_keys=True).encode()
    mac = hmac.new(bytes.fromhex(detail["sel"]), message, hashlib.sha256).hexdigest()
    if payload != {"assertion": "pria_journal_v1", "numero": number, "empreinte": mac}:
        return None
    return detail["journaux"]["demo"]

def journal(filename, head):
    lines = (root / filename).read_bytes().splitlines(keepends=True)
    hashes = [sha(b"").hex()]
    for rank, line in enumerate(lines, 1):
        row = json.loads(line)
        chain = row["chaine"]
        assert chain["rang"] == rank and chain["precedent"] == hashes[-1]
        assert row["run"] == plan["run"] and row["plan"] == digest(plan)
        assert row["approval"] == digest(run["approval"]) and row["definition"] == digest(rule)
        assert row["capsule"] == capsules[rank-1]["capsule"]["capsule_id"]
        assert row["action_id"] == capsules[rank-1]["capsule"]["action_id"]
        assert row["step"] == plan["steps"][rank-1]["id"]
        hashes.append(sha(line).hex())
    rank, value = head
    if len(lines) < rank:
        return "missing tail"
    assert hashes[rank] == value
    return "intact" if len(lines) == rank else "end not established"

def check_operation(operation):
    obj = read("operation.json")
    assert operation == {"assertion": "pria_operation_v2", "empreinte": digest(["demo", obj])}
    row = json.loads((root / "short.jsonl").read_bytes())
    assert row["step"] == "A" and row["run"] == obj["run"]
    assert obj["journal_sha256"] == digest(row)

if sys.argv[1:] == ["--limited"]:
    operation, *_ = receipt("operation", 1, 0)
    head, *_ = receipt("head", 3, 2)
    check_operation(operation)
    assert opening(head, 2, read("partial-opening.json")) is None
    print("Operation and row A verified; aggregate head not established")
    sys.exit(0)
if sys.argv[1:]:
    raise SystemExit("usage: python check.py [--limited]")

run = read("run.json")

plan = run["plan"]
reviewer = Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys["reviewer"]))
producer = bytes.fromhex(keys["producer"])
assert digest(run["program"]) == plan["program_sha256"]
assert [step["id"] for step in plan["steps"]] == ["A", "B"]
assert plan["run"] == "r17" and plan["steps"][0]["request"] == plan["steps"][1]["request"]
calls = read("calls.json")
assert len(calls) == len(plan["steps"]) == 2
assert len({call["id"] for call in calls}) == 2
for call, step in zip(calls, plan["steps"]):
    assert call["jsonrpc"] == "2.0" and call["method"] == "tools/call"
    assert call["params"] == step["request"]
expected = {"urn:example:" + plan["run"] + ":" + s["id"]: s for s in plan["steps"]}

capsules = read("capsules.json")
assert check(capsules, run["approval"]) == "covered"
assert check([capsules[0]]*2, run["approval"]) == "duplicate evidence"
assert check(capsules[:1], run["approval"]) == "incomplete evidence"
print("Approval and capsules: A+B covered, A+A duplicate, A alone incomplete")
rule = read("definition.json")
assert rule["verb"] == calls[0]["params"]["name"]
assert all(type(x["params"]["arguments"][rule["argument"]]) is int for x in calls)
assert plan["aud"] == "example.org/" + rule["target"] + "/v1"
operation, first_leaf, _, _ = receipt("operation", 1, 0)
first, second_leaf, second_root, path = receipt("first", 2, 1)
head, _, _, last_path = receipt("head", 3, 2)
assert path == [first_leaf] and last_path == [second_root]
check_operation(operation)
print("Three issuer signatures and three log receipts verified; operation bound to row A")
first_view = opening(first, 1, read("first-opening.json"))
last_view = opening(head, 2, read("opening.json"))
assert first_view and last_view and first_view[0] == 1 and last_view[0] == 2
for file, view, expected_state in [("demo.jsonl", last_view, "intact"),
                                   ("short.jsonl", last_view, "missing tail"),
                                   ("demo.jsonl", first_view, "end not established")]:
    result = journal(file, view)
    assert result == expected_state
    print("Journal:", result)
assert opening(head, 2, read("partial-opening.json")) is None
print("Single-journal opening: aggregate head not established; operation still verified")
assert read("label.json") != read("label-alt.json")
assert digest(run["program"]) == plan["program_sha256"]
assert digest(rule) == run["program"]["definition_sha256"]
assert read("definition-alt.json")["target"] != rule["target"]
assert digest(read("definition-alt.json")) != run["program"]["definition_sha256"]
print("Definition: label-only change preserves binding; same label with changed target fails")
choices = read("choices.json")
reserved = set(run["program"]["reserved"])
assert digest(choices) == run["program"]["model_sha256"]
assert set(choices["initial"]) == reserved
remaining = reserved.copy()
for step in plan["steps"]:
    remaining.difference_update(choices["steps"][step["id"]])
    assert remaining == reserved
assert remaining - set(choices["steps"]["finalize"]) == {"retain"}
print("Recovery model: A then B preserves both choices; alternative loses withdraw")
