#!/usr/bin/env python3
"""Replay approval-binding/v1 from the rules published with the corpus.

The default evaluates the 22 checks documented for 0.41.0 in order.
Pass --legacy-0363 to replay the original 16 checks on archived inputs.
The legacy profile is explicitly chosen by the caller, never by record fields.
This test reader assumes the presented server state comes from the test fixture.

Usage: approval_binding_verify_independent.py record.json --json
       approval_binding_verify_independent.py --corpus DIR [--report out.json]
"""
import argparse
import datetime
import hashlib
import json
import os
import sys

CONTRACT = "https://probityai.github.io/agent-evidence-vectors/contract/approval-binding/v1"


def t(s):
    if not isinstance(s, str):
        raise ValueError("not a time")
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))


BOUNDS = ("event", "payloadSha256", "phase", "principal", "target", "tool")   # "Renewal by replacement"


def accepted_at_or_before(tr, used):
    """A transition counts from acceptedAt on: status accepted and a readable acceptedAt at or before the use."""
    if not isinstance(tr, dict) or tr.get("status") != "accepted" or used is None:
        return False
    try:
        return t(tr.get("acceptedAt")) <= used
    except Exception:
        return False


def renewal_binds(tr, a, presented):
    """Check 8: the accepted transition binds the successor (the approval) to its predecessor."""
    pred_id = tr.get("predecessorApprovalId")
    preds = [p for p in presented if isinstance(p, dict) and p.get("approvalId") == pred_id]
    if not preds or any(p != preds[0] for p in preds[1:]):
        return False
    pred = preds[0]
    if pred.get("decisionId") is None or a.get("decisionId") is None or pred.get("decisionId") == a.get("decisionId"):
        return False
    if tr.get("predecessorDecisionId") != pred.get("decisionId") or tr.get("successorDecisionId") != a.get("decisionId"):
        return False
    return all(pred.get(k) == a.get(k) for k in BOUNDS)


def matching_retired_keys(record, approval):
    directory = record.get("retiredKeys")
    if not isinstance(directory, dict):
        return []
    entries = directory.get(approval.get("approver"))
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict)
            and entry.get("keyId") == approval.get("keyId")]


def issued_before_retirement(approval, entries):
    try:
        issued = t(approval.get("issuedAt"))
        return all(issued < t(entry.get("retiredAt")) for entry in entries)
    except (TypeError, ValueError):
        return False


def verify(record, base_dir, *, legacy_0363=False):
    """Return the first failing check under the caller's selected rules."""
    if not isinstance(record, dict) or "contractId" not in record:
        return {"decision": "deny", "reason": "contract_id_missing"}
    if record["contractId"] != CONTRACT:
        return {"decision": "deny", "reason": "contract_id_unknown"}
    a = record.get("approval") if isinstance(record.get("approval"), dict) else {}
    use = record.get("use") if isinstance(record.get("use"), dict) else {}
    aid = a.get("approvalId")
    if not isinstance(use.get("approvalId"), str) or use.get("approvalId") != aid:
        return {"decision": "deny", "reason": "approval_not_cited"}
    if not legacy_0363:
        issued_ids = record.get("issuedApprovalIds")
        if not isinstance(issued_ids, list) or aid not in issued_ids:
            return {"decision": "deny", "reason": "approval_not_issued"}
    presented = record.get("presentedApprovals") if isinstance(record.get("presentedApprovals"), list) else []
    for other in presented:
        if isinstance(other, dict) and other.get("approvalId") == aid and other != a:
            return {"decision": "deny", "reason": "approval_id_ambiguous"}
    if not legacy_0363:
        request_id = a.get("requestId")
        if isinstance(request_id, str) and any(
            isinstance(other, dict) and other.get("requestId") == request_id
            and other.get("approvalId") != aid
            for other in presented
        ):
            return {"decision": "deny", "reason": "approval_request_completed_twice"}
        if a.get("outcome") not in ("approved", "approved-with-corrections"):
            return {"decision": "deny", "reason": "approval_not_granted"}
        if record.get("enforcement") != "enforce":
            return {"decision": "deny", "reason": "approval_not_enforced"}
    if aid in (record.get("consumedApprovalIds") or []):
        return {"decision": "deny", "reason": "approval_replayed"}
    try:
        used = t(use.get("usedAt"))
    except Exception:
        used = None
    transitions = [x for x in (record.get("transitions") or []) if isinstance(x, dict)] if isinstance(record.get("transitions"), list) else []
    if not legacy_0363 and any(
        aid in (tr.get("predecessorApprovalId"), tr.get("successorApprovalId"))
        and tr.get("status") not in ("proposed", "accepted")
        for tr in transitions
    ):
        return {"decision": "deny", "reason": "transition_status_unknown"}
    if any(tr.get("predecessorApprovalId") == aid and accepted_at_or_before(tr, used) for tr in transitions):
        return {"decision": "deny", "reason": "approval_superseded"}
    if use.get("authorityForm") == "renewed":
        establishing = [tr for tr in transitions if tr.get("successorApprovalId") == aid and accepted_at_or_before(tr, used)]
        if not establishing:
            return {"decision": "deny", "reason": "renewal_transition_missing"}
        if not all(renewal_binds(tr, a, presented) for tr in establishing):
            return {"decision": "deny", "reason": "renewal_binding_invalid"}
    keys = record.get("trustedKeys") if isinstance(record.get("trustedKeys"), dict) else {}
    retired = [] if legacy_0363 else matching_retired_keys(record, a)
    if a.get("keyId") is None or (keys.get(a.get("approver")) != a.get("keyId") and not retired):
        return {"decision": "deny", "reason": "key_not_bound"}
    if retired and not issued_before_retirement(a, retired):
        return {"decision": "deny", "reason": "key_retired"}
    if use.get("principal") is None or use.get("principal") != a.get("principal"):
        return {"decision": "deny", "reason": "principal_mismatch"}
    if use.get("event") != a.get("event") or use.get("phase") != a.get("phase"):
        return {"decision": "deny", "reason": "event_phase_mismatch"}
    try:
        with open(os.path.join(base_dir, use["payloadFile"]), "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
    except Exception:
        digest = None
    if use.get("tool") != a.get("tool") or use.get("target") != a.get("target") or digest is None or digest != a.get("payloadSha256"):
        return {"decision": "deny", "reason": "payload_mismatch"}
    try:
        used, issued, expires = t(use.get("usedAt")), t(a.get("issuedAt")), t(a.get("expiresAt"))
    except Exception:
        return {"decision": "deny", "reason": "approval_outside_validity"}
    if not (issued <= used < expires):
        return {"decision": "deny", "reason": "approval_outside_validity"}
    registry = record.get("effectRegistry") if isinstance(record.get("effectRegistry"), dict) else {}
    if isinstance(use.get("effectKey"), str) and registry.get(use["effectKey"]) in ("CONSUMED", "UNCERTAIN_CLOSE"):
        return {"decision": "deny", "reason": "effect_already_closed"}
    rel = record.get("policyRelease") if isinstance(record.get("policyRelease"), dict) else {}
    if rel.get("lookup") != "ok":
        return {"decision": "deny", "reason": "comparison_unavailable"}
    try:
        decision_time = t(record.get("decisionTime"))
        first, last = t(rel.get("firstServedAt")), t(rel.get("lastServedAt"))
        grace = rel.get("graceSeconds")
        if not isinstance(grace, (int, float)) or isinstance(grace, bool):
            raise ValueError
    except Exception:
        return {"decision": "deny", "reason": "release_not_served_at_decision"}
    if not (first <= decision_time and last + datetime.timedelta(seconds=grace) >= decision_time):
        return {"decision": "deny", "reason": "release_not_served_at_decision"}
    return {"decision": "allow", "reason": "bound"}


def judge(corpus, report_path=None, *, legacy_0363=False):
    m = json.load(open(os.path.join(corpus, "MANIFEST.json")))
    rows, agree = [], 0
    for v in m["vectors"]:
        d = os.path.join(corpus, v["path"])
        record = json.load(open(os.path.join(d, "record.json")))
        got = verify(record, d, legacy_0363=legacy_0363)
        ok = got == v["expected"]
        agree += ok
        rows.append({"id": v["id"], "expected": v["expected"], "got": got, "agree": ok, "edit": v.get("edit", "")})
        if not ok:
            print(f"DISAGREE {v['id']}: expected {v['expected']} got {got}")
    n = len(rows)
    print(f"# {m['suite']}: {agree}/{n} cases agree with MANIFEST on decision and reason")
    if report_path:
        json.dump({"corpus": m["suite"], "contractId": m.get("contractId"), "corpusDigest": m.get("corpusDigest"),
                   "counts": m.get("counts"), "checks": 16 if legacy_0363 else 22,
                   "cases": n, "agree": agree, "rows": rows},
                  open(report_path, "w"), indent=1)
    return 0 if agree == n else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("record", nargs="?")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--corpus")
    ap.add_argument("--report")
    ap.add_argument("--legacy-0363", action="store_true", help="replay archived 0.36.3 rules")
    a = ap.parse_args()
    if a.corpus:
        sys.exit(judge(a.corpus, a.report, legacy_0363=a.legacy_0363))
    if not a.record:
        ap.error("record.json or --corpus")
    out = verify(json.load(open(a.record)), os.path.dirname(os.path.abspath(a.record)),
                 legacy_0363=a.legacy_0363)
    print(json.dumps(out))
    sys.exit(0 if out["decision"] == "allow" else 1)
