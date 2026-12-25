#!/usr/bin/env python3
"""Independent reader for the decision-record vectors in vectors/ (draft-lemonnier-scitt-decision-provenance-03).

Written from the vector files and the draft text; imports nothing from the gama-decision-os verifier.
Needs only `cryptography` (Ed25519) and the standard library.

    python3 check.py            # re-check every vector against expected.json; exit 1 on a difference
    python3 check.py --write    # write results.json from the current run

What the reader checks, per envelope:
  * hash:       SHA-256 of canonical JSON (sorted keys, no spaces, UTF-8) of the envelope without
                `receipt_hash`, `sig` and `witnesses` equals `receipt_hash` (gamai.receipt/1 rule);
  * signature:  when `sig` is present, Ed25519 over the UTF-8 bytes of the hexadecimal `receipt_hash`
                text, verified with `issuer.public_key` — and the key must also be in trusted_keys.json
                (trust comes from the verifier's policy, never from the artifact: draft Section 12);
  * witnesses:  when the envelope carries a `witnesses` field, at least one valid Ed25519 signature
                over `receipt_hash` by distinct keys (key material, not key_id), and a non-null key_id
                must equal SHA-256(public_key)[:16] (gamai.receipt/1 rule: an empty list fails);
  * chain:      a list: every entry verifies, and entry i's `prev_receipt` names entry i-1's receipt_hash
                (gamai.receipt/1 rule).

Findings are reported per check (`hash`, `signature`, `trusted_key`, `witnesses`, `chain_link`) and kept
separate from `verdict`/`reason`, which is this verifier's policy conclusion (draft Section 6, step 6).
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parent
VECTORS = ROOT / "vectors"
EXCLUDED = ("receipt_hash", "sig", "witnesses")


def canon(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def envelope_hash(env: dict) -> str:
    body = {k: v for k, v in env.items() if k not in EXCLUDED}
    return hashlib.sha256(canon(body).encode("utf-8")).hexdigest()


def _ed25519_ok(pub_b64: str, sig_b64: str, message: bytes) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
        pub.verify(base64.b64decode(sig_b64), message)
        return True
    except Exception:
        return False


def _witnesses_ok(env: dict, witnesses: list) -> bool:
    seen = set()
    for w in witnesses:
        if not isinstance(w, dict):
            return False
        pub = w.get("public_key")
        if not pub or not _ed25519_ok(pub, w.get("sig"), env["receipt_hash"].encode("utf-8")):
            return False
        raw = base64.b64decode(pub)
        if raw in seen:
            return False
        seen.add(raw)
        kid = w.get("key_id")
        if kid not in (None, ""):
            want = hashlib.sha256(raw).hexdigest()[:16]
            if str(kid) != want:
                return False
    return True


def verify_envelope(env: dict, trusted: set, require_schema: bool = True) -> tuple:
    """Return (verdict, reason): verdict is 'ok' or 'fail' (policy conclusion)."""
    if not isinstance(env, dict):
        return "fail", "shape"
    if require_schema and env.get("schema") != "gamai.receipt/1":
        return "fail", "schema"
    if envelope_hash(env) != env.get("receipt_hash"):
        return "fail", "hash"
    sig = env.get("sig")
    if sig:
        iss = env.get("issuer") or {}
        pub = iss.get("public_key")
        if not pub:
            return "fail", "signature_no_key"
        if not _ed25519_ok(pub, sig, env["receipt_hash"].encode("utf-8")):
            return "fail", "signature"
        if trusted is not None and pub not in trusted:
            return "fail", "untrusted_issuer"
        # when key_id is given it must name the key that signed
        kid = iss.get("key_id")
        if kid not in (None, ""):
            want = hashlib.sha256(base64.b64decode(pub)).hexdigest()[:16]
            if str(kid) != want:
                return "fail", "key_id_mismatch"
    if "witnesses" in env:
        witnesses = env.get("witnesses") or []
        if not witnesses:
            return "fail", "witness_empty"
        seen = set()
        for w in witnesses:
            if not isinstance(w, dict):
                return "fail", "witness_shape"
            pub = w.get("public_key")
            if not pub or not _ed25519_ok(pub, w.get("sig"), env["receipt_hash"].encode("utf-8")):
                return "fail", "witness_signature"
            raw = base64.b64decode(pub)
            if raw in seen:
                return "fail", "witness_duplicate_key"
            seen.add(raw)
            kid = w.get("key_id")
            if kid not in (None, ""):
                want = hashlib.sha256(raw).hexdigest()[:16]
                if str(kid) != want:
                    return "fail", "witness_key_id_mismatch"
    return "ok", ("hash_signed" if sig else "hash_only")


def envelope_findings(env: dict, trusted: set) -> dict:
    """One finding per check, independent of the policy verdict."""
    if not isinstance(env, dict):
        return {"hash": "mismatch", "signature": "unsigned", "trusted_key": "n/a",
                "witnesses": "not_present", "chain_link": "n/a"}
    f = {}
    f["hash"] = "match" if envelope_hash(env) == env.get("receipt_hash") else "mismatch"
    sig = env.get("sig")
    iss = env.get("issuer") or {}
    pub = iss.get("public_key")
    if not sig:
        f["signature"] = "unsigned"
        f["trusted_key"] = "n/a"
    else:
        if not pub:
            f["signature"] = "no_key"
        elif env.get("receipt_hash") is None:
            f["signature"] = "invalid"
        else:
            f["signature"] = ("valid" if _ed25519_ok(pub, sig, env["receipt_hash"].encode("utf-8"))
                              else "invalid")
        f["trusted_key"] = "trusted" if (pub and trusted is not None and pub in trusted) else "not_trusted"
    if "witnesses" not in env:
        f["witnesses"] = "not_present"
    else:
        witnesses = env.get("witnesses") or []
        if not witnesses:
            f["witnesses"] = "empty"
        elif env.get("receipt_hash") is None:
            f["witnesses"] = "invalid"
        else:
            f["witnesses"] = "valid" if _witnesses_ok(env, witnesses) else "invalid"
    f["chain_link"] = "n/a"
    return f


def verify_chain(items: list, trusted: set) -> tuple:
    prev = None
    for i, env in enumerate(items, 1):
        verdict, reason = verify_envelope(env, trusted, require_schema=False)
        if verdict != "ok":
            return "fail", "entry%d_%s" % (i, reason)
        if prev is not None and env.get("prev_receipt") != prev:
            return "fail", "chain_link_%d" % i
        prev = env.get("receipt_hash")
    return "ok", "chain"


def chain_findings(items: list, trusted: set) -> dict:
    per = [envelope_findings(e, trusted) for e in items]

    def summarize(key: str) -> str:
        vals = sorted({p[key] for p in per})
        return vals[0] if len(vals) == 1 else ",".join(vals)

    f = {key: summarize(key) for key in ("hash", "signature", "trusted_key", "witnesses")}
    link = "ok"
    for i in range(1, len(items)):
        if items[i].get("prev_receipt") != items[i - 1].get("receipt_hash"):
            link = "mismatch_at_%d" % (i + 1)
            break
    f["chain_link"] = link
    return f


def run():
    trusted_doc = json.loads((ROOT / "trusted_keys.json").read_text(encoding="utf-8"))
    trusted = {k["public_key"] if isinstance(k, dict) else k for k in trusted_doc["keys"]}
    expected = json.loads((ROOT / "expected.json").read_text(encoding="utf-8"))["vectors"]
    results = {}
    for name in sorted(expected):
        data = json.loads((VECTORS / name).read_text(encoding="utf-8"))
        if isinstance(data, list):
            verdict, reason = verify_chain(data, trusted)
            findings = chain_findings(data, trusted)
        else:
            verdict, reason = verify_envelope(data, trusted)
            findings = envelope_findings(data, trusted)
        results[name] = {"verdict": verdict, "reason": reason, "findings": findings}
    return expected, results


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    expected, results = run()
    if "--write" in argv:
        (ROOT / "results.json").write_text(json.dumps({"vectors": results}, indent=1) + "\n", encoding="utf-8")
    bad = []
    for name in sorted(expected):
        want = expected[name]
        got = results[name]
        if want["verdict"] != got["verdict"] or want["reason"] != got["reason"]:
            bad.append("%s: expected %s/%s, got %s/%s" % (name, want["verdict"], want["reason"], got["verdict"], got["reason"]))
        if "findings" in want and want["findings"] != got["findings"]:
            bad.append("%s: findings expected %s, got %s" % (
                name, json.dumps(want["findings"], sort_keys=True), json.dumps(got["findings"], sort_keys=True)))
        print("%-22s %-4s %-22s %-22s %s" % (name, got["verdict"], got["reason"],
                                             ",".join("%s=%s" % (k, got["findings"][k]) for k in ("hash", "signature", "trusted_key", "witnesses", "chain_link")),
                                             "ok" if not bad or not bad[-1].startswith(name + ":") else "DIFFERS"))
    if bad:
        print("\n%d difference(s):" % len(bad))
        for line in bad:
            print("  " + line)
        return 1
    print("\n%d/%d vectors match expected.json" % (len(expected), len(expected)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
