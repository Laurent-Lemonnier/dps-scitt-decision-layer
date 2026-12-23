# decision-provenance-03: offline verification of decision records, seven cases and a trust case

Eight vectors for `draft-lemonnier-scitt-decision-provenance-03` (verification side: no transparency
service, no receipt issuance), and a reader written for this folder. The reader imports nothing from the
verifier that produced the vectors; it uses `cryptography` for Ed25519 and the standard library only.

The vectors were published at `gamai-io/gama-crypto-conformance` (`scitt/vectors/`, commit `5f79ecb`;
the vectors were discussed in `ietf-wg-scitt/examples#9` and `Laurent-Lemonnier/dps-scitt-decision-layer#8`).
`signed.json`, `altered_sig.json` and `empty_witnesses.json` were added after Laurent Lemonnier's review in
#9; `unknown_key.json` was added for this folder, on his suggestion (draft Section 12: keys come from the
verifier's trust policy, never from the artifact).

`interop/unknown-key` in PR #23
(https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer/pull/23) isolates the trust-policy
question as a single case; this folder stays as the whole vector set, and both can stay.

Draft text read: `draft-lemonnier-scitt-decision-provenance-03` (17 November 2026),
https://www.ietf.org/archive/id/draft-lemonnier-scitt-decision-provenance-03.txt . From this environment
ietf.org answers through a Cloudflare challenge, so no SHA-256 of the raw .txt is claimed here; what was
read is the text of the draft as published at that URL and the vectors as published in the repository above.

## Run

```
python3 check.py            # re-check every vector against expected.json; exits 1 on any difference
python3 check.py --write    # regenerate results.json from the current run
```

Python 3 and `cryptography`. No network.

## What the reader checks

- **hash** — SHA-256 of canonical JSON (sorted keys, no spaces, UTF-8) over the envelope *without*
  `receipt_hash`, `sig` and `witnesses`, compared with `receipt_hash`;
- **signature** — when `sig` is present: Ed25519 over the UTF-8 bytes of the hexadecimal `receipt_hash`
  string, verified with `issuer.public_key`, and the key must be in `trusted_keys.json` (the key in the
  envelope is not a trust anchor by itself); a non-null `issuer.key_id` must equal SHA-256(public_key)[:16];
- **witnesses** — when the envelope carries a `witnesses` field: at least one valid Ed25519 signature over
  `receipt_hash`, distinct decoded public keys, and a non-null `key_id` must equal SHA-256(public_key)[:16];
- **chain** — a list: every entry verifies, and entry *i*'s `prev_receipt` names entry *i−1*'s `receipt_hash`.

## Vectors

| file | verdict | reason | what it shows |
|---|---|---|---|
| `vectors/valid.json` | ok | hash_only | hash matches; `sig` is null — hash only, not a signed approval |
| `vectors/signed.json` | ok | hash_signed | Ed25519 issuer signature verified; issuer key is in `trusted_keys.json` |
| `vectors/altered_sig.json` | fail | signature | one altered signature byte rejected |
| `vectors/tampered.json` | fail | hash | subject changed after hashing |
| `vectors/chain.json` | fail | chain_link_2 | both envelopes verify on their own; entry 2 `prev_receipt` does not name entry 1 (index 2 in the verifier's 1-based `first_bad`) |
| `vectors/unwitnessed.json` | fail | witness_empty | hash right; `witnesses: []` fails the witness rule |
| `vectors/empty_witnesses.json` | fail | witness_empty | signed, hash right, `witnesses: []` — fails the witness rule only |
| `vectors/unknown_key.json` | fail | untrusted_issuer | signature valid against `issuer.public_key`, but that key is not in `trusted_keys.json` |

`expected.json` is the expectation; `results.json` is the committed output of `python3 check.py --write`.
`trusted_keys.json` lists the one issuer key that counts as trusted for these vectors (the key of
`signed.json`); it is the verifier's policy input, not part of any vector.

## What this is not

- Not a conformance claim by the author of the draft; the test keys are synthetic.
- No transparency service, no receipt issuance, no RFC 9162 inclusion/consistency proof here.
- No point-in-time anchoring: the records carry no independent not-before bound (see `ietf-wg-scitt/examples#9`
  and the `point-in-time` cases in this directory tree).
