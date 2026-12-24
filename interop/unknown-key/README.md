# Interop case: unknown key

One question: does the verifier take its keys from its own trust policy, or from the artifact under test?

In `signed.json` (gamai-io/gama-crypto-conformance, `scitt/vectors/`, commit 5f79ecb) the public key that verifies the signature travels in the same envelope, so an `ok: true` there shows that the holder of that key signed, not that the key belongs to the issuer a verifier expects. The Security Considerations (Section 12) of draft-lemonnier-scitt-decision-provenance-03 take keys from the verifier's own trust policy, never from the artifact. This case shows the difference.

## Files

- `unknown_key.json`: the input. Subject and hashes are byte-identical to `signed.json`; only the issuer, the signature, the creation time and the resulting `receipt_hash` differ.
- `trusted_keys.json`: the trust policy for the case, listing the one expected issuer key, the key from `signed.json`.
- `expected.json`: the expected results, check by check.

## The vector

The envelope is signed correctly by a fresh Ed25519 key that no trust policy holds. The key is a throwaway test fixture, derived deterministically as the Ed25519 seed SHA-256 of the string `oviainc-unknown-key-vector-2026-12-23`, key_id `b631e897445f5590` (key_id is the first 16 hex characters of the SHA-256 of the raw public key, as in `signed.json`). Its public key travels in the envelope as `issuer.public_key`, exactly as in `signed.json`.

Two readings of the hash and signature rules, stated here so the next reader does not have to guess them:

- The receipt hash covers the envelope without `receipt_hash`, `sig` and `witnesses`, JCS canonical, SHA-256.
- The signature covers the hexadecimal text of `receipt_hash`, not the raw hash bytes. (Checked against `signed.json`: the published signature verifies over the hex text and fails over the raw bytes.)

## Expected results

- Recomputed `receipt_hash`: `a41b5afd94d237a909c59174ef1e8ebc86666961af20dff8611b784ea41589a4`.
- The issuer signature verifies against the key the envelope carries.
- `gama-decision receipt verify unknown_key.json` returns `{"ok": true, "bad": []}` (measured 2026-12-23 with gama-decision-os 3.3.6): envelope-key verification passes, as it should, because the signature is genuinely valid.
- A verifier holding the trust policy in `trusted_keys.json` rejects the envelope as the expected issuer's: the signing key is not in the policy. That rejection, beside the envelope-key pass, is the result the case exists to show.
Contributed by Jason Inc, following the suggestion in issue #8.

Related case: #22 carries an unknown_key.json with another key and the same trusted key, as part of the whole set. This case isolates the unknown-key question on its own.
