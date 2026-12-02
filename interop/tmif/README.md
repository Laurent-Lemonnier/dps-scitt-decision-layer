# Signed successors and Merkle replay inputs for SCITT-TMIF

Laurent Lemonnier (iSoluce), 2 December 2026. Worked examples accompanying comments on draft-laurie-scitt-tmif-profile-00, Sections 3.2–3.3, 5 and 7.2. The records use publicly reproducible test keys and synthetic data.

## Signed successor cases

A, B and C are individually signed COSE_Sign1 statements. B and C each name A as predecessor. All six reading orders leave B and C as observed heads. Extending only B leaves C and the new successor D. An incomplete snapshot, conflicting bytes under one CTI, a mixed subject, and an invalid signature have distinct results. The CTI case is separate from the case of two statements explicitly naming the same predecessor. None of these fixtures asserts the contents or currency of a live registry.

## Merkle cases

The worked example keeps the full COSE envelope fixed as leaf input and compares the supplied order with an illustrative sort by SHA-256 of those same bytes. With RFC 6962 tree construction, CAB and ACB produce different roots in bundle order. Across permutations, three distinct inputs yield six ordered roots and five yield 120. Sorting yields one root for each collection. Dropping a repeated leaf changes the root. The sort is an illustration, not a proposed TMIF default.

The archive also records the cross-check of all eight self-contained Merkle vectors from [Thomas Meister's DFR v0.2.1](https://github.com/data-fidelity-register/spec/blob/5345122d5e2ba62d24e78e69e611569c48768ef1/conformance/merkle-vectors.json), using DFR's own sorted UTF-8 hexadecimal seals. The 73-leaf reference does not include its input leaves.

## Reproduce

Download `replay.zip.b64` from this directory. Decode and check the archive, then run in its extracted directory with Python 3.12:

```sh
python3 -m base64 -d replay.zip.b64 > replay.zip
echo 'f62d98d2bd68e92de4c669bdab498dd066e82afb5ec9dc35b44797cf794e37eb  replay.zip' | sha256sum -c
unzip replay.zip -d replay
cd replay
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python run_lifecycle.py | diff -u lifecycle-results.json -
.venv/bin/python merkle_order.py
```

Pass `--dfr-vectors PATH` with the pinned DFR JSON to reproduce the additional cross-check and compare the complete output against `merkle-order-results.json`.

## Related decision evidence

An existing [Decision Provenance draft, Sections 6.1 and 6.2](https://www.ietf.org/archive/id/draft-lemonnier-scitt-decision-provenance-03.html#section-6.1) describes how an independent reader compares the action a person approved with the execution evidence. Its [pinned 120/120 and 120/150 EUR fixtures](https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer/tree/e444fffb5a6488e9898061bc02c3c52ebdbf97b8/interop/one-chain) give a separate worked example for the governance evidence referenced from a TMIF manifest's evidence-uris. In our offline composition, the signed manifests and evidence digests verified in both scenarios. The application readers then reproduced a match in the first case and an approval/execution discrepancy in the second.
