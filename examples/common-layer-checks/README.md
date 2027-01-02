# Byte-preserving checks for SCITT references

Use Python 3.12 with cbor2 6.3.0 and cryptography 51.0.1. Leave assertions on.

* For four IETF 127 statements run python3 splice.py. Each statement is presented with each receipt alone and with both in either order. The script checks the exact envelope digest, ordered receipt bytes and recovered signed statement (16 comparisons). It does not authenticate log keys or verify receipt signatures.
* For the TS1 controls, download the two raw inputs linked in TS1.txt at their pinned commits. Check their SHA-256 values before running python3 test_roles.py. Offsets 319 and 536 are relative to the original TS1, not the bundle.
* For the release example, unpack pria-12dec.zip in a separate directory and follow its README. This is the original public archive, unchanged.

These tests do not establish authorisation, delivery or a business outcome.
