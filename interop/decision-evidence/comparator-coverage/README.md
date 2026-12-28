# Comparator Profile coverage for Permit attenuation

Can an independent comparison report narrower authority on the fields a Comparator Profile publishes while leaving attenuation over the full issuer-enforced field set unknown? These synthetic cases replay that distinction.

The starting point is Munoz revision -02 (20 November 2026). Section 3.6 step 5 scopes the comparison to fields published by the profile. Section 3.7 describes partial coverage and insufficient evidence. Section 8.9 and Appendix B item 5 describe the known difference between published and issuer-enforced coverage. Revision -01 already describes partial coverage in §3.7. [Revision -02 §3.6](https://datatracker.ietf.org/doc/html/draft-munoz-scitt-permit-profile-02#section-3.6) · [§3.7](https://datatracker.ietf.org/doc/html/draft-munoz-scitt-permit-profile-02#section-3.7) · [§8.9](https://datatracker.ietf.org/doc/html/draft-munoz-scitt-permit-profile-02#section-8.9) · [Appendix B](https://datatracker.ietf.org/doc/html/draft-munoz-scitt-permit-profile-02#appendix-B) · [Revision -01 §3.7](https://datatracker.ietf.org/doc/html/draft-munoz-scitt-permit-profile-01#section-3.7)

## Synthetic model

The synthetic issuer enforces two independent constraints, an allowed set of actions and a maximum number of items per action. Attenuation requires a child action set contained in the parent set and a child limit no larger than the parent's. The `actions-only` profile publishes just the action-set rule. The `actions-and-max-items` profile publishes both rules. An uncovered field is ignored by the replay even when its value is visible in the fixture.

| Case | Published comparison | Full attenuation |
| --- | --- | --- |
| Both covered fields narrow | Narrower | Established |
| Actions narrow and the uncovered limit increases | Narrower | Unknown |
| Same published values and the uncovered limit stays equal | Narrower | Unknown |
| The covered child limit is missing | Unknown | Unknown |
| The covered action set grows | Broader or incomparable | Refuted |
| The increased limit is covered | Broader or incomparable | Refuted |

The second and third cases produce identical results. Covering the limit in the sixth case supplies the missing comparison rule and refutes attenuation for the second pair. A proven violation of a published field refutes the synthetic issuer's conjunction even if other fields remain uncovered.

The inputs are hypothetical parent and child authority values, including combinations the synthetic issuer would decline. The result names are local to this example. The replay covers field semantics and coverage only. It makes no claim about a real issuer, deployed verifier, Permit validation, or draft conformance.

## Replay

Run with Python 3.11 or later and its standard library.

```sh
python3 replay.py
```

The runner reads `cases.json` beside the script and exits with status 1 if any actual result differs from the expected result. Pass an alternate fixture path as the optional argument. Import `evaluate(data)` to run a single input in memory.
