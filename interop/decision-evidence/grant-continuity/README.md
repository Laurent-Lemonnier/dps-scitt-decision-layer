# Authorization continuity across approval and effect

Both mandates A and B cover the same effect E at approval time. A is revoked
before the effect, so B is the sole eligible mandate at effect time in all four
cases. The first pair changes only the mandate named in the approval.

| Policy | Approved mandate | Authorized reselection | Mandate recorded at effect | Continuity |
| --- | --- | --- | --- | --- |
| Strict | A | — | B | Blocked |
| Strict | B | — | B | Permitted |
| Explicit reselection | A | A to B | B | Permitted |
| Explicit reselection | A | A to B | Unrecorded | Undetermined |

Strict continuity requires the originally approved mandate to remain eligible
and be recorded for the effect. The explicit-reselection policy also accepts a
replacement named in an authorization that links the approved mandate, the
replacement and the same effect. The authorization must be recorded after
approval and by effect time. The replacement must be eligible at effect time.

The replay reports eligibility at two times, the mandate used at approval and
the mandate identified by the effect selection record. The sole eligible
mandate and an authorized reselection each leave the actual selection unknown
when the effect selection record is absent. If the policy allows no eligible
mandate, the result is blocked even when that record is absent.

Run from any directory using Python 3.11 or later.

```sh
python3 path/to/replay.py
```

The runner compares each result with the corresponding expected result in
`cases.json` and exits with a nonzero status on any mismatch. An independent
reader can implement the rules above and compare its output with the same
fixtures.

These synthetic records stipulate the scope, event order and status of each
mandate, including the revocation cutoff. The reselection entry represents an
authorization under the stated policy. The replay evaluates continuity from
those inputs. Establishing who supplied a record, whether the record set is
complete and whether an external effect occurred requires separate evidence.
