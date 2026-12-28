# What can the reviewer conclude from this evidence?

Laurent Lemonnier (iSoluce) · 20 December 2026

These 20 synthetic cases exercise four questions raised by [Decision Provenance §6.1](https://datatracker.ietf.org/doc/html/draft-lemonnier-scitt-decision-provenance-04#section-6.1) and the [Permit profile, Appendix B, item 5](https://datatracker.ietf.org/doc/html/draft-munoz-scitt-permit-profile-02#appendix-B).

| Question | Controlled change | Cases |
|---|---|---:|
| [Which grant authorized this use?](grant-continuity/) | Change the original grant while keeping the live set fixed. | 4 |
| [Which attempt received the response?](late-response/) | Keep the request bytes fixed across a retry. Change the attempt the response identifies. | 4 |
| [What did the comparison cover?](comparator-coverage/) | Widen one constraint outside the published comparison. | 6 |
| [Who consumed the last unit?](last-unit/) | Compare two views of one event with two distinct acceptances. | 6 |

Each directory contains the question, assumptions, input and expected findings, and a stand-alone Python reader. For an independent run, freeze the inputs at the commit under review and use the case descriptions before consulting the supplied readers. Report the case ID, observed finding and any differing assumption.

Run from this directory with Python 3.11 or later. No third-party dependencies or network access are required.

```sh
set -e
for reader in */replay.py; do python3 -B "$reader"; done
```

These are author examples with stipulated inputs. They exercise interpretation of evidence after authentication. They do not evaluate product conformance or establish a service's actual behavior. The result labels are local to the examples.
