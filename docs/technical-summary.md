# Decision provenance for SCITT

Laurent Lemonnier (iSoluce) · [Individual Internet-Draft, revision 04](https://datatracker.ietf.org/doc/draft-lemonnier-scitt-decision-provenance/04/) · 14 December 2026

**Did the action that took effect match the decision the person made?** A release attestation can identify a build.
An agent receipt can identify a call. A reviewer needs the decision and evidence of the particular occurrence to
compare what was approved with what happened.

## How to review one occurrence

1. **Identify the decision.** Resolve the typed digest references to the decision record and action-binding attachment.
   Recompute each digest in its declared context. Check the signature against the reviewer’s trust policy.
2. **Read the approval.** Recover the exact specification and review view. Compare the operation, target, units and
   limits. Evidence from a trusted presentation path is needed to establish what the person actually saw.
3. **Check authority at use.** Apply the relevant policy, expiry and withdrawal rules. For a standing approval, check
   the remaining allowance at each attempt. A later policy change cannot enlarge the original grant.
4. **Compare the effect.** Link the request to evidence from the target for the same occurrence. Compare the approved
   terms with the observed result. Report supported facts, contradictions and missing evidence separately.

## What the examples establish

- **[Refund](../interop/one-chain-real/README.md).** A real passkey assertion covers EUR 120 in an otherwise synthetic
  case. When the evidence records EUR 150, the approval still verifies. The action-binding check fails and the
  dispute packet records an amount breach. Reusing the assertion on a rewritten EUR 150 approval fails the signature check.
- **[Withdrawal](https://isoluce.net/scitt-replays-aafc96ca7511/).** A withdrawal effective at time 10 reaches the
  log at 30. A refund at 20 falls within the amount limit under either rule. Authority depends on whether the policy
  uses the stated effective time or registration time. A separate reader agreed on all twelve findings across three cases.
- **[Release receipts](https://datatracker.ietf.org/doc/html/draft-lemonnier-scitt-decision-provenance-04#section-11).**
  In one replay, changing the issuer signature breaks verification of that signature and two inclusions over the
  complete envelope. The third inclusion still verifies because its input covers the bytes to be signed.
- **[Time evidence](../interop/one-chain-real/anchoring/README.md).** The held proofs bound the existence of the
  signature value and four records to before Bitcoin block 974850, under the stated chain assumptions. Establishing
  signing time, identity or the order of events requires additional evidence.

The [replay index](https://isoluce.net/scitt-replays-aafc96ca7511/) provides archives, checksums and commands.
[Readers and witnesses](../READERS-AND-WITNESSES.md) records independent checks and their limits.
For citation, use [BibTeX](../CITATION.bib) or [CFF](../CITATION.cff) and identify the case and commit used.
