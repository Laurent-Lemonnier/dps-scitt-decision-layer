# Decision provenance under SCITT action profiles

[![interop](https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer/actions/workflows/interop.yml/badge.svg)](https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer/actions/workflows/interop.yml)

**A person approves a EUR 120 refund. The execution record says EUR 150. Which check catches the difference?**

[Case 18](interop/one-chain/README.md) follows one synthetic refund through an execution record, a decision and its
action-binding attachment, an audit verdict and a dispute packet. Each format has its own checks. Comparing the approved
and executed amounts across those records exposes the discrepancy. The [committed results](interop/one-chain/out/summary.json)
show both paths and twelve cross-record checks. The [negative tests](interop/one-chain/out/negatives-ci.log) document
22 individual changes and where each was caught.

Laurent Lemonnier (iSoluce) describes the method in [Decision Provenance for SCITT](https://datatracker.ietf.org/doc/draft-lemonnier-scitt-decision-provenance/04/),
an individual Internet-Draft, revision 04, posted 14 December 2026. A SCITT Signed Statement can locate the decision
and its action-binding attachment through typed digest references. The reviewer checks the approval, the authority
in force for that occurrence and the observed effect against the evidence available under a stated trust policy.

## Start with the evidence

| Question | Where to look |
|---|---|
| What did the person sign? | [Case 18b](interop/one-chain-real/README.md) uses a real passkey assertion in a synthetic refund. R1 reuses the EUR 120 assertion on a EUR 150 specification. R7 removes it. Both expose the limits of checking downstream records alone. |
| What can a reviewer establish offline? | The [revision 04 replay index](https://isoluce.net/scitt-replays-aafc96ca7511/) supplies three archives with SHA-256 digests and commands for mandate withdrawal, release receipts and a manifest linked to decision evidence. |
| Who checked the records? | [Readers and witnesses](READERS-AND-WITNESSES.md) identifies outside readers, exact inputs, implementations and limits. It distinguishes a second log operator from an observer operated by the author. |
| How can I reproduce or cite the work? | Read the [technical summary](docs/technical-summary.md), browse the [interop matrix](interop/README.md) or use [BibTeX](CITATION.bib) and [CFF](CITATION.cff). For a replay, include the repository commit and case directory. |

## Draft scope and related work

Revision 04 adds a plan that halts and resumes under a decision, a separate check for closure, and examples of
independent replay. The [source](draft/draft-lemonnier-scitt-decision-provenance-04.xml) pins four proposed Decision
Provenance Standard (DPS) extensions to [one revision](https://github.com/decision-provenance-standard/standard/tree/1f7dd40d7ad30783013228ca4e060ef15c29a2bc).
The cases below keep their own input versions.

On 2 January 2027 the [IETF Datatracker](https://datatracker.ietf.org/doc/draft-lemonnier-scitt-decision-provenance/referencedby/)
listed nine informative references to the draft series. They include [Typed Signed Statements and Cross-Statement References for SCITT](https://datatracker.ietf.org/doc/draft-mih-scitt-common-layer/00/),
co-authored by Steven Mih, Laurent Lemonnier, Shameer Thaha and Ravish Malhotra. These references document related
work. Both drafts have individual status.

**Independence.** This repository and the draft are independent of the Decision Provenance Standard™. They are not part
of it, do not change it, and are not endorsed by its Steward. The [DPS repository](https://github.com/decision-provenance-standard/standard) governs the formats.
Proposed changes to those formats go there first as pull requests.

"Decision Provenance Standard" is a trademark of Etsion Brands Ltd., used here to identify the Standard. The [Decision Provenance Standard](https://decisionprovenancestandard.org) is by Yohay Etsion, 2026, CC-BY 4.0.

## Earlier work and interoperability results (October–November 2026)

| Item | State |
|---|---|
| Draft | The first revision was posted on 26 October 2026 and announced on scitt@ietf.org. The [revision history](https://datatracker.ietf.org/doc/draft-lemonnier-scitt-decision-provenance/history/) tracks the subsequent work. The Implementation Status section follows RFC 7942. |
| Standard | the early cases used the four proposed extensions at `007f8c9`; the commit each artefact is pinned to is stated in its directory. [#93](https://github.com/decision-provenance-standard/standard/issues/93) answered by the Steward with no change to the Standard: the designating policy is signed through the specification (`policy_version` = SHA-256 of the issuer's policy), and a short validity is checked at the recheck |
| Interop with the Agent Action Capsule (Steven Mih) | eleven cases with the expected outcomes, including the two COSE forms; the service's transparency receipt read by the Standard's anchoring check; since 6 November 2026 the checker requires both typed references before the composition runs, with two missing-reference cases, after Ivan Nestorov's outside review of that day; see `interop/aac/` |
| Independent verifiers of neighbouring drafts | written from the drafts' text and run on their published vectors: Seal (Chueayen) 67/67, VERIFY-ANCHOR (Fassbender) 4/4, AER-1 (Zambo) 119/119, agent audit record (Gilda) 141/141; discrepancies found are listed in each README and reported to the authors |
| Seal Section 8.3 | the approval record that draft calls for, as a DPS signed outcome, with the failing cases its author asked for and those proposed on #93, which the Steward agreed fit; see `interop/aqta/approval-record/` |
| AER-1 composed (Zambo) | at the author's request, a decision record and an AER-1 receipt bound both ways (the attempt cites the receipt's id and output_hash; the receipt's recorded input carries the DPS request_id and the approved values), with 10 failing cases; building it found that the AER-1 kit never recomputed the receipt's metadata block, which the author confirmed and fixed in both runners (`5d1504b`, with credit, verified here); the kit lists the verifier in its IMPLEMENTERS.md; see `interop/aer1-decision/` |
| One agent pass, three layers | a synthetic pass of 35 actions and 5 refusals carried by the DPS (two standing approvals of exact lists, ten exact approvals of comments, one rejection, 13 signatures), Seal ACTION-v1 (40 records) and the capsule (41), with the joins across them and 10 failing cases; see `interop/agent-pass/` |
| IETF 127 (San Francisco, 14–20 November) | Hackathon 14–15 November (capsule interop, remote); AUDIT BoF Tuesday 17 November; SCITT session Wednesday 18 November |

The [workflow](.github/workflows/interop.yml) runs [the replay script](interop/run.sh) weekly and on relevant pushes and pull requests. The following examples illustrate its scope: the verifiers
of the neighbouring drafts over their published vectors (Seal, VERIFY-ANCHOR, AER-1, the agent audit record and its
approval-binding contract, PALA-1, P10 S2b and Appendix A), the composed cases (`aqta/approval-record`, `agent-pass`,
`plan-run`, `plan-checkpoint`, `plan-workflow`, `emilia-pair`, `aer1-decision`, `air`, `verdict-record`,
`agent-execution-evidence`, `one-chain`, `one-chain-real`) and, since 6 November 2026, the AAC cases 01 to 05 and 14
to 16 of `interop/aac/` through `check_case.py`. The workflow excludes AAC cases 06 to 08 (the live Transparency Service, the
COSE forms and the NOA receipt), `interop/composition-who/`, `demo/` and `examples/`. The AAC outputs are committed.
Ivan Nestorov’s review on 6 November identified the earlier gap in AAC coverage. See the [script](interop/run.sh) for the full selection.

## What is here

- `examples/release-decision/`: a decision record (record schema of the reference files 5.2.0) for shipping release
  2.3.1 of a claims-intake service, and the action-binding 0.3.0 attachment of its deploy pipeline (proposal, review,
  approval under the release charter, unsigned in this example, request, re-check, attempt, observed result).
  `build.py` builds both, validates them against the Standard's schemas and runs the action binding reference check;
  `summary.json` is its output. Nothing in it is specific to AI.
- `examples/public-procurement/`: three decision records of one public purchase (the decision to buy a fleet
  maintenance contract, priced against the open procurement data; the award among four bids, one rejected as abnormally
  low; the review at twelve months as a re-decision stating what was planned, what was paid and what is decided next),
  and the action-binding attachment of the award's notification. Each record carries its price context and how it will
  be measured, so that waste shows. `summary.json` holds the validation and the measure.
- `demo/`: an Agent Action Capsule (format 4) that cites the record and the attachment in `references[]` as Canonical
  Payload Binding typed digest references. `build_demo.py` computes its `capsule_id`, parses and verifies it with the
  capsule reference library (`agent-action-capsule` 0.12.0), and resolves the two references on the decision side.
  `demo-result.json` is its output. The artifact types are named under the Standard's own namespace,
  `org.decisionprovenancestandard`, with its Steward's agreement; the Standard's repository declares the names and their
  digest rules (#73, then #87 for the CPB digest contexts). The effect's `response_digest` is the JSON digest (JCS,
  then SHA-256) of the observed deploy response, as the capsule profile requires for a confirmed effect.
- `interop/aac/`: the interop cases with the capsule library, one folder per case with `expected.json` and
  `result.json`: 01–05 typed digest references (valid; altered digest; unsigned attachment; an attachment that fails
  its own check, which resolves and then fails; a re-encoded record), 06 the capsule registered at the library's
  Transparency Service with its COSE Receipt, 07 the two COSE forms (a Producer Envelope the library verifies; a
  CPB-bound Signed Statement with the references in the protected `cpb-refs` header, with negatives), 08 a NOA receipt
  bound to the decision it executed, 14 a valid capsule citing another action (only the join catches it), 15 and 16 a
  capsule missing the attachment's reference, or every reference (`required_reference_missing`, never verified), and
  `anchoring_case06.py`, the receipt of case 06 read by the Standard's anchoring extension.
- `interop/aqta/`, `interop/umarise/`, `interop/aer1/`, `interop/gilda/`: verifiers written from the text of four
  neighbouring drafts, their replays and what each left out; `interop/README.md` has the table.
  `interop/aqta/approval-record/`: the Seal §8.3 example and its failing cases.
- `interop/aer1-decision/`: a decision record and an AER-1 receipt composed, its failing cases and the metadata probes.
- `interop/agent-pass/`: one agent pass carried three ways (WHO: DPS standing and exact approvals; CAN: Seal
  ACTION-v1; WHAT: Agent Action Capsule), the joins across them, and its failing cases.
- `interop/air/`: an AgentInteractionRecord (draft-emirdag-scitt-ai-agent-execution-01) citing a decision record by
  typed digest, verified with a verifier written from the draft's text, the joins, and its failing cases.
- `history/smartoffice-envelope-2025-12/`: a selection of the sources of the SmartOffice execution envelope
  (December 2025 – January 2026) behind Section 11 of the draft, with their commits, digests and what was removed.
- `draft/`: the original kramdown-rfc source and the XML for revision 04. Each revision identifies the DPS inputs it uses.

## Running

Use a clean Python environment for each example. The capsule demo uses version 0.12.0. The interop suite has its own
dependencies and expects a Git checkout. See the case notes for the exact input versions.

```sh
pip install jsonschema agent-action-capsule==0.12.0 cbor2
git clone https://github.com/decision-provenance-standard/standard ../standard   # or set DPS_REPO / DPS_STANDARD
python examples/release-decision/build.py
python demo/build_demo.py
```

For the suite, use Python 3.12 in a separate environment at the repository root. The script installs dependencies,
fetches inputs and checks the committed results.

```sh
bash interop/run.sh
```

## Licence

Code and data in this repository: Apache-2.0 (see LICENSE). The draft text, once submitted, is subject to the IETF
Trust's Legal Provisions. The Standard's own texts and schemas keep their licences (CC-BY 4.0 and Apache-2.0).
