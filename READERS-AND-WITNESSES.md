# Readers and witnesses

Who, other than the author, has checked the records of this repository, and who holds or watches the log they are
registered on. Started on 14 November 2026, during the IETF 127 Hackathon. It lists what is published and can be
rerun; what has only been said in a mail is not listed.

Two roles, and they are not judged the same way.

- A **reader** runs a verifier on the records. A reader's result is worth what its rerun is worth: it is listed with
  the implementation and the commit that produced it, so that anyone can run it again. Who the reader is matters less.
- A **witness** holds the records on a log of its own, or watches this repository's log and says what it saw. A
  witness is worth what its independence is worth: it is listed with who operates it.

The other direction, this repository's verifiers run on other authors' drafts and vectors, is in
[interop/README.md](interop/README.md).

## Readers

| Reader | Implementation and commit | Records read | Published result and limits |
|---|---|---|---|
| Andrii Sparysh | [Palimpsests, dps-reading-1 and dps-reading-1b](https://github.com/Assault-Consulting/Palimpsests/tree/02537ba8ad2f8b2236423d36e4c527a1fb252750/docs/interop) | Standard extensions at c9043722384f784ae578ae0a64400be8a3864259; this repository's examples and approval-record inputs at fdc5f6352795fc713309cd25ac2669d22840e0cc | Published per-case readings of action binding and signatures. The first reading saw the negative expectations before reconstruction; the second documents a separate reading boundary. Core-schema validation and reconstructed inputs have stated limits. These are not complete validations of draft-lemonnier-scitt-decision-provenance-01. |
| Andrii Sparysh, anchoring and OTS | [Palimpsests, dps-reading-2 and dps-reading-2b](https://github.com/Assault-Consulting/Palimpsests/tree/02537ba8ad2f8b2236423d36e4c527a1fb252750/docs/interop) | The anchoring extension and four umarise proof/artifact pairs from this repository at 549b50afb146c172d92177063b4e3d3d3e17beab | Published replay and negative-vector results, with explicit limits on independent chain validation. These are not timestamps of ts.isoluce.net checkpoints. |
| Darren Wright | [verdict-record-test-vectors, a867a23bbaf88df942f6c09f7e002b7ddda5814d](https://github.com/diggertydog/verdict-record-test-vectors/tree/a867a23bbaf88df942f6c09f7e002b7ddda5814d/interop/one-chain) | one-chain at f0d766a1ca8422c64ad792fad7876db2737a7f72 | Published report: 48 verdict records agree on state, steps and re-run result. The DPS checks use the Standard's reference implementation; this is an outside run of the composed case, not an independent implementation of all DPS checks. |
| Mikhail Sergeev | [WEXP-dev/wexp-interop, outside reading of 14 November 2026](https://github.com/WEXP-dev/wexp-interop/tree/ea1b0ebf63c135307e79910a670308b3fff7d199/docs/outside-readings/lemonnier-one-chain-20261114): two scripts on the CBOR code of ietf-wg-scitt/examples pull request 5 at c6bcf5c2b7a28cc8df7640d1814e9b1409d32add; none of this repository's code | the five Signed Statements of `interop/one-chain/registration/` at 21cf862c1ed6c70349cf7ad29654b56b839abb46 | [Issue #7](https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer/issues/7): no difference. File digests and entry ids as the README states; tag 18, headers, and re-encoding to the same bytes; the Ed25519 signature under the issuer key; the payloads of the four current statements equal to `out/positive/`. He also gives the SHA-256 of each Sig_structure, now in the registration README. Limits he states: the COSE layer of five files only, the README read first (not a blind reading), no receipt checked, not a verifier of the draft. Ties he states: the author replayed his two WEXP comparisons (`interop/wexp/`) and he is co-author of the aggregation check on main. Separately, an outside run of `interop/run.sh` on Python 3.13 found one stale committed log (`one-chain/out/negatives-ci.log`, 21/21 where the run gives 22/22), corrected since, with a check added to `run.sh`; the Izmaylov step was not reached in his environment. |
| Xinghua Zhao | [LGD-Passport reader at 5b7471e2](https://github.com/zhaoxinghua09-cell/lgd-passport/blob/5b7471e2/interop/read_one_chain.py) | Five one-chain Signed Statements at [e444fffb](https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer/tree/e444fffb5a6488e9898061bc02c3c52ebdbf97b8/interop/one-chain/registration) | [Case results](https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer/issues/16) reproduced. No differences across the applicable checks. Four payloads compared with local originals, one historical packet without a separate original. Reciprocal request in [#15](https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer/issues/15). Reader of these files only. |

These entries describe published results with their implementation and input commits. A new verifier written directly
from draft-lemonnier-scitt-decision-provenance-01 and its pinned references would complement these partial readings.

## Witnesses of ts.isoluce.net

| Witness | Operated by | What it does | Since | Independent of the log's operator? |
|---|---|---|---|---|
| [temoin/](temoin/README.md), GitHub Actions, scheduled hourly | the author | samples the current signed head, verifies its signature and consistency with previously recorded heads, and records newly observed heads on branch `temoin`; Sigstore bundles are published when cosigning succeeds | first published observation: 13 November 2026 | No. Different infrastructure and signing identity, same operator |
| OpenTimestamps proofs of checkpoints | submitted by the log's operator to public calendars | the checkpoints submitted and their proofs are listed at https://registre.isoluce.net/ancres/ ; a proof is complete only once it carries a Bitcoin attestation | see the dates of the files listed | For time only, and only for a completed proof that the reader verifies; nothing about what the head holds |

A timestamp entry requires the exact checkpoint bytes, a completed proof and the verification inputs. No hourly
coverage is claimed here. No independent watcher is listed on this page yet.

## Other logs holding the same records

| Log | Operated by | Statements | Receipts checked with |
|---|---|---|---|
| https://witness.agentactioncapsule.org | Steven Mih (Action State), co-champion with the author of the IETF 127 Hackathon project | the four current Signed Statements of `interop/one-chain/registration/`, registered on 14 November 2026, 19:33 UTC; entry = SHA-256 of the Sig_structure | [second-log/](interop/one-chain/registration/second-log/README.md): its four receipts re-checked here by a script written from RFC 9162 (inclusion proof, root, signature under the key the service publishes, two negative controls each); the operator reports that the four receipts of ts.isoluce.net verify on his side |

The four records of the one-chain case are ready to register on another log, as Signed Statements with the issuer's public key:
[interop/one-chain/registration/](interop/one-chain/registration/README.md).

Before registering anything real, a test instance of a service can be tried with a baseline statement and fourteen
variations, each testing one registration condition: [interop/registration-vectors/](interop/registration-vectors/README.md). They show what a service
admits and which bytes it puts in its log.

## To be listed as a reader

1. Pick what to read: the decision record of draft-lemonnier-scitt-decision-provenance-01 and the references it
   pins, or any case under `interop/`. The draft's worked examples are in `examples/release-decision/` and `demo/`;
   the signed approval of its Section 8 is in `interop/aer1-decision/`; the larger composed case is in
   `interop/one-chain/`.
2. Write your verifier from the text, or bring one you have. Do not start from this repository's code if the point
   is a second reading: where two readings differ, the text is at fault until shown otherwise.
3. Run it on the records at a commit of this repository, and say which.
4. Publish the implementation and its commit, and open an issue here with: the name to show, the repository and
   commit of the implementation, the commit of the records, and the result case by case, differences first.

A result that disagrees is listed like one that agrees.

## To be listed as a witness or as a second log

- Second log: register the statements of `interop/one-chain/registration/`, then open an issue with the entry
  identifiers, where the receipts can be fetched, which bytes your leaf covers and which algorithm your receipts carry.
  A refusal by your registration policy is a result too; say what was refused and why.
- Witness: read the signed head at `https://ts.isoluce.net/checkpoint.cose`, check it under the key in
  `temoin/service-public.pem`, and publish what you saw (size, root, time) somewhere you control. `temoin/temoin.py`
  shows one way; a witness of your own writing is worth more.

In both cases: say who operates it, and whether you have any tie to the author or to the log's operator.

## Receipts of ts.isoluce.net that sign their size and position

An RFC 9942 receipt signs the root, not the tree size nor the leaf index it states (scitt@ietf.org, 15 November 2026).
Since 15 November 2026 (21:45 UTC) every receipt of ts.isoluce.net also carries, in its protected header, the tree size
(label -65537) and the leaf index (label -65538), equal to those of the unprotected proof:

- `GET https://ts.isoluce.net/entries/{entry_id}` (also `/transparent` and `POST /entries`) returns such a receipt;
- `?signed-size=0` returns a receipt without the two labels, for a verifier that rejects unknown protected labels;
- the labels are private use (RFC 9052 section 11.1) and not in `crit`: a verifier that does not know them ignores them
  and verifies as before; one that knows them should require them to equal the proof, as the service's reader does.

From 15 November 2026 the format was first served on request (`?signed-size=1`), then by default once the verifier
that rejected unknown labels had been changed to accept these two and to require that they equal the proof.

A reader who checks such a receipt from outside is welcome in the table above, with the receipt it read.
