# Point-in-time: is today's log consistent with the anchored head? — 21 December 2026

Laurent Lemonnier (iSoluce). One check on the entry shared on the SCITT list for the "held at T" exercise
(the SAG-CTR Trust Declaration registered at sebbi.pro), raised as open in
[ietf-wg-scitt/examples#9](https://github.com/ietf-wg-scitt/examples/issues/9): if the log as seen now is
not consistent with the anchored view, that is its own outcome. Earlier readings of this entry, ours
included, stopped at the anchor and did not check consistency through to the current head.

The reader `verify.py` is written from RFC 9162 (Sections 2.1.3.2 and 2.1.4.2) and the service's published
leaf rule. It uses no code from the service or from the other readers.

## Inputs

| File | Origin |
|---|---|
| `anchored-receipt.json` (not copied here) | `stafordtituss/amep` at `090231200418a36664bd63c2c2eba937c4aa1a79`, `interop/scitt/as-of-t-sebbi/`, SHA-256 `659fcec4243f87dfa35a5961882c17d85287f1c1dab03d996a68660b11a7a57f`. Its `answers` field is ignored. |
| `consistency-proof-76188-91229.json` | `https://sebbi.pro/x/consistency/proof?first=76188&second=91229`, as served on 21 December 2026; the same bytes from two networks. |
| `mempool.space.header`, `blockstream.info.header` | the 80-byte header of Bitcoin block 979731, in hex, from each explorer. |

## Replay

Python 3.12, `pip install -r requirements.txt` (used for the OpenTimestamps step only).

```sh
curl -sO https://raw.githubusercontent.com/stafordtituss/amep/090231200418a36664bd63c2c2eba937c4aa1a79/interop/scitt/as-of-t-sebbi/anchored-receipt.json
sha256sum -c SHA256SUMS
python -I verify.py anchored-receipt.json consistency-proof-76188-91229.json mempool.space.header blockstream.info.header
```

The output must equal `results.json`; the script exits 1 if a check fails or a negative control passes.

## What it establishes

| Check | Result |
|---|---|
| The chain block names the entry and its audit hash recomputes | yes |
| The block is included in the tree of size 76188 | yes, at index 76147 |
| The OpenTimestamps proof starts from that root and ends in the merkle root of the named Bitcoin header | yes; header time 2026-12-11T23:08:17Z, same header from two explorers |
| The tree of size 76188 is a prefix of the tree served on 21 December (size 91229) | yes |
| Eight negative controls (altered or truncated proof, swapped or foreign roots, wrong first size, wrong index, raw-bytes leaf) | all rejected |

## What it does not establish

- **The current head is unsigned.** It is served as plain JSON, without a signature or a witness
  cosignature. Reading it from two networks at one moment does not exclude a split view.
- **The proof does not pin the current size.** Only 76188 verifies as the first size. For the second size,
  the same proof and the same two roots verify for every size from 81921 to 98304 (`size_latitude` in
  `results.json`). "Consistent with the anchored view" holds; "at size 91229" rests on the head as served.
  This is the consistency side of the point made in `../mmr-profile/` in November.
- Key authority at T, the issuer signature of the statement, and the four "held at T" answers are not
  checked here. Agreement of two explorers on a header is not validation by a Bitcoin node.

Nothing here is synthetic: these are the public bytes of a third party's running service, read on one day. The
result says nothing about that service on any other day.

Written with an AI assistant, reviewed and run by me.
