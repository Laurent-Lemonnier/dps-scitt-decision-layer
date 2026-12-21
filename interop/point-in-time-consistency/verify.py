"""Consistency of the sebbi.pro chain tree from its Bitcoin-anchored head to the head served today,
for the shared SAG-CTR entry. Written from RFC 9162 (2.1.3.2 and 2.1.4.2) and the service's
published leaf rule; no code from the service or from other readers.
Usage: verifier.py <anchored-receipt.json> <proof.json> <header-file> [<header-file> ...]
"""
import sys, json, hashlib, base64, io, binascii
H = lambda b: hashlib.sha256(b).digest()
hx = bytes.fromhex

def inclusion(leaf_hash, index, size, path, root):
    if index >= size: return False
    fn, sn, r = index, size - 1, leaf_hash
    for p in path:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            r = H(b"\x01" + p + r)
            if not fn & 1:
                while not fn & 1 and fn != 0: fn >>= 1; sn >>= 1
        else:
            r = H(b"\x01" + r + p)
        fn >>= 1; sn >>= 1
    return sn == 0 and r == root

def consistency(first, second, first_hash, second_hash, path):
    if first == second: return first_hash == second_hash and not path
    if not 0 < first < second or not path: return False
    path = list(path)
    if first & (first - 1) == 0: path.insert(0, first_hash)
    fn, sn = first - 1, second - 1
    while fn & 1: fn >>= 1; sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0: return False
        if fn & 1 or fn == sn:
            fr = H(b"\x01" + c + fr); sr = H(b"\x01" + c + sr)
            if not fn & 1:
                while not fn & 1 and fn != 0: fn >>= 1; sn >>= 1
        else:
            sr = H(b"\x01" + sr + c)
        fn >>= 1; sn >>= 1
    return fr == first_hash and sr == second_hash and sn == 0

def bitcoin_commitment(ots_b64, digest):
    """Follow the OpenTimestamps proof from `digest`; return {height: committed merkle root (hex, header order)}."""
    from opentimestamps.core.timestamp import Timestamp
    from opentimestamps.core.serialize import BytesDeserializationContext
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
    raw = base64.b64decode(ots_b64)
    magic = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
    assert raw.startswith(magic), "not a detached OpenTimestamps file"
    ctx = BytesDeserializationContext(raw[len(magic):])
    assert ctx.read_varuint() == 1                      # file version
    assert ctx.read_bytes(1) == b"\x08"                 # SHA-256 file digest
    file_digest = ctx.read_bytes(32)
    ts = Timestamp.deserialize(ctx, file_digest)
    out = {}
    for msg, att in ts.all_attestations():
        if isinstance(att, BitcoinBlockHeaderAttestation):
            out[att.height] = msg.hex()
    return file_digest, out

def main():
    a = json.load(open(sys.argv[1])); a.pop("answers", None)
    proof = json.load(open(sys.argv[2])); headers = [open(p).read().strip() for p in sys.argv[3:]]
    fp = a["forever_proof"]; m = fp["merkle"]
    res = {}
    anchored_root, anchored_size = hx(m["root"]), m["tree_size"]
    leaf_value = fp["leaf"]
    res["1_block_names_entry"] = a["chain_block"]["result"]["entry_id"] == a["entry_id"] and a["chain_block"]["audit_hash"] == leaf_value
    cb = a["chain_block"]
    recomputed = hashlib.sha256(json.dumps({k: cb[k] for k in ("prev_hash", "ts", "event", "result")}, sort_keys=True).encode()).hexdigest()
    res["2_audit_hash_recomputes"] = recomputed == leaf_value
    res["3_inclusion_in_anchored_tree"] = inclusion(H(b"\x00" + leaf_value.encode()), m["index"], anchored_size, [hx(x) for x in m["path"]], anchored_root)
    # anchor: the OTS proof starts from the root and ends in a Bitcoin header's merkle root
    file_digest, commits = bitcoin_commitment(fp["bitcoin"]["proof_ots_base64"], anchored_root)
    res["4_ots_starts_from"] = "sha256(root hex)" if file_digest == H(m["root"].encode()) else ("root bytes" if file_digest == anchored_root else "sha256(root bytes)" if file_digest == H(anchored_root) else "OTHER")
    height = fp["batch"]["bitcoin"]["height"]
    hdrs = [hx(h) for h in headers]
    res["5_headers_agree"] = len(set(headers)) == 1 and all(len(h) == 80 for h in hdrs)
    hdr = hdrs[0]
    block_hash = H(H(hdr))[::-1].hex()
    res["6_header_is_the_named_block"] = block_hash == fp["batch"]["bitcoin"]["block_hash"]
    merkle_root_in_header = hdr[36:68].hex()
    res["7_ots_commits_to_header_merkle_root"] = commits.get(height) == merkle_root_in_header
    t = int.from_bytes(hdr[68:72], "little")
    import datetime
    res["8_header_time_utc"] = datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # consistency from the anchored head (ours, from the file) to the head served today
    first, second = proof["first"], proof["second"]
    path = [hx(x) for x in proof["consistency_proof"]]
    second_root = hx(proof["second_root"])
    res["9_proof_is_for_anchored_size"] = first == anchored_size
    res["10_consistent_anchored_to_current"] = consistency(first, second, anchored_root, second_root, path)
    res["current"] = {"tree_size": second, "root": proof["second_root"]}
    # negative controls
    neg = {}
    bad = list(path); bad[3] = H(bad[3]); neg["one_path_hash_changed"] = consistency(first, second, anchored_root, second_root, bad)
    neg["path_truncated"] = consistency(first, second, anchored_root, second_root, path[:-1])
    neg["first_size_minus_one"] = consistency(first - 1, second, anchored_root, second_root, path)
    neg["other_anchored_root"] = consistency(first, second, H(anchored_root), second_root, path)
    neg["other_current_root"] = consistency(first, second, anchored_root, H(second_root), path)
    neg["roots_swapped"] = consistency(first, second, second_root, anchored_root, path)
    neg["inclusion_wrong_index"] = inclusion(H(b"\x00" + leaf_value.encode()), m["index"] + 1, anchored_size, [hx(x) for x in m["path"]], anchored_root)
    neg["inclusion_raw_bytes_leaf"] = inclusion(H(b"\x00" + hx(leaf_value)), m["index"], anchored_size, [hx(x) for x in m["path"]], anchored_root)
    res["negatives_all_rejected"] = not any(neg.values()); res["negatives"] = neg
    # size latitude: which other sizes would the same proof and the same two roots verify for?
    lo = hi = second
    while lo - 1 > first and consistency(first, lo - 1, anchored_root, second_root, path): lo -= 1
    while consistency(first, hi + 1, anchored_root, second_root, path): hi += 1
    flo = fhi = first
    while flo - 1 > 0 and consistency(flo - 1, second, anchored_root, second_root, path): flo -= 1
    while fhi + 1 < second and consistency(fhi + 1, second, anchored_root, second_root, path): fhi += 1
    res["size_latitude"] = {"first_sizes_accepted": [flo, fhi], "second_sizes_accepted": [lo, hi],
                            "note": "the proof binds the anchored size exactly; it does not bind the current size, which rests on the head as served"}
    print(json.dumps(res, indent=1))
    ok = all(res[k] is True for k in res if k.split("_")[0] in ("1","2","3","5","6","7","9","10")) and res["negatives_all_rejected"]
    sys.exit(0 if ok else 1)
main()
