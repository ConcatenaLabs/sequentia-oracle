#!/usr/bin/env python3
# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""Write vectors/perp-format3.json using public test keys 1 through 7."""

import json
import os
import sys
from hashlib import sha256

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))

from sequentia_oracle import attestation as A    # noqa: E402
from sequentia_oracle import perp_catalog as C   # noqa: E402
from sequentia_oracle import perp_feed as F      # noqa: E402
from sequentia_oracle import perp_format3 as P   # noqa: E402
from sequentia_oracle import perp_quorum as Q    # noqa: E402


def main():
    secrets = [i.to_bytes(32, "big") for i in range(1, 8)]
    keys = [A.xonly_pubkey(s) for s in secrets]
    seq = bytes(range(32))
    descriptors = C.descriptors(seq)
    catalog = P.MarketTree(descriptors)
    leaves = [d.leaf(10**10 + d.market_id, 10**10 - d.market_id, -123456789, 1)
              for d in descriptors]
    tree = P.MarketTree(leaves)
    step = 1_798_000_020
    beacon = A.beacon_program(keys[0], bytes(32))
    att = P.AttestationV3(keys[0], step, tree.root, 42, beacon).sign(secrets[0])
    mid = 22
    rolls = []
    for f1, f2, premium, start in ((7_199_000_000, 14_399_000_000, 1_000_000, 0),
                                   (7_000_000_000, 7_072_000_000, -50_000, 0),
                                   (7_199_634_005, 7_200_000_525, 1_400_000, 431_940)):
        anchor = Q.Anchor(mid, -123456789, f1, f2, premium, start)
        delta = F.roll_delta(anchor, start + 60)
        rolls.append(dict(f1=f1, f2=f2, premium_e8=premium, start=start, end=start + 60,
                          delta=delta, roll_q32=delta * P.Q32))
    chain_id = sha256(b"Sequentia/oracle/test-chain").digest()
    committee_hash = Q.committee_digest(keys)
    checkpoint = Q.Checkpoint(chain_id, committee_hash, 7, step,
                              (Q.Anchor(0, -123456789), anchor))
    votes = tuple(checkpoint.sign(s) for s in secrets[:5])
    cert = Q.QuorumStepCert(checkpoint, votes)
    print(json.dumps({
        "seq_asset_internal": seq.hex(),
        "catalog_root": catalog.root.hex(),
        "descriptor": descriptors[mid].message().hex(),
        "catalog_proof": [s.hex() for s in catalog.proof(mid)],
        "leaf": leaves[mid].preimage().hex(),
        "leaf_hash": sha256(leaves[mid].preimage()).hexdigest(),
        "proof": [s.hex() for s in tree.proof(mid)],
        "root": dict(tag=P.TAG, message=att.message().hex(), digest=att.digest().hex(),
                     signature=att.signature.hex()),
        "qc": dict(tag=Q.TAG, chain_id=chain_id.hex(), committee_hash=committee_hash.hex(),
                   committee=[k.hex() for k in keys],
                   message=checkpoint.message().hex(), digest=checkpoint.digest().hex(),
                   signatures=[sig.hex() for _, sig in votes],
                   cert_hex=cert.encode().hex()),
        "rolls": rolls,
    }, indent=2))


if __name__ == "__main__":
    main()
