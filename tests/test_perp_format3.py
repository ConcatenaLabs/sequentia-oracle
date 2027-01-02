#!/usr/bin/env python3
# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""Format 3 wire vectors, certificate validation and minute transitions."""

import json
import struct
import subprocess
import sys
import unittest
from dataclasses import replace
from fractions import Fraction
from hashlib import sha256
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sequentia_oracle import attestation as A    # noqa: E402
from sequentia_oracle import perp_catalog as C   # noqa: E402
from sequentia_oracle import perp_feed as F      # noqa: E402
from sequentia_oracle import perp_format3 as P   # noqa: E402
from sequentia_oracle import perp_quorum as Q    # noqa: E402

VECTORS = ROOT / "vectors" / "perp-format3.json"
V = json.loads(VECTORS.read_bytes())
STEP = 1_798_000_020
SECRETS = tuple(i.to_bytes(32, "big") for i in range(1, 9))
KEYS = tuple(A.xonly_pubkey(s) for s in SECRETS[:7])
DESCRIPTORS = C.descriptors(bytes(range(32)))
BEACON = b"\xcc" * 32
QUORUMS = list(combinations(range(7), 5))


def flipped(data, index):
    return data[:index] + bytes([data[index] ^ 1]) + data[index + 1:]


def samples(step=STEP, price=100):
    return [(t, price) for t in range(step - 55, step, 5)]


class FormatThree(unittest.TestCase):
    def test_exact_bytes(self):
        key, root = b"\xaa" * 32, b"\xbb" * 32
        msg = struct.pack("<B32sIB32sQ32s", 3, key, 1798000000, 8, root, 42, BEACON)
        att = P.AttestationV3(key, 1798000000, root, 42, BEACON)
        self.assertEqual(len(msg), 110)
        self.assertEqual(att.message(), msg)
        self.assertEqual(P.AttestationV3.decode(msg), att)
        base, quote = b"\x11" * 32, b"\x22" * 32
        fund = (-123456789).to_bytes(16, "little", signed=True)
        data = struct.pack("<BH32s32sQQ16sBB", 0, 8, base, quote, 10**10, 10**10, fund, 6, 1)
        leaf = P.MarketLeaf(8, base, quote, 10**10, 10**10, -123456789, 6, 1)
        self.assertEqual(len(data), 101)
        self.assertEqual(leaf.preimage(), data)
        self.assertEqual(P.MarketLeaf.decode(data), leaf)
        theta = C.Descriptor(0, base, C.USD, 8, 250, 125, 50, 0, 0)
        self.assertEqual(theta.message(), struct.pack("<H32s32sBHHHHB", 0, base, C.USD, 8,
                                                      250, 125, 50, 0, 0))
        self.assertEqual(len(theta.message()), 76)
        self.assertEqual(theta.preimage(), b"\x00" + theta.message())
        self.assertEqual(len(theta.preimage()), 77)

    def test_strict_parsing(self):
        for decode, data in ((P.AttestationV3.decode, V["root"]["message"]),
                             (P.MarketLeaf.decode, V["leaf"]),
                             (C.Descriptor.decode, V["descriptor"]),
                             (Q.Checkpoint.decode, V["qc"]["message"])):
            raw = bytes.fromhex(data)
            for i in range(len(raw)):
                self.assertRaises(ValueError, decode, raw[:i])
            self.assertRaises(ValueError, decode, raw + b"\x00")
        msg = bytes.fromhex(V["root"]["message"])
        for bad in (flipped(msg, 0), flipped(msg, 37), msg[:78] + bytes(32),
                    msg[:1] + bytes(32) + msg[33:], msg[:33] + bytes(4) + msg[37:]):
            self.assertRaises(ValueError, P.AttestationV3.decode, bad)
        self.assertRaises(ValueError, P.AttestationV3.decode, msg, bytes(63))
        leaf = bytes.fromhex(V["leaf"])
        for bad in (flipped(leaf, 0), flipped(leaf, 2), leaf[:67] + bytes(8) + leaf[75:],
                    leaf[:83] + b"\x00" * 15 + b"\x80" + leaf[99:], leaf[:-1] + b"\x04"):
            self.assertRaises(ValueError, P.MarketLeaf.decode, bad)

    def test_field_bounds(self):
        leaf = DESCRIPTORS[8].leaf(1, 10**16, -(10**20 << 32), 0)
        for flag in range(4):
            for fund in (-P.MAX_FUND, 0, P.MAX_FUND):
                good = replace(leaf, market_id=255, decimals=12, flags=flag, i_fund=fund)
                self.assertEqual(P.MarketLeaf.decode(good.preimage()), good)
        for field, bad in dict(market_id=(-1, 256), decimals=(-1, 13), flags=(-1, 4, 255),
                               mark=(True, 1.0, 0, 10**16 + 1), twap60=(0, 10**16 + 1),
                               base=(b"", leaf.quote), quote=(bytes(33),),
                               i_fund=(-P.MAX_FUND - 1, P.MAX_FUND + 1)).items():
            for value in bad:
                self.assertRaises(ValueError, replace, leaf, **{field: value})
        root = P.AttestationV3(KEYS[0], 500_000_000, bytes(32), 2**64 - 1, BEACON)
        self.assertEqual(P.AttestationV3.decode(root.message()), root)
        for field, bad in dict(time=(499999999, 2**32), seq_no=(-1, 2**64),
                               key=(bytes(31),), beacon=(bytes(32), bytes(33)),
                               markets_root=(bytes(31), bytes(33))).items():
            for value in bad:
                self.assertRaises(ValueError, replace, root, **{field: value})

    def test_signature_context_and_domains(self):
        att = P.AttestationV3(KEYS[0], STEP, bytes(32), 42, BEACON).sign(SECRETS[0])
        self.assertEqual(P.TAG, "Sequentia/oracle/perp-root")
        self.assertEqual(Q.TAG, "Sequentia/oracle/perp-qc")
        tag = sha256(P.TAG.encode()).digest()
        self.assertEqual(att.digest(), sha256(tag + tag + att.message()).digest())
        self.assertTrue(att.verify(KEYS[0], last_seq_no=41, beacon=BEACON))
        for seq in (-1, 41.5, 42, 43):
            self.assertFalse(att.verify(KEYS[0], last_seq_no=seq))
        self.assertFalse(att.verify(KEYS[0], beacon=bytes(32)))
        self.assertFalse(att.verify(KEYS[1]))
        self.assertRaises(ValueError, att.sign, SECRETS[1])
        for offset in (33, 38, 70, 78):
            bad = P.AttestationV3.decode(flipped(att.message(), offset), att.signature)
            self.assertFalse(bad.verify(KEYS[0]))
        for tag in (A.TAG, A.BEACON_TAG, "Sequentia/oracle/bond", Q.TAG):
            sig = A.schnorr_sign(SECRETS[0], A.tagged_hash(tag, att.message()))
            self.assertFalse(replace(att, signature=sig).verify(KEYS[0]))
        self.assertRaises(ValueError, A.AttestationV2.decode, att.message())

    def test_catalog(self):
        symbols = ("BTC ETH SOL SEQ XRP HYPE ZEC DOGE NVDA TSLA MSTR AAPL AMZN GOOGL META "
                   "MSFT COIN HOOD SP500 US100 XAU XAG WTI BRENT COPPER").split()
        categories = (["Crypto"] * 8 + ["Equity"] * 10 + ["Index"] * 2
                      + ["Metal", "Metal", "Energy", "Energy", "Metal"])
        self.assertEqual(len(C.CATALOG), 25)
        for i, market in enumerate(C.CATALOG):
            d = DESCRIPTORS[i]
            self.assertEqual((market.market_id, market.symbol, market.category),
                             (i, symbols[i] + "-USD", categories[i]))
            self.assertEqual(d.quote, A.unit_id("USD"))
            self.assertEqual(C.Descriptor.decode(d.message()), d)
            self.assertEqual(d.regime_class, 0 if i < 8 else 1 if i < 22 else 2)
            self.assertEqual(market.roll_seconds, 432000 if i >= 22 else 0)
            self.assertEqual(market.max_leverage, round(10000 / d.imr_bps))
            self.assertEqual(market.tick, Fraction(1, 10**8))
            self.assertEqual(market.lot, Fraction(1, 10**d.decimals))
            if i == 3:
                self.assertEqual(d.base, bytes(range(32)))
                continue
            prefix = "CRYPTO" if i < 8 else "EQ" if i < 18 else "IDX" if i < 20 else "COM"
            unit = f"{prefix}:{symbols[i]}:v1" if i else "BTC"
            self.assertEqual(d.base, A.tagged_hash("Sequentia/oracle/unit", unit.encode()))
        self.assertEqual(P.MarketTree(DESCRIPTORS).root.hex(),
                         "96380a185ecf10a0011cff6d10bfc55803cdf02313aa9014b9647f07b8410fab")
        self.assertRaises(ValueError, C.descriptors, bytes(31))
        for change in (dict(imr_bps=5001), dict(mmr_bps=250), dict(liq_pen_bps=125),
                       dict(regime_class=3), dict(decimals=13), dict(quote=bytes(32))):
            self.assertRaises(ValueError, replace, DESCRIPTORS[0], **change)

    def test_all_slots_and_sparse_padding(self):
        leaf = DESCRIPTORS[0].leaf(42, 10, -10, 1)
        leaves = [replace(leaf, market_id=i) for i in range(256)]
        tree = P.MarketTree(reversed(leaves))
        for i, item in enumerate(leaves):
            proof = tree.proof(i)
            self.assertTrue(P.verify_proof(item, proof, tree.root))
            self.assertFalse(P.verify_proof(leaves[i ^ 1], proof, tree.root))
        sparse = P.MarketTree([leaves[166]])
        empty = bytes(32)
        h = sha256(leaves[166].preimage()).digest()
        for bit, sibling in zip("01100101", sparse.proof(166), strict=True):
            self.assertEqual(sibling, empty)
            h = sha256(b"\x01" + (empty + h if bit == "1" else h + empty)).digest()
            empty = sha256(b"\x01" + empty + empty).digest()
        self.assertEqual(h, sparse.root)
        self.assertEqual(P.MarketTree([]).root, empty)
        self.assertRaises(ValueError, sparse.proof, 0)
        self.assertRaises(ValueError, P.MarketTree, [leaf, leaf])

    def test_golden_openings(self):
        out = subprocess.check_output([sys.executable, "-I", ROOT / "tools/gen_perp_vectors.py"])
        self.assertEqual(out, VECTORS.read_bytes())
        v = V["root"]
        att = P.AttestationV3.decode(bytes.fromhex(v["message"]), bytes.fromhex(v["signature"]))
        self.assertEqual(att.digest().hex(), v["digest"])
        leaf = P.MarketLeaf.decode(bytes.fromhex(V["leaf"]))
        d = C.Descriptor.decode(bytes.fromhex(V["descriptor"]))
        proof = list(map(bytes.fromhex, V["proof"]))
        cp = list(map(bytes.fromhex, V["catalog_proof"]))
        root = bytes.fromhex(V["catalog_root"])
        self.assertTrue(P.verify_market(att, KEYS[0], leaf, proof, d, cp, root, beacon=att.beacon))
        for field, value in (("market_id", 1), ("base", bytes(32)), ("quote", bytes(32)),
                             ("decimals", 3)):
            other = replace(leaf, **{field: value})
            self.assertFalse(other.matches(d))
        for bad in (proof[:-1], proof + [bytes(32)], proof[::-1], [b""] + proof[1:]):
            self.assertFalse(P.verify_proof(leaf, bad, att.markets_root))
        for i in range(8):
            bad = proof.copy()
            bad[i] = flipped(bad[i], 0)
            self.assertFalse(P.verify_proof(leaf, bad, att.markets_root))
        self.assertFalse(P.verify_market(att, KEYS[0], leaf, proof, d, cp, bytes(32),
                                         beacon=att.beacon))


class Certificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        v = V["qc"]
        cls.chain_id = bytes.fromhex(v["chain_id"])
        cls.committee_hash = bytes.fromhex(v["committee_hash"])
        cls.cp = Q.Checkpoint.decode(bytes.fromhex(v["message"]))
        cls.votes = tuple(cls.cp.sign(s) for s in SECRETS)
        cls.cert = Q.QuorumStepCert(cls.cp, cls.votes[:5])
        cls.context = dict(chain_id=cls.chain_id, epoch=7, step=STEP, market_ids=(0, 22))

    def test_exact_checkpoint(self):
        v = V["qc"]
        self.assertEqual(self.cp.message().hex(), v["message"])
        self.assertEqual(len(self.cp.message()), 78 + 2 * 50)
        self.assertEqual(self.cp.chain_id, self.chain_id)
        self.assertEqual(self.cp.committee_hash, Q.committee_digest(KEYS))
        self.assertEqual(self.cp.digest().hex(), v["digest"])
        self.assertEqual([k.hex() for k in KEYS], v["committee"])
        self.assertEqual([s.hex() for k, s in self.cert.votes], v["signatures"])
        self.assertEqual(self.cert.encode().hex(), v["cert_hex"])
        self.assertEqual(self.cp.anchors[1], Q.Anchor(22, -123456789, 7199634005,
                                                     7200000525, 1400000, 431940, 0))
        self.assertTrue(self.cert.verify(KEYS, **self.context))
        for anchors in ((), self.cp.anchors[::-1], self.cp.anchors[:1] * 2):
            self.assertRaises(ValueError, Q.Checkpoint, self.chain_id, self.committee_hash,
                              7, STEP, anchors)
        self.assertRaises(ValueError, Q.Checkpoint, self.chain_id, self.committee_hash,
                          7, STEP + 1, self.cp.anchors)
        self.assertRaises(ValueError, Q.Checkpoint, self.chain_id, self.committee_hash,
                          2**64, STEP, self.cp.anchors)
        self.assertRaises(ValueError, Q.Checkpoint, bytes(31), self.committee_hash,
                          7, STEP, self.cp.anchors)
        self.assertRaises(ValueError, Q.Checkpoint, self.chain_id, bytes(31),
                          7, STEP, self.cp.anchors)
        self.assertRaises(ValueError, Q.Anchor, 25, 0)
        self.assertRaises(ValueError, Q.Anchor, 22, P.MAX_FUND + 1)
        self.assertRaises(ValueError, Q.Anchor, 22, 0, roll_seconds=432001)
        self.assertRaises(ValueError, Q.Anchor, 20, 0, roll_seconds=1)
        self.assertRaises(ValueError, Q.Anchor, 20, 0, cycle=1)
        self.assertRaises(ValueError, Q.Anchor, 22, 0, cycle=2**32)

    def test_certificate_encoding_and_replay_context(self):
        encoded = self.cert.encode()
        decoded = Q.QuorumStepCert.decode(encoded)
        self.assertTrue(decoded.verify(KEYS, **self.context))
        self.assertEqual(decoded.encode(), encoded)
        reordered = replace(self.cert, votes=self.votes[:5][::-1])
        self.assertEqual(reordered.encode(), encoded)
        self.assertRaises(ValueError, replace(self.cert, votes=self.votes[:4]).encode)
        self.assertRaises(ValueError, replace(self.cert, votes=self.votes[:4] + (self.votes[0],)).encode)
        # Mutate encoded vote order so keys are not strictly ascending.
        cp_len = struct.unpack_from("<I", encoded, 0)[0]
        header = encoded[:4 + cp_len + 1]
        body = encoded[4 + cp_len + 1:]
        swapped = header + body[96:192] + body[0:96] + body[192:]
        self.assertRaises(ValueError, Q.QuorumStepCert.decode, swapped)
        self.assertRaises(ValueError, Q.QuorumStepCert.decode, encoded[:-1])
        self.assertRaises(ValueError, Q.QuorumStepCert.decode, encoded + b"\x00")
        # Cross-network and cross-committee replay rejections.
        self.assertFalse(self.cert.verify(KEYS, **(self.context | dict(chain_id=flipped(self.chain_id, 0)))))
        other_committee = KEYS[:6] + (self.votes[7][0],)
        self.assertFalse(self.cert.verify(other_committee, **self.context))
        wrong_hash_cp = replace(self.cp, committee_hash=flipped(self.committee_hash, 0))
        wrong_hash_votes = tuple(wrong_hash_cp.sign(s) for s in SECRETS[:5])
        wrong_hash_cert = Q.QuorumStepCert(wrong_hash_cp, wrong_hash_votes)
        self.assertFalse(wrong_hash_cert.verify(KEYS, **self.context))

    def test_all_quorums_and_intersections(self):
        self.assertEqual(len(QUORUMS), 21)
        for group in QUORUMS:
            cert = replace(self.cert, votes=tuple(self.votes[i] for i in group))
            self.assertTrue(cert.verify(KEYS, **self.context))
            for other in QUORUMS:
                self.assertGreaterEqual(len(set(group) & set(other)), 3)
        for n in range(9):
            cert = replace(self.cert, votes=self.votes[:n])
            self.assertEqual(cert.verify(KEYS, **self.context), 5 <= n <= 7)

    def test_untrusted_or_invalid_votes(self):
        for keys in (KEYS[:6], KEYS + (self.votes[7][0],), KEYS[:6] + KEYS[:1],
                     KEYS[:6] + (bytes(32),)):
            self.assertFalse(self.cert.verify(keys, **self.context))
        key, sig = self.votes[5]
        wrong_tag = A.schnorr_sign(SECRETS[5], A.tagged_hash(P.TAG, self.cp.message()))
        for vote in (self.votes[0], self.votes[7], (key, wrong_tag), (key, sig[:-1]),
                     (key, sig + b"\x00"), (key, flipped(sig, 63)), (KEYS[6], sig), (key,)):
            for count in (4, 5):
                bad = replace(self.cert, votes=self.votes[:count] + (vote,))
                self.assertFalse(bad.verify(KEYS, **self.context))

    def test_exact_binding(self):
        for change in (dict(chain_id=b"\x01" * 32), dict(epoch=8), dict(step=STEP - 60),
                       dict(market_ids=[0]), dict(market_ids=[22, 0]), dict(market_ids=[0, 23])):
            self.assertFalse(self.cert.verify(KEYS, **(self.context | change)))
        first, last = self.cp.anchors
        for field in ("market_id", "i_fund", "f1", "f2", "premium_e8", "roll_seconds", "cycle"):
            changed = replace(last, **{field: getattr(last, field) + 1})
            cp = replace(self.cp, anchors=(first, changed))
            bad = replace(self.cert, checkpoint=cp)
            self.assertFalse(bad.verify(KEYS, chain_id=self.chain_id, epoch=7, step=STEP,
                                        market_ids=(0, changed.market_id)))
        for epoch, step in ((8, STEP), (7, STEP + 60)):
            bad = replace(self.cert, checkpoint=replace(self.cp, epoch=epoch, step=step))
            self.assertFalse(bad.verify(KEYS, chain_id=self.chain_id, epoch=epoch, step=step,
                                        market_ids=(0, 22)))
        context = dict(committee=KEYS, chain_id=self.chain_id, epoch=7, market_ids=(0, 22))
        self.assertRaises(ValueError, self.cert.anchor_for, 22, next_step=STEP, **context)
        self.assertRaises(ValueError, self.cert.anchor_for, 1, next_step=STEP + 60, **context)
        self.assertEqual(self.cert.anchor_for(22, next_step=STEP + 60, **context), last)

    def test_certified_funding_and_missing_minute(self):
        state = F.MarketState(DESCRIPTORS[22].leaf(100, 99, 123, 1))
        step = STEP + 60
        args = dict(futures=(7199634005, 7200000525), premium_e8=1400000, open_seconds=432060)
        context = dict(committee=KEYS, chain_id=self.chain_id, epoch=7, market_ids=(0, 22),
                       cert=self.cert)
        self.assertRaises(ValueError, state.advance, STEP, 1, samples=samples(), **args, **context)
        frozen = state.advance(step, 0, **context)
        self.assertEqual(frozen.leaf, replace(state.leaf, flags=0))
        self.assertEqual(frozen.roll_seconds, state.roll_seconds)
        self.assertEqual(frozen.certified, (-123456789, 431940, 0))
        self.assertRaises(ValueError, state.advance, step, 1, futures=args["futures"], **context)
        active = state.advance(step, 1, samples=samples(step), **args, **context)
        self.assertEqual(active.leaf.mark, 7300800532)
        self.assertEqual(active.roll_seconds, 432000)
        self.assertEqual(active.leaf.i_fund, -123456789 + 257698056550482 + 51 * P.Q32)
        missed = active.advance(step + 60, 1, samples=samples(step + 60), **args)
        self.assertEqual((missed.leaf.i_fund, missed.roll_seconds), (-123456789, 431940))
        self.assertEqual(missed.leaf.mark, 7300800481)
        held = missed.advance(step + 120, 1, samples=samples(step + 120), **args)
        self.assertEqual(held, missed)
        self.assertRaises(ValueError, replace, held, certified=(0, 432001, 0))
        self.assertRaises(ValueError, replace, held, cycle=2**32)
        local = F.MarketState(DESCRIPTORS[0].leaf(100, 99, 987, 1))
        spot = local.advance(step, 1, price=10**8, samples=samples(step), **context)
        self.assertEqual(spot.leaf.i_fund, -123456789 + F.round_half_away(1250 * P.Q32, 60))

    def test_cycle_handoff_and_backwards_roll(self):
        # Completed roll at 70/72 (w=432000, cycle=0) hands off to 72/74 (w=0, cycle=1).
        anchor_done = Q.Anchor(22, 0, 70 * F.E8, 72 * F.E8, 0, 432_000, 0)
        cp = Q.Checkpoint(self.chain_id, self.committee_hash, 7, STEP, (anchor_done,))
        cert = Q.QuorumStepCert(cp, tuple(cp.sign(s) for s in SECRETS[:5]))
        self.assertEqual(F.roll_delta(anchor_done, 0, cycle=1), 0)
        self.assertRaises(ValueError, F.roll_delta, anchor_done, 1, cycle=1)
        self.assertRaises(ValueError, F.roll_delta, anchor_done, 0, cycle=2)
        self.assertRaises(ValueError, F.roll_delta, anchor_done, 431_999, cycle=0)
        # Incomplete prior roll cannot hand off to cycle + 1.
        anchor_mid = Q.Anchor(22, 0, 70 * F.E8, 72 * F.E8, 0, 431_940, 0)
        self.assertRaises(ValueError, F.roll_delta, anchor_mid, 0, cycle=1)

        state = F.MarketState(DESCRIPTORS[22].leaf(72 * F.E8, 72 * F.E8, 0, 1),
                              roll_seconds=432_000, certified=(0, 432_000, 0), cycle=0)
        step = STEP + 60
        with_cert = state.advance(
            step, 1, futures=(72 * F.E8, 74 * F.E8), open_seconds=0, cycle=1,
            samples=samples(step, 72 * F.E8),
            cert=cert, committee=KEYS, chain_id=self.chain_id, epoch=7, market_ids=(22,),
        )
        self.assertEqual(with_cert.leaf.mark, 72 * F.E8)
        self.assertEqual((with_cert.cycle, with_cert.roll_seconds), (1, 0))
        self.assertEqual(with_cert.leaf.i_fund, F.base_funding(72 * F.E8, 0))
        # After an already-certified handoff, a missing cert holds (cycle=1, roll_seconds=0).
        held_after_handoff = with_cert.advance(
            step + 60, 1, futures=(72 * F.E8, 74 * F.E8),
            samples=samples(step + 60, 72 * F.E8),
        )
        self.assertEqual((held_after_handoff.cycle, held_after_handoff.roll_seconds), (1, 0))
        self.assertEqual(held_after_handoff.leaf.i_fund, 0)
        self.assertEqual(held_after_handoff.leaf.mark, 72 * F.E8)
        halted_after_handoff = with_cert.advance(step + 60, 0)
        reopened_after_handoff = halted_after_handoff.advance(
            step + 120, 1, futures=(72 * F.E8, 74 * F.E8),
            samples=samples(step + 120, 72 * F.E8),
        )
        self.assertEqual((reopened_after_handoff.cycle, reopened_after_handoff.roll_seconds), (1, 0))
        self.assertEqual(reopened_after_handoff.leaf.i_fund, 0)

        # Persisted verified completed baseline permits zero-second handoff, while an uncertified
        # local completion is rejected.
        persisted_handoff = state.advance(
            step, 1, futures=(72 * F.E8, 74 * F.E8), open_seconds=0, cycle=1,
            samples=samples(step, 72 * F.E8),
        )
        self.assertEqual((persisted_handoff.cycle, persisted_handoff.roll_seconds), (1, 0))
        self.assertEqual(persisted_handoff.leaf.i_fund, 0)
        self.assertRaises(ValueError, replace(state, certified=None).advance, step, 1,
                          futures=(72 * F.E8, 74 * F.E8), cycle=1,
                          samples=samples(step, 72 * F.E8))
        held_without_cert = state.advance(
            step, 1, futures=(72 * F.E8, 74 * F.E8),
            samples=samples(step, 72 * F.E8),
        )
        self.assertEqual((held_without_cert.cycle, held_without_cert.roll_seconds), (0, 432_000))
        self.assertEqual(held_without_cert.leaf.i_fund, 0)
        # Non-open step with a certified cycle handoff syncs MarketState.cycle.
        cp_next = Q.Checkpoint(
            self.chain_id, self.committee_hash, 7, STEP,
            (Q.Anchor(22, 55, 72 * F.E8, 74 * F.E8, 0, 0, 1),),
        )
        cert_next = Q.QuorumStepCert(cp_next, tuple(cp_next.sign(s) for s in SECRETS[:5]))
        self.assertRaises(ValueError, state.advance, step, 0, cycle=2,
                          cert=cert_next, committee=KEYS, chain_id=self.chain_id,
                          epoch=7, market_ids=(22,))
        self.assertRaises(ValueError, state.advance, step, 0, cycle=1)
        synced = state.advance(
            step, 0,
            cert=cert_next, committee=KEYS, chain_id=self.chain_id, epoch=7, market_ids=(22,),
        )
        self.assertEqual(synced.cycle, 1)
        self.assertEqual(synced.certified, (55, 0, 1))
        resumed = synced.advance(step + 60, 1, futures=(72 * F.E8, 74 * F.E8),
                                 samples=samples(step + 60, 72 * F.E8))
        self.assertEqual((resumed.cycle, resumed.roll_seconds), (1, 0))
        # Invalid cycle transitions without certificate are rejected.
        self.assertRaises(ValueError, state.advance, step, 1, futures=(72 * F.E8, 74 * F.E8),
                          cycle=2, samples=samples(step, 72 * F.E8))
        mid_state = replace(state, roll_seconds=431_940, certified=(0, 431_940, 0))
        self.assertRaises(ValueError, mid_state.advance, step, 1, futures=(72 * F.E8, 74 * F.E8),
                          cycle=1, samples=samples(step, 72 * F.E8))

        # Held older certificate (< step - 60) with completed roll (432,000, cycle=0) permits
        # handoff to (0, cycle=1) without local self.cycle having already advanced to 1.
        lagged_state = F.MarketState(DESCRIPTORS[22].leaf(72 * F.E8, 72 * F.E8, 0, 3),
                                     roll_seconds=431_940, certified=(0, 431_940, 0), cycle=0)
        held_handoff = lagged_state.advance(
            STEP + 120, 1, futures=(72 * F.E8, 74 * F.E8), open_seconds=60, cycle=1,
            samples=samples(STEP + 120, 72 * F.E8),
            cert=cert, committee=KEYS, chain_id=self.chain_id, epoch=7, market_ids=(22,),
        )
        self.assertEqual((held_handoff.cycle, held_handoff.roll_seconds), (1, 0))
        self.assertEqual(held_handoff.leaf.i_fund, 0)
        self.assertEqual(held_handoff.certified, (0, 432_000, 0))
        # Incomplete older certificate (431,940, cycle=0) still refuses handoff to cycle=1.
        cp_mid = Q.Checkpoint(self.chain_id, self.committee_hash, 7, STEP, (anchor_mid,))
        cert_mid = Q.QuorumStepCert(cp_mid, tuple(cp_mid.sign(s) for s in SECRETS[:5]))
        self.assertRaises(
            ValueError, lagged_state.advance, STEP + 120, 1,
            futures=(72 * F.E8, 74 * F.E8), open_seconds=0, cycle=1,
            samples=samples(STEP + 120, 72 * F.E8),
            cert=cert_mid, committee=KEYS, chain_id=self.chain_id, epoch=7, market_ids=(22,),
        )

    def test_roll_vectors_across_all_subsets(self):
        expected = [(7270990000, 7272000000), (6996500000, 6996509995),
                    (7300800481, 7300800532)]
        for row, (before, after) in zip(V["rolls"], expected, strict=True):
            anchor = Q.Anchor(22, 0, row["f1"], row["f2"], row["premium_e8"], row["start"])
            delta = F.roll_delta(anchor, row["end"])
            self.assertEqual(delta, after - before)
            self.assertEqual(delta * P.Q32, row["roll_q32"])
            # Isolate the roll component from ordinary hourly interest.
            honest = DESCRIPTORS[22].leaf(after, before, delta * P.Q32, 1)
            outlier = DESCRIPTORS[22].leaf(10**15, 1, 10**18 * P.Q32, 2)
            for pair in combinations(range(7), 2):
                for group in QUORUMS:
                    median = P.median_leaf([outlier if i in pair else honest for i in group])
                    self.assertEqual(median, honest)
                    for size in (10**6, -(10**12)):
                        jump = size * ((median.mark - before) * P.Q32 - median.i_fund)
                        self.assertEqual(jump, 0)

    def test_older_certificate_sets_hold_baseline_without_accruing(self):
        cp1 = Q.Checkpoint(
            self.chain_id, self.committee_hash, 7, STEP + 60,
            (Q.Anchor(0, 777_000), Q.Anchor(22, 888_000, 71 * F.E8, 73 * F.E8, 12_000, 1200, 1)),
        )
        cert1 = Q.QuorumStepCert(cp1, tuple(cp1.sign(s) for s in SECRETS[:5]))
        stale = F.MarketState(DESCRIPTORS[22].leaf(70 * F.E8, 70 * F.E8, 100, 1),
                              roll_seconds=600, certified=(100, 600, 0), cycle=0)
        context = dict(committee=KEYS, chain_id=self.chain_id, epoch=7, market_ids=(0, 22),
                       cert=cert1)
        # At STEP + 180, cert1 (from STEP + 60 < STEP + 120) updates hold baseline without accrual.
        held_open = stale.advance(
            STEP + 180, 1, futures=(71 * F.E8, 73 * F.E8), open_seconds=1260, premium_e8=5_000,
            samples=samples(STEP + 180, 71 * F.E8), **context,
        )
        self.assertEqual(held_open.certified, (888_000, 1200, 1))
        self.assertEqual((held_open.leaf.i_fund, held_open.roll_seconds, held_open.cycle),
                         (888_000, 1200, 1))
        held_closed = stale.advance(STEP + 180, 0, **context)
        self.assertEqual(held_closed.certified, (888_000, 1200, 1))
        self.assertEqual((held_closed.cycle, held_closed.premium_e8), (1, 12_000))
        # A certificate after step - 60 is still rejected.
        self.assertRaises(ValueError, stale.advance, STEP + 60, 1, futures=(71 * F.E8, 73 * F.E8),
                          samples=samples(STEP + 60, 71 * F.E8), **context)

    def test_proposal_codec_domain_and_schedule(self):
        self.assertEqual(Q.PROPOSAL_TAG, "Sequentia/oracle/perp-proposal")
        self.assertNotEqual(Q.PROPOSAL_TAG, Q.TAG)
        order = Q.leader_order(STEP, epoch=7)
        self.assertEqual(len(order), 7)
        self.assertEqual(set(order), set(range(1, 8)))
        for rank, index in enumerate(order):
            self.assertEqual(Q.slot_leader(STEP, rank, epoch=7), index)
            self.assertEqual(Q.proposal_rank(index, STEP, epoch=7), rank)
        # Advancing one minute rotates the primary slot leader by one position.
        self.assertEqual(Q.leader_order(STEP + 60, epoch=7), order[1:] + order[:1])
        for bad_rank in (-1, 7, True):
            self.assertRaises(ValueError, Q.slot_leader, STEP, bad_rank)
        for bad_index in (0, 8, True):
            self.assertRaises(ValueError, Q.proposal_rank, bad_index, STEP)
        self.assertRaises(ValueError, Q.slot_leader, STEP + 1)

        root = b"\xdd" * 32
        prop = Q.CheckpointProposal(KEYS[0], root, 42, self.cp).sign(SECRETS[0])
        raw = prop.message()
        self.assertEqual(len(raw), 72 + len(self.cp.message()))
        self.assertEqual(Q.CheckpointProposal.decode(raw, prop.signature), prop)
        self.assertTrue(prop.verify(KEYS, **self.context))
        for cut in (0, 71, 72, len(raw) - 1):
            self.assertRaises(ValueError, Q.CheckpointProposal.decode, raw[:cut])
        self.assertRaises(ValueError, Q.CheckpointProposal.decode, raw + b"\x00")
        self.assertRaises(ValueError, prop.sign, SECRETS[1])
        # Proposal signatures are domain-separated from QuorumStepCert votes and Format 3 roots.
        self.assertFalse(A.schnorr_verify(KEYS[0], self.cp.digest(), prop.signature))
        qc_sig = self.cp.sign(SECRETS[0])[1]
        self.assertFalse(replace(prop, signature=qc_sig).verify(KEYS, **self.context))
        for change in (dict(chain_id=b"\x01" * 32), dict(epoch=8), dict(step=STEP + 60),
                       dict(market_ids=(0,))):
            self.assertFalse(prop.verify(KEYS, **(self.context | change)))
        stranger = Q.CheckpointProposal(A.xonly_pubkey(SECRETS[7]), root, 42,
                                        self.cp).sign(SECRETS[7])
        self.assertFalse(stranger.verify(KEYS, **self.context))

        # Componentwise median checkpoint resists two Byzantine outliers.
        cps = [
            Q.Checkpoint(self.chain_id, self.committee_hash, 7, STEP, (
                Q.Anchor(0, 100 + k, premium_e8=1000 + 10 * k),
                Q.Anchor(22, -500 + k, (70 + k) * F.E8, (72 + k) * F.E8, 2000 + 10 * k, 600, 0),
            ))
            for k in (4, 0, 10**9, 2, -10**9)
        ]
        med = Q.median_checkpoint(cps)
        self.assertEqual(med.anchors[0], Q.Anchor(0, 102, premium_e8=1020))
        self.assertEqual(med.anchors[1],
                         Q.Anchor(22, -498, 72 * F.E8, 74 * F.E8, 2020, 600, 0))


class Feed(unittest.TestCase):
    def test_twap_window(self):
        window = [(STEP - 5 * i, i + 1) for i in range(12)]
        self.assertEqual(F.twap60(window, STEP), 7)
        self.assertEqual(F.twap60(window + [(STEP - 60, 1000), (STEP + 5, 4000)], STEP), 7)
        for bad in (window[1:], window + window[:1], window + [(STEP - 4, 1)],
                    [(STEP, 0)] + window[1:], window[:-1] + [(STEP - 60, 11)]):
            self.assertRaises(ValueError, F.twap60, bad, STEP)
        self.assertRaises(ValueError, F.twap60, window, STEP + 5)

    def test_integer_rounding_and_collar(self):
        for sign in (-1, 1):
            self.assertEqual(F.round_half_away(sign * 5, 2), sign * 3)
            self.assertEqual(F.round_half_away(sign * 4, 3), sign)
            self.assertEqual(F.mark_price(10**8, sign * 3_000_000), 10**8 + sign * 2_000_000)
            self.assertEqual(F.base_funding(60 * 10**8, sign * 200_000), sign * 50_000 * P.Q32)
        self.assertEqual(F.premium_ema(0, 100, 100, 101), 8333)
        self.assertEqual(F.premium_ema(-30, 100, 100, 100), -30)
        self.assertEqual(F.base_funding(10**8, -50_000), 0)
        self.assertRaises(ValueError, F.round_half_away, 1, 0)
        self.assertRaises(ValueError, F.round_half_away, 1.0, 2)

    def test_sigma(self):
        sigma = F.Sigma().split(3, 2).dividend(100, 10)
        self.assertEqual(sigma.factor, Fraction(5, 3))
        self.assertEqual(sigma.index(90), 150)
        self.assertEqual(sigma.split(2, 3).factor, Fraction(10, 9))
        self.assertEqual(F.Sigma().split(1, 2).index(3), 2)
        self.assertEqual(F.Sigma().split(1, 100).index(1), 1)
        self.assertEqual(F.Sigma().dividend(10**16, 1).index(10**16 - 1), 10**16)
        for bad in ((0, 1), (2, 0), (1.0, 2), (1, -3)):
            self.assertRaises(ValueError, sigma.split, *bad)
            self.assertRaises(ValueError, sigma.dividend, *bad)
        self.assertRaises(ValueError, F.Sigma, Fraction(0))

    def test_close_halt_and_reopen(self):
        initial = F.MarketState(DESCRIPTORS[22].leaf(123, 99, -42, 1), 600, 1700)
        state = initial
        for flags in (0, 2, 3, 0):
            state = state.advance(STEP, flags, open_seconds=5000)
            self.assertEqual(state.leaf, replace(initial.leaf, flags=flags))
            self.assertEqual(state.roll_seconds, 600)
        opened = state.advance(STEP + 60, 1, futures=(10**8, 10**8), premium_e8=1234)
        self.assertEqual(opened.leaf, DESCRIPTORS[22].leaf(10**8, 10**8, -42, 1))
        self.assertEqual(opened.premium_e8, 0)
        self.assertEqual(opened.roll_seconds, 600)

    def test_floor_and_spot(self):
        state = F.MarketState(DESCRIPTORS[24].leaf(123, 99, -42, 1), 100)
        floor = 10**6
        for legs in ((-1, 10**8), (10**8, 0), (floor, 10**8), (10**8, floor)):
            self.assertEqual(F.futures_index(*legs, 100), floor)
            halted = state.advance(STEP, 1, futures=legs, open_seconds=160)
            self.assertEqual(halted, replace(state, leaf=replace(state.leaf, flags=3)))
        self.assertEqual(F.MarketState.halted_futures(DESCRIPTORS[24]).leaf,
                         DESCRIPTORS[24].leaf(floor, floor, 0, 3))
        self.assertEqual(F.futures_index(10**8, 10**9, -1), 10**8)
        self.assertEqual(F.futures_index(10**8, 10**9, 432001), 10**9)
        self.assertEqual(F.roll_delta(Q.Anchor(22, 0, 0, 10**8), 0), 0)
        self.assertRaises(ValueError, F.roll_delta, Q.Anchor(22, 0, 0, 10**8), 60)
        for i in (0, 18, 19, 20, 21):
            spot = F.MarketState(DESCRIPTORS[i].leaf(100, 99, -42, 1))
            self.assertEqual(spot.advance(STEP, 1, price=112, samples=samples()).leaf,
                             DESCRIPTORS[i].leaf(112, 101, -42, 1))
            self.assertRaises(ValueError, replace, spot, sigma=F.Sigma().split(2, 1))

    def test_ex_open_and_terminal_halts(self):
        closed = F.MarketState(DESCRIPTORS[8].leaf(100, 97, 33, 0))
        for action, price in ((dict(split=(2, 1)), 50), (dict(dividend=(100, 9)), 91)):
            ex = closed.advance(STEP, 1, price=price, **action)
            self.assertEqual(ex.leaf, DESCRIPTORS[8].leaf(100, 100, 33, 1))
            self.assertRaises(ValueError, ex.advance, STEP + 60, 1, price=price, **action)
        # Halted ex-open (0 -> 3 -> 1) preserves sigma and pending open/dividend flags.
        halted_split = closed.advance(STEP, 3, split=(10, 1))
        self.assertEqual(halted_split.leaf, replace(closed.leaf, flags=3))
        self.assertTrue(halted_split.pending_open)
        self.assertFalse(halted_split.pending_dividend)
        self.assertRaises(ValueError, halted_split.advance, STEP + 60, 3, split=(10, 1))
        self.assertRaises(ValueError, halted_split.advance, STEP + 60, 1, price=10, split=(10, 1))
        resumed_split = halted_split.advance(STEP + 60, 1, price=10, premium_e8=5000)
        self.assertEqual(resumed_split.leaf, DESCRIPTORS[8].leaf(100, 100, 33, 1))
        self.assertEqual(resumed_split.premium_e8, 0)
        self.assertFalse(resumed_split.pending_open)

        halted_div = closed.advance(STEP, 3, dividend=(100, 9))
        self.assertTrue(halted_div.pending_open)
        self.assertTrue(halted_div.pending_dividend)
        resumed_div = halted_div.advance(STEP + 60, 1, price=91, premium_e8=5000)
        self.assertEqual(resumed_div.leaf, DESCRIPTORS[8].leaf(100, 100, 33, 1))
        self.assertEqual(resumed_div.premium_e8, 0)
        self.assertFalse(resumed_div.pending_open)
        self.assertFalse(resumed_div.pending_dividend)

        # Closing or remaining halted (0 -> 3 -> 0 -> 1 and 0 -> 3 -> 2 -> 1)
        # preserves pending_dividend so funding remains continuous on reopen.
        cp_div = Q.Checkpoint(
            self.chain_id if hasattr(self, "chain_id") else bytes(32),
            Q.committee_digest(KEYS), 7, STEP + 60, (Q.Anchor(8, 999),),
        )
        cert_div = Q.QuorumStepCert(cp_div, tuple(cp_div.sign(s) for s in SECRETS[:5]))
        for mid_flags in (0, 2):
            mid = halted_div.advance(STEP + 60, mid_flags)
            self.assertFalse(mid.pending_open)
            self.assertTrue(mid.pending_dividend)
            reopened = mid.advance(
                STEP + 120, 1, price=91, premium_e8=5000,
                cert=cert_div, committee=KEYS, chain_id=bytes(32), epoch=7, market_ids=(8,),
            )
            self.assertEqual(reopened.leaf.i_fund, 999)
            self.assertEqual(reopened.leaf.mark, 100)
            self.assertFalse(reopened.pending_dividend)

        persisted_div = replace(closed, certified=(999, 0, 0)).advance(
            STEP, 1, price=91, premium_e8=5000, dividend=(100, 9),
        )
        self.assertEqual(persisted_div.leaf.i_fund, 999)

        # Terminal dividend accepted at halted ex-open (flags=3) clears pending flags.
        term_halted = closed.advance(STEP, 3, dividend=(100, 100))
        self.assertEqual(term_halted.leaf, replace(closed.leaf, flags=3))
        self.assertTrue(term_halted.sigma.terminal)
        self.assertFalse(term_halted.pending_open)
        self.assertFalse(term_halted.pending_dividend)

        for action in (dict(dividend=(100, 100)), dict(dividend=(100, 101)), dict(delisted=True)):
            state = closed.advance(STEP, 1, **action)
            self.assertEqual(state.leaf, replace(closed.leaf, flags=3))
            self.assertEqual(state.advance(STEP + 60, 1, price=999), state)
            self.assertRaises(ValueError, state.sigma.index, 100)

    def test_persisted_completed_roll_handoff_and_uncertified_rejection(self):
        f1, f2 = 70 * F.E8, 72 * F.E8
        persisted = F.MarketState(
            DESCRIPTORS[22].leaf(f2, f2, 555, 1),
            roll_seconds=C.ROLL_SECONDS,
            certified=(555, C.ROLL_SECONDS, 0),
            cycle=0,
        )
        for open_s in (0, 60):
            handed = persisted.advance(
                STEP + 120, 1, futures=(f1, f2), open_seconds=open_s, cycle=1,
                samples=samples(STEP + 120, f1),
            )
            self.assertEqual((handed.roll_seconds, handed.cycle, handed.leaf.i_fund), (0, 1, 555))
            self.assertEqual(handed.leaf.mark, f1)

        uncertified = replace(persisted, certified=None)
        self.assertRaisesRegex(
            ValueError, "without certificate",
            uncertified.advance, STEP + 120, 1, futures=(f1, f2), open_seconds=0, cycle=1,
            samples=samples(STEP + 120, f1),
        )

        cp_done = Q.Checkpoint(
            bytes(32), Q.committee_digest(KEYS), 7, STEP,
            (Q.Anchor(22, 777, f1, f2, 0, C.ROLL_SECONDS, 0),),
        )
        cert_done = Q.QuorumStepCert(cp_done, tuple(cp_done.sign(s) for s in SECRETS[:5]))
        from_older = uncertified.advance(
            STEP + 120, 1, futures=(f1, f2), open_seconds=0, cycle=1,
            samples=samples(STEP + 120, f1),
            cert=cert_done, committee=KEYS, chain_id=bytes(32), epoch=7, market_ids=(22,),
        )
        self.assertEqual((from_older.roll_seconds, from_older.cycle, from_older.leaf.i_fund),
                         (0, 1, 777))


if __name__ == "__main__":
    unittest.main()
