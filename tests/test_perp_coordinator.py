#!/usr/bin/env python3
# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""Beacon pool, 5-of-7 bundles, step certificates and equivocation evidence."""

import sys
import unittest
from dataclasses import replace
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sequentia_oracle import attestation as A        # noqa: E402
from sequentia_oracle import bond as B               # noqa: E402
from sequentia_oracle import perp_beacon_pool as U   # noqa: E402
from sequentia_oracle import perp_catalog as C       # noqa: E402
from sequentia_oracle import perp_coordinator as K   # noqa: E402
from sequentia_oracle import perp_feed as F          # noqa: E402
from sequentia_oracle import perp_format3 as P       # noqa: E402
from sequentia_oracle import perp_quorum as Q        # noqa: E402

STEP = 1_798_000_020
SECRETS = tuple(i.to_bytes(32, "big") for i in range(1, 9))
ALL_KEYS = tuple(A.xonly_pubkey(s) for s in SECRETS)
KEYS = ALL_KEYS[:7]
CATALOG = C.descriptors(bytes(range(32)))
SERVED = (CATALOG[0], CATALOG[22])
IDS = (0, 22)
CHAIN = b"\x77" * 32
SUBSETS = list(combinations(range(1, 8), 5))
PAIRS = list(combinations(range(1, 8), 2))
PROGRAM, NEXT = b"\xaa" * 32, b"\xbb" * 32
START = STEP


def txid(n):
    return f"{n:064x}"


def beacon(r):
    return bytes([0xc0 + r]) * 32


def flipped(data, index=-1):
    out = bytearray(data)
    out[index] ^= 1
    return bytes(out)


def signed(r, value, *, time=STEP, seq=1, flags=1, descriptors=SERVED):
    """Signer r's root over leaves priced from `value`, with its openings."""
    leaves = [d.leaf(value + d.market_id, value + 1000, value - 5000, flags) for d in descriptors]
    tree = P.MarketTree(leaves)
    att = P.AttestationV3(KEYS[r - 1], time, tree.root, seq, beacon(r)).sign(SECRETS[r - 1])
    return att, {leaf.market_id: (leaf, tree.proof(leaf.market_id)) for leaf in leaves}


def coordinator():
    return K.QuorumCoordinator(KEYS, SERVED, chain_id=CHAIN, epoch=7)


def loaded(times):
    """A coordinator holding one observation per {signer: time}."""
    c = coordinator()
    for r, time in times.items():
        c.observe(r, *signed(r, 10_000 + r, time=time), beacon=beacon(r))
    return c


def checkpoint(step=STEP, fund=0, **changes):
    fields = dict(chain_id=CHAIN, committee_hash=Q.committee_digest(KEYS), epoch=7, step=step,
                  anchors=(Q.Anchor(0, fund), Q.Anchor(22, fund, 70 * F.E8, 72 * F.E8)))
    return Q.Checkpoint(**(fields | changes))


def make_pool(n=64, **kw):
    return U.BeaconPool([(txid(i), 0, PROGRAM) for i in range(n)], START, **kw)


class BeaconPool(unittest.TestCase):
    def test_size_floor(self):
        self.assertEqual((U.MIN_POOL, U.TAU_ROT), (64, 180))
        self.assertRaises(ValueError, make_pool, 63)
        self.assertEqual(len(make_pool(64).coins(U.ACTIVE)), 64)
        self.assertEqual(len(make_pool(4, min_size=4, batches=2).coins()), 4)
        self.assertRaises(ValueError, make_pool, 3, min_size=4, batches=2)
        for size in (0, -1, True, 1.5):
            self.assertRaises(ValueError, make_pool, 64, min_size=size)
        # Repeating a coin cannot satisfy the floor.
        coins = [(txid(i), 0, PROGRAM) for i in range(63)]
        self.assertRaises(ValueError, U.BeaconPool, coins + coins[:1], START)

    def test_strict_inputs(self):
        good = [(txid(i), 0, PROGRAM) for i in range(64)]
        for bad in ((txid(99).upper().replace("0", "A"), 0, PROGRAM), (b"\x00" * 32, 0, PROGRAM),
                    (txid(99)[1:], 0, PROGRAM), (txid(99), -1, PROGRAM), (txid(99), 2**32, PROGRAM),
                    (txid(99), 0, bytes(32)), (txid(99), 0, bytes(31))):
            self.assertRaises(ValueError, U.BeaconPool, good + [bad], START)
        for kw in (dict(batches=1), dict(batches=65), dict(tau_rot=1), dict(tau_rot=5, batches=6)):
            self.assertRaises(ValueError, make_pool, **kw)
        self.assertRaises(ValueError, U.BeaconPool, good, -1)

    def test_staggered_offsets(self):
        pool = make_pool()
        offsets = {}
        for coin in pool.coins():
            offsets.setdefault(coin.batch, set()).add(coin.due - START)
        self.assertEqual(offsets, {b: {30 * (b + 1)} for b in range(6)})
        sizes = [sum(c.batch == b for c in pool.coins()) for b in range(6)]
        self.assertEqual(sizes, [11, 11, 11, 11, 10, 10])
        uneven = make_pool(batches=7)
        self.assertEqual(len({c.due for c in uneven.coins()}), 7)
        self.assertEqual(max(c.due for c in uneven.coins()), START + 180)
        shuffled = U.BeaconPool([(txid(i), 0, PROGRAM) for i in reversed(range(64))], START)
        self.assertEqual(shuffled.coins(), pool.coins())

    def test_deterministic_lease_release_commit(self):
        a, b = make_pool(), make_pool()
        lease = a.lease(PROGRAM, 3, START)
        self.assertEqual(lease, b.lease(PROGRAM, 3, START))
        # Batch 5 rotates last and its lowest outpoint is coin 5.
        self.assertEqual((lease.outpoint, lease.expires), ((txid(5), 0), START + 180))
        self.assertEqual((lease.input_index, lease.output_index), (3, 6))
        self.assertEqual(a.coin(lease.outpoint).state, U.LEASED)
        a.release(lease)
        self.assertEqual(a.coins(), make_pool().coins())
        self.assertRaises(ValueError, a.release, lease)
        self.assertRaises(ValueError, a.commit, lease, txid(500))
        again = a.lease(PROGRAM, 1, START)
        self.assertEqual(again.outpoint, lease.outpoint)
        self.assertRaises(ValueError, a.release, lease)    # a stale handle on the same coin
        new = a.commit(again, txid(500))
        self.assertEqual((new.outpoint, new.program, new.state),
                         ((txid(500), 2), PROGRAM, U.ACTIVE))
        old = a.coin(again.outpoint)
        self.assertEqual((old.state, new.batch, new.due), (U.SPENT, old.batch, old.due))
        self.assertEqual(len(a.coins(U.ACTIVE)), 64)
        self.assertRaises(ValueError, a.commit, again, txid(501))
        self.assertRaises(ValueError, a.recreated, again.outpoint, txid(501), 1)
        for index in (0, 6, True):
            self.assertRaises(ValueError, a.lease, PROGRAM, index, START)

    def test_no_double_lease_and_exhaustion(self):
        pool = make_pool()
        leases = [pool.lease(PROGRAM, 1 + i % 5, START) for i in range(64)]
        self.assertEqual(len({x.outpoint for x in leases}), 64)
        before = pool.coins()
        self.assertRaises(U.PoolExhausted, pool.lease, PROGRAM, 1, START)
        self.assertEqual(pool.coins(), before)
        pool.release(leases[10])
        self.assertEqual(pool.lease(PROGRAM, 1, START).outpoint, leases[10].outpoint)
        self.assertRaises(U.PoolExhausted, pool.lease, PROGRAM, 1, START)
        self.assertRaises(U.PoolExhausted, make_pool().lease, NEXT, 1, START)
        # Coins already due for rotation are not offered either.
        self.assertRaises(U.PoolExhausted, make_pool().lease, PROGRAM, 1, START + 180)

    def test_failed_commit_changes_nothing(self):
        pool = make_pool()
        lease = pool.lease(PROGRAM, 1, START)
        pool.commit(lease, txid(900))
        second = pool.lease(PROGRAM, 1, START)
        before = pool.coins()
        for bad in (txid(900), "zz", None):    # a known successor, then malformed ids
            self.assertRaises(ValueError, pool.commit, second, bad)
        self.assertEqual(pool.coins(), before)
        pool.release(second)

    def test_rotation_across_tau(self):
        pool = make_pool()
        self.assertEqual(pool.due(START + 29), ())
        self.assertEqual(pool.begin_rotation(START + 29), ())
        moved = set()
        for batch in range(6):
            now = START + 30 * (batch + 1)
            coins = pool.begin_rotation(now)
            self.assertEqual({(c.batch, c.due, c.state) for c in coins}, {(batch, now, U.ROTATING)})
            self.assertEqual(pool.due(now), ())
            for i, coin in enumerate(coins):
                new = pool.rotated(coin.outpoint, txid(1000 + batch), i, NEXT, now + 10)
                self.assertEqual((new.outpoint, new.program, new.due),
                                 ((txid(1000 + batch), 2 * i), NEXT, now + 180))
                self.assertEqual(pool.coin(coin.outpoint).state, U.SPENT)
                moved.add(coin.outpoint)
        self.assertEqual(len(moved), 64)
        self.assertEqual({c.program for c in pool.coins(U.ACTIVE)}, {NEXT})
        self.assertEqual({c.batch for c in pool.due(START + 210)}, {0})
        pool.drop_spent()
        self.assertEqual(len(pool.coins()), 64)

    def test_late_rotation_keeps_the_stagger(self):
        pool = make_pool()
        late = START + 400
        due = pool.due(late)
        self.assertEqual(len(due), 64)
        self.assertEqual([c.due for c in due], sorted(c.due for c in due))
        for batch in range(6):
            coins = pool.begin_rotation(late)
            self.assertEqual({c.batch for c in coins}, {batch})
            for i, coin in enumerate(coins):
                pool.rotated(coin.outpoint, txid(2000 + batch), i, NEXT, late)
        dues = {c.batch: c.due for c in pool.coins(U.ACTIVE)}
        self.assertEqual(len(set(dues.values())), 6)
        for batch, when in dues.items():
            self.assertTrue(late < when <= late + 180)
            self.assertEqual((when - START - 30 * (batch + 1)) % 180, 0)

    def test_rotation_refusals_and_abort(self):
        pool = make_pool()
        coin = pool.coins()[0]
        self.assertRaises(ValueError, pool.rotated, coin.outpoint, txid(700), 0, NEXT, START + 30)
        self.assertRaises(ValueError, pool.abort_rotation, coin.outpoint)
        first, second, *_ = pool.begin_rotation(START + 30)
        for program in (PROGRAM, bytes(32), bytes(31)):
            self.assertRaises(ValueError, pool.rotated, first.outpoint, txid(700), 0, program,
                              START + 31)
        pool.abort_rotation(second.outpoint)
        self.assertEqual([c.outpoint for c in pool.due(START + 31)], [second.outpoint])
        pool.rotated(first.outpoint, txid(700), 0, NEXT, START + 31)
        # A program once left is never returned to.
        again = next(c for c in pool.begin_rotation(START + 210) if c.program == NEXT)
        self.assertRaises(ValueError, pool.rotated, again.outpoint, txid(701), 0, PROGRAM,
                          START + 211)

    def test_leases_and_outside_spends_during_rotation(self):
        pool = make_pool(2, min_size=2, batches=2)
        kept, lapsed = pool.lease(PROGRAM, 1, START), pool.lease(PROGRAM, 2, START)
        self.assertEqual(lapsed.expires, START + 90)
        self.assertEqual([c.outpoint for c in pool.begin_rotation(START + 90)], [lapsed.outpoint])
        self.assertRaises(ValueError, pool.commit, lapsed, txid(800))
        self.assertEqual(pool.coin(kept.outpoint).state, U.LEASED)
        # Anyone may recreate a coin. The rotation stays due at its old time.
        new = pool.recreated(lapsed.outpoint, txid(801), 2)
        self.assertEqual((new.state, new.due), (U.ACTIVE, START + 90))
        self.assertEqual(pool.due(START + 90), (new,))
        pool.recreated(kept.outpoint, txid(802), 1)
        self.assertRaises(ValueError, pool.release, kept)


class Bundles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.honest = {r: signed(r, 10_000 + r) for r in range(1, 8)}
        cls.low = {r: signed(r, 6000, flags=2) for r in range(1, 8)}
        cls.high = {r: signed(r, 10**15, flags=2) for r in range(1, 8)}

    def test_every_subset_with_two_byzantine_signers(self):
        self.assertEqual(len(SUBSETS), 21)
        for bad in PAIRS:
            for forged in (self.low, self.high):
                c = coordinator()
                honest = [r for r in range(1, 8) if r not in bad]
                for r in range(1, 8):
                    c.observe(r, *(forged if r in bad else self.honest)[r], beacon=beacon(r))
                for group in SUBSETS:
                    b = c.bundle(group, time_floor=STEP)
                    self.assertEqual(b.indices, group)
                    for mid, leaf in zip(IDS, b.medians, strict=True):
                        self.assertEqual((leaf.market_id, leaf.flags), (mid, 1))
                        for field in ("mark", "twap60", "i_fund"):
                            real = [getattr(self.honest[r][1][mid][0], field) for r in honest]
                            self.assertTrue(min(real) <= getattr(leaf, field) <= max(real))

    def test_every_pair_offline(self):
        for offline in PAIRS:
            c = coordinator()
            online = tuple(r for r in range(1, 8) if r not in offline)
            for i, r in enumerate(online):
                self.assertIsNone(c.assemble(time_floor=STEP))
                c.observe(r, *self.honest[r], beacon=beacon(r))
            b = c.assemble(time_floor=STEP)
            self.assertEqual(b.indices, online)
            self.assertEqual(b.medians[0].mark, 10_000 + online[2])
            self.assertRaises(ValueError, c.bundle, sorted(online[:4] + offline[:1]),
                              time_floor=STEP)

    def test_componentwise_median(self):
        c = coordinator()
        marks, twaps, funds = (5, 1, 4, 2, 3), (10, 30, 20, 50, 40), (-1, -5, 0, 7, -3)
        for r, mark, twap, fund, flags in zip(range(1, 6), marks, twaps, funds, (1, 3, 3, 2, 0)):
            leaves = [d.leaf(mark, twap, fund, flags) for d in SERVED]
            tree = P.MarketTree(leaves)
            att = P.AttestationV3(KEYS[r - 1], STEP, tree.root, 1, beacon(r)).sign(SECRETS[r - 1])
            c.observe(r, att, {x.market_id: (x, tree.proof(x.market_id)) for x in leaves},
                      beacon=beacon(r))
        for d, leaf in zip(SERVED, c.bundle(range(1, 6), time_floor=0).medians, strict=True):
            self.assertEqual(leaf, d.leaf(3, 30, -1, 3))

    def test_signer_order(self):
        c = loaded(dict.fromkeys(range(1, 8), STEP))
        for bad in ((2, 1, 3, 4, 5), (1, 1, 2, 3, 4), (1, 2, 3, 4, 4), (5, 4, 3, 2, 1),
                    (1, 2, 3, 4), (1, 2, 3, 4, 5, 6), (0, 1, 2, 3, 4), (3, 4, 5, 6, 8),
                    (True, 2, 3, 4, 5), ()):
            self.assertRaises(ValueError, c.bundle, bad, time_floor=STEP)

    def test_pairwise_skew_and_time_floor(self):
        times = {1: STEP, 2: STEP + 60, 3: STEP + 120, 4: STEP + 30, 5: STEP + 1}
        c = loaded(times)
        self.assertEqual(c.bundle(range(1, 6), time_floor=STEP).indices, (1, 2, 3, 4, 5))
        self.assertRaises(ValueError, c.bundle, range(1, 6), time_floor=STEP + 1)
        self.assertIsNone(c.assemble(time_floor=STEP + 1))
        c = loaded(times | {3: STEP + 121})
        self.assertRaises(ValueError, c.bundle, range(1, 6), time_floor=STEP)
        self.assertIsNone(c.assemble(time_floor=STEP))

    def test_assemble_picks_fresh_and_survives_outliers(self):
        # Two far-future signers must not hide the five honest ones.
        c = loaded({1: STEP + 9000, 2: STEP, 3: STEP + 1, 4: STEP + 2, 5: STEP + 3,
                    6: STEP + 4, 7: STEP + 5000})
        self.assertEqual(c.assemble(time_floor=STEP).indices, (2, 3, 4, 5, 6))
        c = loaded({r: STEP + r for r in range(1, 8)})
        self.assertEqual(c.assemble(time_floor=STEP).indices, (3, 4, 5, 6, 7))

    def test_authentication(self):
        c = coordinator()
        att, openings = self.honest[1]
        ok = dict(beacon=beacon(1))
        forged = replace(att, signature=flipped(att.signature))
        other_root = replace(att, markets_root=bytes(32))
        leaf, proof = openings[0]
        for bad in ((2, att, openings), (0, att, openings), (8, att, openings),
                    (1, forged, openings), (1, replace(att, signature=b""), openings),
                    (1, other_root, openings), (1, att.message(), openings),
                    (1, att, {0: openings[0]}), (1, att, openings | {1: openings[0]}),
                    (1, att, openings | {0: openings[22]}), (1, att, openings | {0: leaf}),
                    (1, att, openings | {0: (replace(leaf, mark=leaf.mark + 1), proof)}),
                    (1, att, openings | {0: (leaf, proof[:-1])}), (1, att, list(openings))):
            self.assertRaises(ValueError, c.observe, *bad, **ok)
        self.assertRaises(ValueError, c.observe, 1, att, openings, beacon=beacon(2))
        self.assertRaises(ValueError, c.observe, 1, att, openings, beacon=None)
        # A properly signed leaf with another market's identity is still refused.
        alien = [replace(CATALOG[0], decimals=7), CATALOG[22]]
        self.assertRaises(ValueError, c.observe, 1, *signed(1, 10_000, descriptors=alien), **ok)
        c.observe(1, att, openings, **ok)
        self.assertRaises(ValueError, c.observe, 1, att, openings, **ok)
        self.assertRaises(ValueError, c.observe, 1, *signed(1, 1, seq=0), **ok)
        c.observe(1, *signed(1, 10_000, seq=2), **ok)

    def test_co_spend_slots_lease_from_the_pools(self):
        b = loaded(dict.fromkeys((1, 3, 4, 6, 7), STEP)).assemble(time_floor=STEP)
        slots = b.beacon_slots()
        self.assertEqual(slots, tuple((r, beacon(r), k, 2 * k) for k, r in
                                      enumerate((1, 3, 4, 6, 7), start=1)))
        for r, program, k, out in slots:
            pool = U.BeaconPool([(txid(i), 0, beacon(r)) for i in range(64)], START)
            lease = pool.lease(program, k, START)
            self.assertEqual(lease.output_index, out)
            self.assertEqual(pool.commit(lease, txid(600)).outpoint, (txid(600), out))

    def test_constructor(self):
        for committee, descriptors in ((KEYS[:6], SERVED), (KEYS[:6] + KEYS[:1], SERVED),
                                       (KEYS, ()), (KEYS, SERVED[::-1]), (KEYS, SERVED[:1] * 2)):
            self.assertRaises(ValueError, K.QuorumCoordinator, committee, descriptors,
                              chain_id=CHAIN, epoch=7)
        self.assertRaises(ValueError, K.QuorumCoordinator, KEYS, SERVED, chain_id=b"", epoch=7)


class StepCertificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cp, cls.rival = checkpoint(), checkpoint(fund=1)
        cls.votes = tuple(cls.cp.sign(s) for s in SECRETS)
        cls.rival_votes = tuple(cls.rival.sign(s) for s in SECRETS)

    def setUp(self):
        self.c = coordinator()
        self.c.begin_step(STEP)

    def test_formation_for_every_subset(self):
        for group in SUBSETS:
            c = coordinator()
            c.begin_step(STEP)
            for r in group[:4]:
                self.assertIsNone(c.submit_vote(self.cp, self.votes[r - 1]))
                self.assertIsNone(c.submit_vote(self.cp, self.votes[r - 1]))   # counted once
                self.assertIsNone(c.certified)
            cert = c.submit_vote(self.cp, self.votes[group[4] - 1])
            self.assertEqual({k for k, _ in cert.votes}, {KEYS[r - 1] for r in group})
            self.assertTrue(cert.verify(KEYS, chain_id=CHAIN, epoch=7, step=STEP, market_ids=IDS))
            self.assertEqual(Q.QuorumStepCert.decode(cert.encode()), cert)
            self.assertIs(c.cert_for(STEP + 60), cert)

    def test_conflicting_proposals(self):
        # Two faulty signers speak first. They cannot switch, nor block five others.
        for i in (0, 1):
            self.assertIsNone(self.c.submit_vote(self.rival, self.rival_votes[i]))
            with self.assertRaisesRegex(ValueError, "already voted"):
                self.c.submit_vote(self.cp, self.votes[i])
        for i in range(2, 6):
            self.assertIsNone(self.c.submit_vote(self.cp, self.votes[i]))
        cert = self.c.submit_vote(self.cp, self.votes[6])
        self.assertEqual(cert.checkpoint, self.cp)
        with self.assertRaisesRegex(ValueError, "already voted"):
            self.c.submit_vote(self.rival, self.rival_votes[6])
        self.assertIs(self.c.certified, cert)

    def test_late_votes_do_not_replace_the_certificate(self):
        for i in range(5):
            cert = self.c.submit_vote(self.cp, self.votes[i])
        self.assertIs(self.c.submit_vote(self.cp, self.votes[5]), cert)
        self.assertIsNone(self.c.submit_vote(self.rival, self.rival_votes[6]))
        self.assertIs(self.c.certified, cert)

    def test_invalid_votes(self):
        key, sig = self.votes[0]
        for vote in ((key, flipped(sig)), (KEYS[1], sig), self.votes[7], (key, sig[:-1]),
                     (key,), [key, sig], self.rival_votes[0], None):
            self.assertRaises(ValueError, self.c.submit_vote, self.cp, vote)
        self.assertRaises(ValueError, self.c.submit_vote, self.cp.message(), self.votes[0])
        for cp in (checkpoint(chain_id=b"\x01" * 32), checkpoint(epoch=8),
                   checkpoint(committee_hash=bytes(32)), checkpoint(STEP + 60),
                   checkpoint(anchors=self.cp.anchors[:1])):
            self.assertRaises(ValueError, self.c.submit_vote, cp, cp.sign(SECRETS[0]))
        # A forgery in a signer's name does not use up that signer's vote.
        self.assertIsNone(self.c.submit_vote(self.cp, self.votes[0]))
        fresh = coordinator()
        self.assertRaises(ValueError, fresh.submit_vote, self.cp, self.votes[0])

    def test_hold_and_advance(self):
        for i in range(5):
            first = self.c.submit_vote(self.cp, self.votes[i])
        # Minute two gets four votes: the certificate stands and authorizes nothing new.
        second = checkpoint(STEP + 60, fund=5)
        self.c.begin_step(STEP + 60)
        for s in SECRETS[:4]:
            self.assertIsNone(self.c.submit_vote(second, second.sign(s)))
        self.assertIs(self.c.certified, first)
        self.assertIsNone(self.c.cert_for(STEP + 120))
        self.assertIs(self.c.cert_for(STEP + 60), first)
        # Votes never carry over to a later minute, and minute two cannot resume.
        self.c.begin_step(STEP + 120)
        self.assertRaises(ValueError, self.c.submit_vote, second, second.sign(SECRETS[4]))
        for step in (STEP, STEP + 60, STEP + 120, STEP + 121):
            self.assertRaises(ValueError, self.c.begin_step, step)
        third = checkpoint(STEP + 120, fund=9)
        for s in SECRETS[2:6]:
            self.assertIsNone(self.c.submit_vote(third, third.sign(s)))
            self.assertIs(self.c.certified, first)
        cert = self.c.submit_vote(third, third.sign(SECRETS[6]))
        self.assertEqual((cert.checkpoint, self.c.certified), (third, cert))
        self.assertIs(self.c.cert_for(STEP + 180), cert)

    def test_market_state_steps_and_holds(self):
        state = F.MarketState(SERVED[0].leaf(100, 100, 3, 1))

        def advance(step):
            return state.advance(step, 1, price=10**8, cert=self.c.cert_for(step), committee=KEYS,
                                 samples=[(t, 100) for t in range(step - 55, step, 5)],
                                 chain_id=CHAIN, epoch=7, market_ids=IDS)
        self.assertEqual(advance(STEP + 60).leaf.i_fund, 3)
        for vote in self.votes[:5]:
            self.c.submit_vote(self.cp, vote)
        state = advance(STEP + 60)
        self.assertEqual(state.leaf.i_fund, F.base_funding(10**8, 0))
        self.assertEqual(advance(STEP + 120).leaf.i_fund, 0)    # held at the certified anchor


class Equivocations(unittest.TestCase):
    def setUp(self):
        self.d = K.EquivocationDetector(KEYS)
        self.root = P.AttestationV3(KEYS[0], STEP, b"\x01" * 32, 5, beacon(1)).sign(SECRETS[0])

    def resign(self, att, **changes):
        return replace(att, **changes, signature=b"").sign(SECRETS[0])

    def price(self, price=300, secret=SECRETS[0], **changes):
        fields = dict(key=A.xonly_pubkey(secret), base=b"\x11" * 32, quote=b"\x22" * 32,
                      price=price, precision=2, time=STEP)
        return A.AttestationV2(**(fields | changes)).sign(secret)

    def test_conflicting_roots(self):
        for changes, slashable in ((dict(markets_root=b"\x02" * 32), True),
                                   (dict(seq_no=6), False), (dict(beacon=beacon(2)), False),
                                   (dict(markets_root=b"\x02" * 32, seq_no=6), True)):
            d = K.EquivocationDetector(KEYS)
            other = self.resign(self.root, **changes)
            self.assertIsNone(d.observe_root(self.root))
            evidence = d.observe_root(other)
            self.assertEqual(evidence, K.Equivocation(
                K.ROOT, KEYS[0], ("time", STEP), (self.root.message(), self.root.signature),
                (other.message(), other.signature)))
            self.assertTrue(evidence.verify())
            self.assertEqual(evidence.bond_slashable, slashable)
            self.assertIsNone(d.observe_root(other))

    def test_sequence_reuse_across_times(self):
        other = self.resign(self.root, time=STEP + 60, markets_root=b"\x02" * 32)
        self.d.observe_root(self.root)
        evidence = self.d.observe_root(other)
        self.assertEqual((evidence.slot, evidence.bond_slashable), (("seq_no", 5), True))
        # The covenant needs two roots, so a reused sequence over one root is no conflict.
        d = K.EquivocationDetector(KEYS)
        d.observe_root(self.root)
        self.assertIsNone(d.observe_root(self.resign(self.root, time=STEP + 60)))

    def test_slashable_evidence_is_preferred(self):
        self.d.observe_root(self.root)
        self.d.observe_root(self.resign(self.root, time=STEP + 60, seq_no=6,
                                        markets_root=b"\x02" * 32))
        evidence = self.d.observe_root(self.resign(self.root, seq_no=6))
        self.assertEqual((evidence.slot, evidence.bond_slashable), (("seq_no", 6), True))

    def test_conflicting_votes(self):
        one, two = checkpoint(), checkpoint(fund=1)
        v1, v2 = one.sign(SECRETS[0]), two.sign(SECRETS[0])
        self.assertIsNone(self.d.observe_vote(one, v1))
        self.assertIsNone(self.d.observe_vote(one, v1))
        self.assertIsNone(self.d.observe_vote(two, two.sign(SECRETS[1])))
        evidence = self.d.observe_vote(two, v2)
        self.assertEqual(evidence, K.Equivocation(
            K.STEP, KEYS[0], ("t_prev", one.chain_id, one.committee_hash, STEP),
            (one.message(), v1[1]), (two.message(), v2[1])))
        self.assertTrue(evidence.verify() and evidence.bond_slashable)
        # Cross-epoch conflicting vote at the same (chain_id, committee_hash, step) is also slashable.
        other_epoch = checkpoint(epoch=one.epoch + 1)
        ev_epoch = self.d.observe_vote(other_epoch, other_epoch.sign(SECRETS[0]))
        self.assertIsNotNone(ev_epoch)
        self.assertEqual(ev_epoch.slot, ("t_prev", one.chain_id, one.committee_hash, STEP))
        self.assertTrue(ev_epoch.verify() and ev_epoch.bond_slashable)
        later = checkpoint(STEP + 60, fund=2)
        self.assertIsNone(self.d.observe_vote(later, later.sign(SECRETS[0])))

    def test_conflicting_prices(self):
        one, two = self.price(), self.price(310)
        self.assertIsNone(self.d.observe_price(one))
        evidence = self.d.observe_price(two)
        slot = ("price", one.base, one.quote, 2, STEP)
        self.assertEqual(evidence, K.Equivocation(K.PRICE, KEYS[0], slot,
                                                  (one.message(), one.signature),
                                                  (two.message(), two.signature)))
        self.assertTrue(evidence.verify() and evidence.bond_slashable)
        # The deployed bond's own rule agrees.
        self.assertIsNone(B.conflict(KEYS[0], one.to_dict(), two.to_dict()))

    def test_review_fix_regressions(self):
        # forget_before rebuilds _first from surviving messages sharing seq_no.
        d = K.EquivocationDetector(KEYS)
        m1 = self.root
        m2 = self.resign(self.root, time=STEP + 60)
        m3 = self.resign(self.root, time=STEP + 120, markets_root=b"\x02" * 32)
        self.assertIsNone(d.observe_root(m1))
        self.assertIsNone(d.observe_root(m2))
        d.forget_before(STEP + 60)
        ev = d.observe_root(m3)
        self.assertIsNotNone(ev)
        self.assertEqual((ev.slot, ev.bond_slashable), (("seq_no", 5), True))
        self.assertTrue(ev.verify())

        # Reused seq_no with same root and different beacon at different time is flagged.
        d2 = K.EquivocationDetector(KEYS)
        self.assertIsNone(d2.observe_root(m1))
        ev_beacon = d2.observe_root(self.resign(self.root, time=STEP + 60, beacon=beacon(2)))
        self.assertIsNotNone(ev_beacon)
        self.assertEqual((ev_beacon.slot, ev_beacon.bond_slashable), (("seq_no", 5), False))

        # Checkpoint votes for different epochs at the same (chain_id, committee_hash, step) conflict
        # to match on-chain SLASH_QC in seqdex/oracle-bond-v2.
        d3 = K.EquivocationDetector(KEYS)
        cp1 = checkpoint(STEP, fund=1)
        cp2 = K.Checkpoint(cp1.chain_id, cp1.committee_hash, cp1.epoch + 1, cp1.step, cp1.anchors)
        self.assertIsNone(d3.observe_vote(cp1, cp1.sign(SECRETS[0])))
        ev_cross = d3.observe_vote(cp2, cp2.sign(SECRETS[0]))
        self.assertIsNotNone(ev_cross)
        self.assertEqual(ev_cross.slot, ("t_prev", cp1.chain_id, cp1.committee_hash, STEP))
        self.assertTrue(ev_cross.verify() and ev_cross.bond_slashable)

        # QuorumCoordinator retains earlier certified steps for cert_for.
        c = K.QuorumCoordinator(KEYS, SERVED, chain_id=CHAIN, epoch=7)
        c.begin_step(STEP)
        for s in SECRETS[:5]:
            c.submit_vote(cp1, cp1.sign(s))
        cp_next = checkpoint(STEP + 60, fund=2)
        c.begin_step(STEP + 60)
        for s in SECRETS[:5]:
            c.submit_vote(cp_next, cp_next.sign(s))
        self.assertEqual(c.cert_for(STEP + 60).checkpoint, cp1)
        self.assertEqual(c.cert_for(STEP + 120).checkpoint, cp_next)

        # BeaconPool rejects initial due exceeding u32 range.
        coins = [(txid(i), 0, beacon(1)) for i in range(64)]
        with self.assertRaises(ValueError):
            U.BeaconPool(coins, 2**32 - 1)

    def test_compatible_messages(self):
        self.d.observe_root(self.root)
        self.d.observe_price(self.price())
        later = self.resign(self.root, time=STEP + 60, seq_no=6, markets_root=b"\x02" * 32)
        self.assertIsNone(self.d.observe_root(later))
        other = P.AttestationV3(KEYS[1], STEP, b"\x03" * 32, 5, beacon(2)).sign(SECRETS[1])
        self.assertIsNone(self.d.observe_root(other))
        for att in (self.price(310, time=STEP + 1), self.price(310, base=b"\x33" * 32),
                    self.price(310, quote=b"\x33" * 32), self.price(3100, precision=3),
                    self.price(310, secret=SECRETS[1]), self.price(beacon=beacon(1))):
            self.assertIsNone(self.d.observe_price(att))

    def test_identical_message_with_another_signature(self):
        self.d.observe_root(self.root)
        again = replace(self.root, signature=b"").sign(SECRETS[0], aux=b"\x01" * 32)
        self.assertNotEqual(again.signature, self.root.signature)
        self.assertIsNone(self.d.observe_root(again))
        self.d.observe_price(self.price())
        self.assertIsNone(self.d.observe_price(self.price().sign(SECRETS[0], b"\x01" * 32)))

    def test_forgeries_and_strangers(self):
        cp, rival = checkpoint(), checkpoint(fund=1)
        self.d.observe_root(self.root)
        self.d.observe_vote(cp, cp.sign(SECRETS[0]))
        self.d.observe_price(self.price())
        bad_price = self.price(310)
        bad_price.signature = flipped(bad_price.signature)
        unsigned = self.price(320)
        unsigned.signature = b""
        for root in (replace(self.root, markets_root=b"\x02" * 32),
                     replace(self.root, signature=flipped(self.root.signature)),
                     replace(self.root, seq_no=9, signature=b""), self.root.message()):
            self.assertRaises(ValueError, self.d.observe_root, root)
        for vote in (cp.sign(SECRETS[0]), (KEYS[0], rival.sign(SECRETS[1])[1]),
                     rival.sign(SECRETS[7]), (KEYS[0], b"")):
            self.assertRaises(ValueError, self.d.observe_vote, rival, vote)
        for att in (bad_price, unsigned, self.price(310, secret=SECRETS[7]), None):
            self.assertRaises(ValueError, self.d.observe_price, att)
        # A refused forgery leaves no trace: the real messages still do not conflict,
        # and a forgery seen first does not hide the real conflict.
        self.assertIsNone(self.d.observe_root(self.root))
        self.assertIsNotNone(self.d.observe_price(self.price(310)))
        for signers in ((), (bytes(32),), (b"",)):
            self.assertRaises(ValueError, K.EquivocationDetector, signers)

    def test_evidence_checks_both_signatures(self):
        self.d.observe_root(self.root)
        e = self.d.observe_root(self.resign(self.root, markets_root=b"\x02" * 32))
        for bad in (replace(e, first=(e.first[0], flipped(e.first[1]))),
                    replace(e, second=(e.second[0], flipped(e.second[1]))),
                    replace(e, second=(flipped(e.second[0]), e.second[1])),
                    replace(e, second=e.first), replace(e, key=KEYS[1]), replace(e, kind=K.PRICE),
                    replace(e, kind="other"), replace(e, slot=("time", STEP + 1)),
                    replace(e, slot=("seq_no", 6)), replace(e, first=(b"", b"")),
                    replace(e, first=None)):
            self.assertFalse(bad.verify())
        self.assertTrue(replace(e, first=e.second, second=e.first).verify())

    def test_forget_before(self):
        self.d.observe_root(self.root)
        other = self.resign(self.root, markets_root=b"\x02" * 32)
        self.d.forget_before(STEP)
        self.assertIsNotNone(self.d.observe_root(other))
        self.d.forget_before(STEP + 1)
        self.assertIsNone(self.d.observe_root(other))

    def test_conflicting_proposals(self):
        one, two = checkpoint(), checkpoint(fund=1)
        p1 = Q.CheckpointProposal(KEYS[0], b"\x11" * 32, 1, one).sign(SECRETS[0])
        p2 = Q.CheckpointProposal(KEYS[0], b"\x22" * 32, 1, two).sign(SECRETS[0])
        self.assertIsNone(self.d.observe_proposal(p1))
        self.assertIsNone(self.d.observe_proposal(replace(p1, signature=b"").sign(SECRETS[0], b"\x05" * 32)))
        self.assertIsNone(self.d.observe_proposal(
            Q.CheckpointProposal(KEYS[1], b"\x22" * 32, 1, two).sign(SECRETS[1])))
        evidence = self.d.observe_proposal(p2)
        slot = ("proposal", one.chain_id, one.committee_hash, STEP)
        self.assertEqual(evidence, K.Equivocation(
            K.PROPOSAL, KEYS[0], slot, (p1.message(), p1.signature), (p2.message(), p2.signature)))
        self.assertTrue(evidence.verify())
        self.assertFalse(evidence.bond_slashable)
        # Cross-epoch double proposal for the same slot is also caught.
        d2 = K.EquivocationDetector(KEYS)
        p_epoch = Q.CheckpointProposal(KEYS[0], b"\x11" * 32, 1, checkpoint(epoch=8)).sign(SECRETS[0])
        self.assertIsNone(d2.observe_proposal(p1))
        ev_epoch = d2.observe_proposal(p_epoch)
        self.assertIsNotNone(ev_epoch)
        self.assertEqual(ev_epoch.slot, slot)
        self.assertTrue(ev_epoch.verify())
        # Forgeries and untracked keys are refused without poisoning the slot.
        for bad in (replace(p2, signature=flipped(p2.signature)),
                    replace(p2, signature=b""),
                    Q.CheckpointProposal(ALL_KEYS[7], b"\x11" * 32, 1, one).sign(SECRETS[7]),
                    None):
            self.assertRaises(ValueError, d2.observe_proposal, bad)


def _live_proposal(r, step, *, seq, spot_bps=0, fut_bps=0, premium_e8=0, roll_seconds=0,
                   cycle=0, cert=None):
    """Realistic Format 3 root, openings, leaves, anchors and signed proposal for signer r."""
    btc_idx = 100_000 * F.E8 * (10_000 + spot_bps) // 10_000
    f1 = 70 * F.E8 * (10_000 + fut_bps) // 10_000
    f2 = 72 * F.E8 * (10_000 + fut_bps) // 10_000
    if cert is None:
        btc_state = F.MarketState(SERVED[0].leaf(btc_idx, btc_idx, 0, 1)).advance(
            step, 1, price=btc_idx, premium_e8=premium_e8,
            samples=[(t, F.mark_price(btc_idx, premium_e8)) for t in range(step - 55, step, 5)],
        )
        wti_idx = F.futures_index(f1, f2, roll_seconds)
        wti_state = F.MarketState(SERVED[1].leaf(wti_idx, wti_idx, 0, 1), roll_seconds, cycle=cycle).advance(
            step, 1, futures=(f1, f2), open_seconds=roll_seconds, premium_e8=premium_e8, cycle=cycle,
            samples=[(t, F.mark_price(wti_idx, premium_e8)) for t in range(step - 55, step, 5)],
        )
    else:
        quorum = dict(cert=cert, committee=KEYS, chain_id=CHAIN, epoch=7, market_ids=IDS)
        btc_state = F.MarketState(SERVED[0].leaf(btc_idx, btc_idx, 0, 1)).advance(
            step, 1, price=btc_idx, premium_e8=premium_e8,
            samples=[(t, F.mark_price(btc_idx, premium_e8)) for t in range(step - 55, step, 5)],
            **quorum,
        )
        wti_idx = F.futures_index(f1, f2, roll_seconds)
        wti_state = F.MarketState(SERVED[1].leaf(wti_idx, wti_idx, 0, 1)).advance(
            step, 1, futures=(f1, f2), open_seconds=roll_seconds, premium_e8=premium_e8, cycle=cycle,
            samples=[(t, F.mark_price(wti_idx, premium_e8)) for t in range(step - 55, step, 5)],
            **quorum,
        )
    leaves = (btc_state.leaf, wti_state.leaf)
    anchors = (
        Q.Anchor(0, btc_state.leaf.i_fund, 0, 0, btc_state.premium_e8, 0, 0),
        Q.Anchor(22, wti_state.leaf.i_fund, f1, f2, wti_state.premium_e8, wti_state.roll_seconds,
                 wti_state.cycle),
    )
    tree = P.MarketTree(leaves)
    att = P.AttestationV3(KEYS[r - 1], step, tree.root, seq, beacon(r)).sign(SECRETS[r - 1])
    openings = {leaf.market_id: (leaf, tree.proof(leaf.market_id)) for leaf in leaves}
    cp = Q.Checkpoint(CHAIN, Q.committee_digest(KEYS), 7, step, anchors)
    prop = Q.CheckpointProposal(KEYS[r - 1], tree.root, seq, cp).sign(SECRETS[r - 1])
    return prop, att, openings, {x.market_id: x for x in leaves}, {a.market_id: a for a in anchors}


class Proposals(unittest.TestCase):
    def test_five_of_seven_converge_across_minutes_with_differing_live_feeds(self):
        spreads = {1: -25, 2: -12, 3: 0, 4: 11, 5: 24, 6: -8, 7: 17}
        premiums = {1: -4_000, 2: -1_500, 3: 500, 4: 2_500, 5: 6_000, 6: 0, 7: 3_000}
        # Five online signers (two offline) run two consecutive minutes with roll progress.
        online = (1, 2, 4, 5, 7)
        coordinators = {r: coordinator() for r in online}
        prev_cert = None
        for idx, (step, roll_s) in enumerate(((STEP, 600), (STEP + 60, 660)), start=1):
            built = {
                r: _live_proposal(r, step, seq=idx, spot_bps=spreads[r], fut_bps=spreads[r] // 2,
                                  premium_e8=premiums[r], roll_seconds=roll_s, cert=prev_cert)
                for r in online
            }
            chosen_cps = set()
            for verifier in online:
                c = coordinators[verifier]
                c.begin_step(step)
                _, _, _, local_leaves, local_anchors = built[verifier]
                for sender in online:
                    prop, att, openings, _, _ = built[sender]
                    c.submit_proposal(prop, att, openings, beacon=beacon(sender),
                                      local_leaves=local_leaves, local_anchors=local_anchors,
                                      max_deviation_bps=100)
                # Rank 0 may be one of the two offline signers; advancing max_rank finds the
                # highest-priority online slot leader deterministically on every verifier.
                chosen = None
                for rank in range(7):
                    chosen = c.select_proposal(max_rank=rank)
                    if chosen is not None:
                        break
                self.assertIsNotNone(chosen)
                chosen_cps.add(chosen.checkpoint)
                self.assertIsNotNone(c.median_proposal())
            self.assertEqual(len(chosen_cps), 1)
            (agreed_cp,) = chosen_cps
            votes = tuple(agreed_cp.sign(SECRETS[r - 1]) for r in online)
            certs = []
            for verifier in online:
                c = coordinators[verifier]
                for v in votes:
                    cert = c.submit_vote(agreed_cp, v)
                self.assertIsNotNone(cert)
                certs.append(cert.encode())
            # All five signers produce the exact same QuorumStepCert wire bytes.
            self.assertEqual(len(set(certs)), 1)
            prev_cert = Q.QuorumStepCert.decode(certs[0])
            self.assertTrue(prev_cert.verify(KEYS, chain_id=CHAIN, epoch=7, step=step, market_ids=IDS))

    def test_out_of_bounds_and_manipulated_proposals_are_rejected(self):
        c = coordinator()
        c.begin_step(STEP)
        leader = c.leader(0)
        follower = c.leader(1)
        _, _, _, local_leaves, local_anchors = _live_proposal(follower, STEP, seq=1, spot_bps=5)

        # 1. Price, futures leg, TWAP and premium deviations beyond max_deviation_bps (100 bps).
        for bad_kw in (dict(spot_bps=150), dict(fut_bps=150), dict(premium_e8=1_500_000),
                       dict(roll_seconds=60)):
            prop, att, openings, _, _ = _live_proposal(leader, STEP, seq=1, **bad_kw)
            self.assertRaises(ValueError, K.verify_proposal, prop, att, openings,
                              committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP,
                              local_leaves=local_leaves, local_anchors=local_anchors,
                              beacon=beacon(leader), max_deviation_bps=100)

        # 2. Manipulated funding in anchor disagreeing with leaf or certified step.
        prop, att, openings, _, _ = _live_proposal(leader, STEP, seq=1, spot_bps=10)
        bad_cp = replace(prop.checkpoint, anchors=(
            replace(prop.checkpoint.anchors[0], i_fund=prop.checkpoint.anchors[0].i_fund + 1),
            prop.checkpoint.anchors[1],
        ))
        bad_prop = Q.CheckpointProposal(KEYS[leader - 1], att.markets_root, 1, bad_cp).sign(
            SECRETS[leader - 1])
        self.assertRaises(ValueError, K.verify_proposal, bad_prop, att, openings,
                          committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP,
                          local_leaves=local_leaves, local_anchors=local_anchors)

        # 3. Closed 24/7 crypto market in Format 3 leaf is rejected even without local reference.
        closed_btc = SERVED[0].leaf(100_000 * F.E8, 100_000 * F.E8, 0, 0)
        wti_leaf = openings[22][0]
        bad_tree = P.MarketTree((closed_btc, wti_leaf))
        bad_att = P.AttestationV3(KEYS[leader - 1], STEP, bad_tree.root, 1, beacon(leader)).sign(
            SECRETS[leader - 1])
        bad_openings = {0: (closed_btc, bad_tree.proof(0)), 22: (wti_leaf, bad_tree.proof(22))}
        closed_prop = Q.CheckpointProposal(KEYS[leader - 1], bad_tree.root, 1, prop.checkpoint).sign(
            SECRETS[leader - 1])
        self.assertRaisesRegex(ValueError, "cannot close", K.verify_proposal, closed_prop, bad_att,
                               bad_openings, committee=KEYS, descriptors=SERVED, chain_id=CHAIN,
                               epoch=7, step=STEP)

        # 4. Timestamp mismatch, non-monotonic seq_no, wrong beacon and broken Merkle proof.
        wrong_time = P.AttestationV3(KEYS[leader - 1], STEP + 60, att.markets_root, 1,
                                     beacon(leader)).sign(SECRETS[leader - 1])
        self.assertRaisesRegex(ValueError, "time", K.verify_proposal, prop, wrong_time, openings,
                               committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP)
        self.assertRaisesRegex(ValueError, "non-monotonic", K.verify_proposal, prop, att, openings,
                               committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP,
                               last_seq_no=1)
        self.assertRaises(ValueError, K.verify_proposal, prop, att, openings,
                          committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP,
                          beacon=beacon(follower))
        tampered_openings = openings | {0: (openings[0][0], (bytes(32),) * 8)}
        self.assertRaisesRegex(ValueError, "invalid opening", K.verify_proposal, prop, att,
                               tampered_openings, committee=KEYS, descriptors=SERVED, chain_id=CHAIN,
                               epoch=7, step=STEP)

    def test_leader_rotation_and_equivocator_disqualification(self):
        c = coordinator()
        c.begin_step(STEP)
        r0, r1, r2 = c.leader(0), c.leader(1), c.leader(2)
        p0, a0, o0, _, _ = _live_proposal(r0, STEP, seq=1, spot_bps=0)
        p1, a1, o1, _, _ = _live_proposal(r1, STEP, seq=1, spot_bps=10)
        p2, a2, o2, _, _ = _live_proposal(r2, STEP, seq=1, spot_bps=-10)

        # When r0 is offline, max_rank=0 waits and max_rank=1 rotates to r1.
        c.submit_proposal(p1, a1, o1, beacon=beacon(r1))
        c.submit_proposal(p2, a2, o2, beacon=beacon(r2))
        self.assertIsNone(c.select_proposal(max_rank=0))
        self.assertEqual(c.select_proposal(max_rank=1), p1)

        # Two Byzantine votes for r1 cannot displace an honest r0 once r0 arrives.
        c.submit_proposal(p0, a0, o0, beacon=beacon(r0))
        for voter in (r1, r2):
            c.submit_vote(p1.checkpoint, p1.checkpoint.sign(SECRETS[voter - 1]))
        self.assertEqual(c.select_proposal(max_rank=1), p0)

        # A forged second proposal in r0's name does not disqualify r0.
        rival0, ra0, ro0, _, _ = _live_proposal(r0, STEP, seq=2, spot_bps=15)
        forged = replace(rival0, signature=flipped(rival0.signature))
        self.assertRaises(ValueError, c.submit_proposal, forged, ra0, ro0, beacon=beacon(r0))
        self.assertEqual(c.select_proposal(max_rank=1), p0)

        # A genuine double-signed proposal by r0 disqualifies r0 and rotates to r1.
        with self.assertRaisesRegex(ValueError, "already proposed"):
            c.submit_proposal(rival0, ra0, ro0, beacon=beacon(r0))
        self.assertIsNone(c.select_proposal(max_rank=0))
        self.assertEqual(c.select_proposal(max_rank=1), p1)

        # Once >= 3 non-equivocating signers vote for r1, even max_rank=0 coalesces onto r1.
        r3 = c.leader(3)
        c.submit_vote(p1.checkpoint, p1.checkpoint.sign(SECRETS[r3 - 1]))
        self.assertEqual(c.select_proposal(max_rank=0), p1)

    def test_byzantine_leader_funding_and_spread_manipulation_rejected(self):
        c = coordinator()
        c.begin_step(STEP)
        leader = c.leader(0)
        follower = c.leader(1)
        _, _, _, local_leaves, local_anchors = _live_proposal(
            follower, STEP, seq=1, spot_bps=0, fut_bps=0, premium_e8=0)

        # H1: True premium is 0, so proposing +-100,000 keeps mark within +-10 bps (well inside
        # 100 bps mark tolerance) while saturating funding at +-50,000. Honest signers reject both.
        for bad_prem in (100_000, -100_000):
            prop, att, openings, _, _ = _live_proposal(
                leader, STEP, seq=1, spot_bps=0, fut_bps=0, premium_e8=bad_prem)
            self.assertLessEqual(
                abs(openings[0][0].mark - local_leaves[0].mark) * 10_000,
                local_leaves[0].mark * 100,
            )
            self.assertRaisesRegex(
                ValueError, "premium deviates", K.verify_proposal, prop, att, openings,
                committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP,
                local_leaves=local_leaves, local_anchors=local_anchors,
                beacon=beacon(leader), max_deviation_bps=100,
            )
            # Even if max_premium_e8 is widened, the tight funding-rate bound rejects saturation.
            self.assertRaisesRegex(
                ValueError, "funding rate deviates", K.verify_proposal, prop, att, openings,
                committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP,
                local_leaves=local_leaves, local_anchors=local_anchors,
                beacon=beacon(leader), max_deviation_bps=100, max_premium_e8=200_000,
            )

        # Also test at an accruing certified step (STEP + 60) and verify funding increment bound.
        p0, _, _, _, _ = _live_proposal(leader, STEP, seq=1, premium_e8=0)
        cert0 = Q.QuorumStepCert(p0.checkpoint, tuple(p0.checkpoint.sign(s) for s in SECRETS[:5]))
        _, _, _, local_leaves2, local_anchors2 = _live_proposal(
            follower, STEP + 60, seq=2, premium_e8=0, cert=cert0)
        for bad_prem in (100_000, -100_000):
            prop2, att2, open2, _, _ = _live_proposal(
                leader, STEP + 60, seq=2, premium_e8=bad_prem, cert=cert0)
            self.assertRaises(
                ValueError, K.verify_proposal, prop2, att2, open2,
                committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP + 60,
                local_leaves=local_leaves2, local_anchors=local_anchors2, cert=cert0,
                beacon=beacon(leader), max_deviation_bps=100,
            )

        # H1: Manipulating f2 - f1 futures spread within 100 bps individual leg bounds is rejected.
        f1_skew = 70 * F.E8 * 9_940 // 10_000
        f2_skew = 72 * F.E8 * 10_060 // 10_000
        btc_state = F.MarketState(SERVED[0].leaf(100_000 * F.E8, 100_000 * F.E8, 0, 1)).advance(
            STEP, 1, price=100_000 * F.E8,
            samples=[(t, 100_000 * F.E8) for t in range(STEP - 55, STEP, 5)],
        )
        wti_idx = F.futures_index(f1_skew, f2_skew, 0)
        wti_state = F.MarketState(SERVED[1].leaf(wti_idx, wti_idx, 0, 1)).advance(
            STEP, 1, futures=(f1_skew, f2_skew), open_seconds=0,
            samples=[(t, wti_idx) for t in range(STEP - 55, STEP, 5)],
        )
        skew_leaves = (btc_state.leaf, wti_state.leaf)
        skew_tree = P.MarketTree(skew_leaves)
        skew_att = P.AttestationV3(KEYS[leader - 1], STEP, skew_tree.root, 1,
                                   beacon(leader)).sign(SECRETS[leader - 1])
        skew_openings = {x.market_id: (x, skew_tree.proof(x.market_id)) for x in skew_leaves}
        skew_cp = Q.Checkpoint(
            CHAIN, Q.committee_digest(KEYS), 7, STEP,
            (Q.Anchor(0, 0, 0, 0, 0, 0, 0), Q.Anchor(22, 0, f1_skew, f2_skew, 0, 0, 0)),
        )
        skew_prop = Q.CheckpointProposal(KEYS[leader - 1], skew_tree.root, 1,
                                         skew_cp).sign(SECRETS[leader - 1])
        self.assertRaisesRegex(
            ValueError, "futures spread deviates", K.verify_proposal,
            skew_prop, skew_att, skew_openings,
            committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP,
            local_leaves=local_leaves, local_anchors=local_anchors,
            beacon=beacon(leader), max_deviation_bps=100,
        )

    def test_older_certificate_hold_and_closed_market_frozen_mark(self):
        leader, follower = 1, 2
        p0, _, _, _, _ = _live_proposal(leader, STEP, seq=1, roll_seconds=600)
        cert0 = Q.QuorumStepCert(p0.checkpoint, tuple(p0.checkpoint.sign(s) for s in SECRETS[:5]))

        # C1: At STEP + 120 with cert0 from STEP (< step - 60), holding cert0 passes while
        # attempting to accrue funding or advance roll_seconds from cert0 is rejected.
        prop_hold, att_hold, open_hold, leaves_hold, anchors_hold = _live_proposal(
            leader, STEP + 120, seq=2, roll_seconds=600)
        K.verify_proposal(
            prop_hold, att_hold, open_hold,
            committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP + 120,
            local_leaves=leaves_hold, local_anchors=anchors_hold, cert=cert0,
            beacon=beacon(leader), max_deviation_bps=100,
        )
        accrued_fund = F.base_funding(100_000 * F.E8, 0)
        bad_leaf0 = replace(open_hold[0][0], i_fund=accrued_fund)
        bad_tree = P.MarketTree((bad_leaf0, open_hold[22][0]))
        bad_att = P.AttestationV3(KEYS[leader - 1], STEP + 120, bad_tree.root, 2,
                                  beacon(leader)).sign(SECRETS[leader - 1])
        bad_open = {0: (bad_leaf0, bad_tree.proof(0)),
                    22: (open_hold[22][0], bad_tree.proof(22))}
        bad_cp = replace(prop_hold.checkpoint, anchors=(
            replace(prop_hold.checkpoint.anchors[0], i_fund=accrued_fund),
            prop_hold.checkpoint.anchors[1],
        ))
        bad_prop = Q.CheckpointProposal(KEYS[leader - 1], bad_tree.root, 2,
                                        bad_cp).sign(SECRETS[leader - 1])
        self.assertRaisesRegex(
            ValueError, "held funding disagrees", K.verify_proposal,
            bad_prop, bad_att, bad_open,
            committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP + 120,
            local_leaves=leaves_hold, local_anchors=anchors_hold, cert=cert0,
            beacon=beacon(leader), max_deviation_bps=100,
        )

        # M2: At STEP + 60, market 22 (WTI) is closed (flags=0) and preserves cert0's anchor,
        # while follower's frozen local mark/TWAP for market 22 differs by 500 bps (> 100 bps).
        quorum = dict(cert=cert0, committee=KEYS, chain_id=CHAIN, epoch=7, market_ids=IDS)
        btc_l = F.MarketState(SERVED[0].leaf(100_000 * F.E8, 100_000 * F.E8, 0, 1)).advance(
            STEP + 60, 1, price=100_000 * F.E8,
            samples=[(t, 100_000 * F.E8) for t in range(STEP + 5, STEP + 60, 5)],
            **quorum,
        ).leaf
        closed_leader_wti = SERVED[1].leaf(70 * F.E8, 70 * F.E8, 0, 0)
        closed_local_wti = SERVED[1].leaf(665 * F.E8 // 10, 665 * F.E8 // 10, 0, 0)
        c_tree = P.MarketTree((btc_l, closed_leader_wti))
        c_att = P.AttestationV3(KEYS[leader - 1], STEP + 60, c_tree.root, 2,
                                beacon(leader)).sign(SECRETS[leader - 1])
        c_open = {0: (btc_l, c_tree.proof(0)), 22: (closed_leader_wti, c_tree.proof(22))}
        c_cp = Q.Checkpoint(
            CHAIN, Q.committee_digest(KEYS), 7, STEP + 60,
            (Q.Anchor(0, btc_l.i_fund, 0, 0, 0, 0, 0), cert0.checkpoint.anchors[1]),
        )
        c_prop = Q.CheckpointProposal(KEYS[leader - 1], c_tree.root, 2,
                                      c_cp).sign(SECRETS[leader - 1])
        f_leaves = {0: btc_l, 22: closed_local_wti}
        f_anchors = {0: Q.Anchor(0, btc_l.i_fund, 0, 0, 0, 0, 0),
                     22: Q.Anchor(22, 0, 66 * F.E8, 68 * F.E8, 0, 600, 0)}
        K.verify_proposal(
            c_prop, c_att, c_open,
            committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP + 60,
            local_leaves=f_leaves, local_anchors=f_anchors, cert=cert0,
            beacon=beacon(leader), max_deviation_bps=100,
        )
        # Any closed-market anchor drift away from cert0 (premium or legs, even within 100 bps)
        # is rejected at protocol verification.
        altered_cp = replace(c_cp, anchors=(
            c_cp.anchors[0], replace(c_cp.anchors[1], premium_e8=1_000),
        ))
        altered_prop = Q.CheckpointProposal(KEYS[leader - 1], c_tree.root, 2,
                                            altered_cp).sign(SECRETS[leader - 1])
        self.assertRaisesRegex(
            ValueError, "non-open anchor does not preserve certified state", K.verify_proposal,
            altered_prop, c_att, c_open,
            committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP + 60,
            local_leaves=f_leaves, local_anchors=f_anchors, cert=cert0,
            beacon=beacon(leader), max_deviation_bps=100,
        )

        # Even when local mark and local legs match within 10 bps, proposing (100, 102.10)
        # against a certified closed anchor of (100, 102) is rejected.
        cp_100 = Q.Checkpoint(
            CHAIN, Q.committee_digest(KEYS), 7, STEP,
            (Q.Anchor(0, 0), Q.Anchor(22, 0, 100 * F.E8, 102 * F.E8, 0, 600, 0)),
        )
        cert_100 = Q.QuorumStepCert(cp_100, tuple(cp_100.sign(s) for s in SECRETS[:5]))
        wti_closed_100 = SERVED[1].leaf(100 * F.E8, 100 * F.E8, 0, 0)
        t_100 = P.MarketTree((btc_l, wti_closed_100))
        att_100 = P.AttestationV3(KEYS[leader - 1], STEP + 60, t_100.root, 2,
                                  beacon(leader)).sign(SECRETS[leader - 1])
        open_100 = {0: (btc_l, t_100.proof(0)), 22: (wti_closed_100, t_100.proof(22))}
        drifted_anchor = Q.Anchor(22, 0, 100 * F.E8, 10_210_000_000, 0, 600, 0)
        drifted_cp = Q.Checkpoint(
            CHAIN, Q.committee_digest(KEYS), 7, STEP + 60,
            (Q.Anchor(0, btc_l.i_fund), drifted_anchor),
        )
        drifted_prop = Q.CheckpointProposal(KEYS[leader - 1], t_100.root, 2,
                                            drifted_cp).sign(SECRETS[leader - 1])
        near_leaves = {0: btc_l, 22: wti_closed_100}
        near_anchors = {0: Q.Anchor(0, btc_l.i_fund), 22: cp_100.anchors[1]}
        self.assertRaisesRegex(
            ValueError, "non-open anchor does not preserve certified state", K.verify_proposal,
            drifted_prop, att_100, open_100,
            committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP + 60,
            local_leaves=near_leaves, local_anchors=near_anchors, cert=cert_100,
            beacon=beacon(leader), max_deviation_bps=100,
        )

    def test_dividend_open_funding_validation_rejects_large_jump(self):
        eq_served = (CATALOG[0], CATALOG[8])
        eq_ids = (0, 8)
        leader = 1
        base_fund = 12_345 * P.Q32
        cp_pre = Q.Checkpoint(
            CHAIN, Q.committee_digest(KEYS), 7, STEP,
            (Q.Anchor(0, 0), Q.Anchor(8, base_fund)),
        )
        cert_pre = Q.QuorumStepCert(cp_pre, tuple(cp_pre.sign(s) for s in SECRETS[:5]))
        quorum = dict(cert=cert_pre, committee=KEYS, chain_id=CHAIN, epoch=7, market_ids=eq_ids)
        btc_open = F.MarketState(eq_served[0].leaf(100_000 * F.E8, 100_000 * F.E8, 0, 1)).advance(
            STEP + 60, 1, price=100_000 * F.E8,
            samples=[(t, 100_000 * F.E8) for t in range(STEP + 5, STEP + 60, 5)],
            **quorum,
        )
        nvda_closed = F.MarketState(eq_served[1].leaf(100 * F.E8, 100 * F.E8, base_fund, 0),
                                    certified=(base_fund, 0, 0))
        nvda_open = nvda_closed.advance(STEP + 60, 1, price=98 * F.E8, dividend=(100, 2), **quorum)
        self.assertEqual((nvda_open.leaf.mark, nvda_open.leaf.i_fund), (100 * F.E8, base_fund))

        local_leaves = {0: btc_open.leaf, 8: nvda_open.leaf}
        local_anchors = {0: Q.Anchor(0, btc_open.leaf.i_fund), 8: Q.Anchor(8, base_fund)}

        def make_div_prop(nvda_fund, *, nvda_prem=0, step=STEP + 60):
            mark = F.mark_price(100 * F.E8, nvda_prem)
            nvda_leaf = eq_served[1].leaf(mark, mark, nvda_fund, 1)
            tree = P.MarketTree((btc_open.leaf, nvda_leaf))
            att = P.AttestationV3(KEYS[leader - 1], step, tree.root, 2,
                                  beacon(leader)).sign(SECRETS[leader - 1])
            opens = {0: (btc_open.leaf, tree.proof(0)), 8: (nvda_leaf, tree.proof(8))}
            cp = Q.Checkpoint(
                CHAIN, Q.committee_digest(KEYS), 7, step,
                (Q.Anchor(0, btc_open.leaf.i_fund), Q.Anchor(8, nvda_fund, 0, 0, nvda_prem, 0, 0)),
            )
            prop = Q.CheckpointProposal(KEYS[leader - 1], tree.root, 2, cp).sign(SECRETS[leader - 1])
            return prop, att, opens

        # Honest dividend-open proposal freezes funding at base_fund and passes.
        good_prop, good_att, good_open = make_div_prop(base_fund)
        K.verify_proposal(
            good_prop, good_att, good_open,
            committee=KEYS, descriptors=eq_served, chain_id=CHAIN, epoch=7, step=STEP + 60,
            local_leaves=local_leaves, local_anchors=local_anchors, cert=cert_pre,
            beacon=beacon(leader), max_deviation_bps=100, dividend_opens=(8,),
        )

        # Adversarial 80,000 * Q32 jump on dividend open is rejected (with or without local_leaves,
        # and also if the proposer tries to inflate premium_e8 to justify the jump).
        jump_fund = base_fund + 80_000 * P.Q32
        bad_prop, bad_att, bad_open = make_div_prop(jump_fund)
        for kw in (dict(local_leaves=local_leaves, local_anchors=local_anchors), {}):
            self.assertRaises(
                ValueError, K.verify_proposal,
                bad_prop, bad_att, bad_open,
                committee=KEYS, descriptors=eq_served, chain_id=CHAIN, epoch=7, step=STEP + 60,
                cert=cert_pre, beacon=beacon(leader), max_deviation_bps=100,
                dividend_opens=(8,), **kw,
            )
        sat_fund = base_fund + F.base_funding(100 * F.E8, 98_000)
        sat_prop, sat_att, sat_open = make_div_prop(sat_fund, nvda_prem=98_000)
        self.assertRaises(
            ValueError, K.verify_proposal,
            sat_prop, sat_att, sat_open,
            committee=KEYS, descriptors=eq_served, chain_id=CHAIN, epoch=7, step=STEP + 60,
            local_leaves=local_leaves, local_anchors=local_anchors, cert=cert_pre,
            beacon=beacon(leader), max_deviation_bps=100, max_premium_e8=200_000,
            dividend_opens=(8,),
        )

        # Even ordinary one-minute base_funding accrual at zero premium is rejected on an
        # accruing (step - 60) ex-dividend open, both with and without local leaves.
        accrued_div_fund = base_fund + F.base_funding(100 * F.E8, 0)
        self.assertNotEqual(accrued_div_fund, base_fund)
        acc_prop, acc_att, acc_open = make_div_prop(accrued_div_fund, nvda_prem=0)
        for kw in (dict(local_leaves=local_leaves, local_anchors=local_anchors), {}):
            self.assertRaises(
                ValueError, K.verify_proposal,
                acc_prop, acc_att, acc_open,
                committee=KEYS, descriptors=eq_served, chain_id=CHAIN, epoch=7, step=STEP + 60,
                cert=cert_pre, beacon=beacon(leader), max_deviation_bps=100,
                dividend_opens=(8,), **kw,
            )

    def test_tolerance_scale_and_global_deviation_cap(self):
        self.assertEqual(K.DEFAULT_MAX_PREMIUM_E8, 50_000)
        leader, follower = 1, 2
        _, _, _, local_leaves, local_anchors = _live_proposal(
            follower, STEP, seq=1, spot_bps=0, fut_bps=0, premium_e8=0)
        # 4 bps (40,000 e-8) index/premium dispersion is inside the 5 bps (50,000 e-8) default.
        p_4bp, a_4bp, o_4bp, _, _ = _live_proposal(
            leader, STEP, seq=1, spot_bps=0, fut_bps=0, premium_e8=40_000)
        K.verify_proposal(
            p_4bp, a_4bp, o_4bp,
            committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP,
            local_leaves=local_leaves, local_anchors=local_anchors,
            beacon=beacon(leader), max_deviation_bps=100,
        )
        # Explicit max_premium_e8 and max_spread_bps are capped by max_deviation_bps.
        p_cap, a_cap, o_cap, _, _ = _live_proposal(
            leader, STEP, seq=1, spot_bps=-2, fut_bps=-2, premium_e8=40_000)
        self.assertRaisesRegex(
            ValueError, "premium deviates beyond 30000 e-8", K.verify_proposal,
            p_cap, a_cap, o_cap,
            committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP,
            local_leaves=local_leaves, local_anchors=local_anchors,
            beacon=beacon(leader), max_deviation_bps=3, max_premium_e8=200_000,
        )
        f1_c = 70 * F.E8 * 9_998 // 10_000
        f2_c = 72 * F.E8 * 10_002 // 10_000
        btc_s = F.MarketState(SERVED[0].leaf(100_000 * F.E8, 100_000 * F.E8, 0, 1)).advance(
            STEP, 1, price=100_000 * F.E8,
            samples=[(t, 100_000 * F.E8) for t in range(STEP - 55, STEP, 5)],
        )
        wti_s = F.MarketState(SERVED[1].leaf(f1_c, f1_c, 0, 1)).advance(
            STEP, 1, futures=(f1_c, f2_c), open_seconds=0,
            samples=[(t, f1_c) for t in range(STEP - 55, STEP, 5)],
        )
        s_tree = P.MarketTree((btc_s.leaf, wti_s.leaf))
        s_att = P.AttestationV3(KEYS[leader - 1], STEP, s_tree.root, 1,
                                beacon(leader)).sign(SECRETS[leader - 1])
        s_open = {0: (btc_s.leaf, s_tree.proof(0)), 22: (wti_s.leaf, s_tree.proof(22))}
        s_cp = Q.Checkpoint(CHAIN, Q.committee_digest(KEYS), 7, STEP,
                            (Q.Anchor(0, 0), Q.Anchor(22, 0, f1_c, f2_c, 0, 0, 0)))
        s_prop = Q.CheckpointProposal(KEYS[leader - 1], s_tree.root, 1, s_cp).sign(
            SECRETS[leader - 1])
        self.assertRaisesRegex(
            ValueError, "futures spread deviates beyond 3 bps", K.verify_proposal,
            s_prop, s_att, s_open,
            committee=KEYS, descriptors=SERVED, chain_id=CHAIN, epoch=7, step=STEP,
            local_leaves=local_leaves, local_anchors=local_anchors,
            beacon=beacon(leader), max_deviation_bps=3, max_spread_bps=50,
        )
        # EquivocationDetector.forget_before also supports upper max_time bound.
        d = K.EquivocationDetector(KEYS)
        r_past = P.AttestationV3(KEYS[0], STEP - 60, b"\x01" * 32, 1, beacon(1)).sign(SECRETS[0])
        r_now = P.AttestationV3(KEYS[0], STEP, b"\x02" * 32, 2, beacon(1)).sign(SECRETS[0])
        r_fut = P.AttestationV3(KEYS[0], STEP + 600, b"\x03" * 32, 3, beacon(1)).sign(SECRETS[0])
        for r in (r_past, r_now, r_fut):
            d.observe_root(r)
        d.forget_before(STEP, max_time=STEP)
        self.assertEqual(len(d._messages), 1)

    def test_begin_step_clears_equivocators_while_preserving_sequence_floor(self):
        c = coordinator()
        c.begin_step(STEP)
        r0, r1 = c.leader(0), c.leader(1)
        p0_a, a0_a, o0_a, _, _ = _live_proposal(r0, STEP, seq=5, spot_bps=0)
        p0_b, a0_b, o0_b, _, _ = _live_proposal(r0, STEP, seq=6, fut_bps=10)
        c.submit_proposal(p0_a, a0_a, o0_a, beacon=beacon(r0))
        with self.assertRaisesRegex(ValueError, "already proposed"):
            c.submit_proposal(p0_b, a0_b, o0_b, beacon=beacon(r0))
        c.submit_vote(p0_a.checkpoint, p0_a.checkpoint.sign(SECRETS[r1 - 1]))
        with self.assertRaisesRegex(ValueError, "already voted"):
            c.submit_vote(p0_b.checkpoint, p0_b.checkpoint.sign(SECRETS[r1 - 1]))
        self.assertEqual(c._equivocators, {r0, r1})

        c.begin_step(STEP + 60)
        self.assertEqual(c._equivocators, set())
        p0_stale, a0_stale, o0_stale, _, _ = _live_proposal(r0, STEP + 60, seq=5, spot_bps=0)
        with self.assertRaisesRegex(ValueError, "non-monotonic"):
            c.submit_proposal(p0_stale, a0_stale, o0_stale, beacon=beacon(r0))
        p0_next, a0_next, o0_next, _, _ = _live_proposal(r0, STEP + 60, seq=6, spot_bps=0)
        p1_next, a1_next, o1_next, _, _ = _live_proposal(r1, STEP + 60, seq=6, spot_bps=0)
        self.assertEqual(c.submit_proposal(p0_next, a0_next, o0_next, beacon=beacon(r0)), p0_next)
        self.assertEqual(c.submit_proposal(p1_next, a1_next, o1_next, beacon=beacon(r1)), p1_next)
        self.assertIsNone(c.submit_vote(p0_next.checkpoint, p0_next.checkpoint.sign(SECRETS[r1 - 1])))


if __name__ == "__main__":
    unittest.main()
