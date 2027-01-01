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


if __name__ == "__main__":
    unittest.main()
