#!/usr/bin/env python3
# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""The format-3 signer and watcher, offline: rounds, restarts, the quorum from
seven logs, and equivocations up to the slash of an oracle-bond-v2 coin."""

import contextlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sequentia_oracle import attestation as A          # noqa: E402
from sequentia_oracle import perp_beacon_pool as U     # noqa: E402
from sequentia_oracle import perp_catalog as C         # noqa: E402
from sequentia_oracle import perp_coordinator as K     # noqa: E402
from sequentia_oracle import perp_feed as F            # noqa: E402
from sequentia_oracle import perp_format3 as P         # noqa: E402
from sequentia_oracle import perp_quorum as Q          # noqa: E402
from sequentia_oracle import perp_signer as S          # noqa: E402
from sequentia_oracle import perp_watcher as W         # noqa: E402
from sequentia_oracle import tx as T                   # noqa: E402

T0 = 1_798_000_020
SECRETS = tuple(i.to_bytes(32, "big") for i in range(1, 8))
KEYS = tuple(A.xonly_pubkey(s) for s in SECRETS)
CHAIN = b"\x77" * 32
SEQ = "%064x" % 4
DESCRIPTORS = C.descriptors(A.asset_from_display(SEQ))
IDS = tuple(range(25))
BOND_ASSET = "%064x" % 6
RECEIPT_CMR = "99" * 32
PAY_TO = "0014" + "22" * 20
BOND_COIN = {"txid": "ab" * 32, "vout": 1, "amount": 1_000_021}


def setUpModule():
    def refuse(*_):
        raise AssertionError("no test here may open a connection")
    patcher = mock.patch("socket.socket.connect", refuse)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


def markets(price=100, **changes):
    """An open observation of every market, in whole dollars."""
    out = {}
    for m in C.CATALOG:
        obs = {"open": True}
        if m.roll_seconds:
            obs.update(futures=[price * F.E8, (price + 2) * F.E8], open_seconds=0, cycle=0)
        else:
            obs["price"] = price * F.E8
        out[m.symbol] = obs
    for symbol, obs in changes.items():
        out[symbol] = obs
    return out


def txid(n):
    return f"{n:064x}"


def quiet():
    return contextlib.redirect_stderr(io.StringIO())


def signer_config(base, index, **changes):
    """Signer `index`'s files under base/index, its key written mode 0600."""
    home = os.path.join(base, str(index))
    os.makedirs(home, exist_ok=True)
    keyfile = os.path.join(home, "oracle.key")
    if not os.path.exists(keyfile):
        with open(os.open(keyfile, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            f.write(SECRETS[index - 1].hex() + "\n")
    return {"keyfile": keyfile, "committee": [k.hex() for k in KEYS], "chain_id": CHAIN.hex(), "epoch": 7,
            "seq_asset": SEQ, "source": {"type": "static", "markets": markets()},
            "certs": os.path.join(base, "out", "perp-certs.log"),
            "beacon": {"events": os.path.join(home, "events.log"),
                       "coins": [{"txid": txid(i), "vout": 0, "nonce": f"{i % 6 + 1:064x}"}
                                 for i in range(64)]}} | changes


def watcher_config(base, **changes):
    bond = {"asset": BOND_ASSET, "notice": 7 * 86400, "receipt_cmr": RECEIPT_CMR, "coins": [BOND_COIN]}
    return {"committee": [k.hex() for k in KEYS], "chain_id": CHAIN.hex(), "epoch": 7, "seq_asset": SEQ,
            "signers": [{"logs": [log_path(base, i)], "bonds": [bond] if i == 3 else []}
                        for i in range(1, 8)],
            "state": os.path.join(base, "out", "watcher.json"), "pay_to": PAY_TO} | changes


def log_path(base, index):
    return os.path.join(base, str(index), "perp-rounds.log")


def records(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f]


def append(path, *new):
    with open(path, "a") as f:
        for record in new:
            f.write(json.dumps(record) + "\n")


class Clock:
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now


class Source:
    """A pluggable source, as an embedding program would pass one."""
    flat_samples = True

    def __init__(self, clock, observed):
        self.clock, self.observed = clock, observed

    def snapshot(self, now):
        return {"step": self.clock.now // 60 * 60, "markets": self.observed}


class Offline(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base)
        os.makedirs(os.path.join(self.base, "out"))
        self.clock = Clock()
        err = io.StringIO()
        redirect = contextlib.redirect_stderr(err)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        self.stderr = err

    def signer(self, index=1, *, source=None, **changes):
        s = S.PerpSigner(signer_config(self.base, index, **changes), source=source, clock=self.clock)
        self.addCleanup(s.close)
        return s.open()

    def log(self, index=1):
        return records(log_path(self.base, index))


# ------------------------------------------------------------------- signer

class SignerRounds(Offline):
    def test_a_round_signs_every_market_and_the_vote(self):
        s = self.signer()
        self.assertEqual((s.tick(), s.errors), (1, {}))
        (r,) = self.log()
        att = S.root_of(r)
        self.assertTrue(att.verify(KEYS[0], last_seq_no=0))
        self.assertEqual((att.time, att.seq_no), (T0, 1))
        openings = S.openings_of(r)
        catalog = P.MarketTree(DESCRIPTORS)
        self.assertEqual(tuple(openings), IDS)
        for d in DESCRIPTORS:
            leaf, proof = openings[d.market_id]
            self.assertTrue(P.verify_market(att, KEYS[0], leaf, proof, d, catalog.proof(d.market_id),
                                            catalog.root, beacon=att.beacon))
            self.assertEqual((leaf.mark, leaf.twap60, leaf.i_fund, leaf.flags), (100 * F.E8,) * 2 + (0, 1))
        checkpoint, (key, signature) = S.vote_of(r)
        self.assertEqual((key, checkpoint.step, checkpoint.epoch, checkpoint.chain_id), (KEYS[0], T0, 7, CHAIN))
        self.assertEqual(checkpoint.committee_hash, Q.committee_digest(KEYS))
        self.assertEqual((checkpoint.anchors[22].f1, checkpoint.anchors[22].f2), (100 * F.E8, 102 * F.E8))
        self.assertTrue(A.schnorr_verify(key, checkpoint.digest(), signature))
        coin = r["beacon_coin"]
        self.assertEqual(s.core.pool.coin((coin["txid"], coin["vout"])).program, att.beacon)

    def test_one_minute_is_signed_once(self):
        s = self.signer()
        self.assertEqual([s.tick(), s.tick()], [1, 0])
        self.clock.now += 20
        self.assertEqual(s.tick(), 0)
        self.assertEqual(len(self.log()), 1)

    def test_snapshots_out_of_time_are_refused(self):
        path = os.path.join(self.base, "feed.json")
        s = self.signer(source=S.JsonSource(path, 5), max_age=120)
        for step in (T0 + 60, T0 - 180, T0 + 1, "x", None, True):
            with open(path, "w") as f:
                json.dump({"step": step, "markets": markets()}, f)
            self.assertEqual(s.tick(), 0, step)
            self.assertIn("round", s.errors)
        os.unlink(path)
        self.assertEqual(s.tick(), 0)
        self.assertEqual(self.log(), [])
        # A real feed must supply the samples only once the market is open.
        with open(path, "w") as f:
            json.dump({"step": T0, "markets": markets()}, f, indent=1)
        self.assertEqual((s.tick(), s.errors), (1, {}))
        self.clock.now += 60
        rising = markets(160)
        rising["BTC-USD"]["samples"] = [(100 + 5 * i) * F.E8 for i in range(1, 12)]
        with open(path, "w") as f:
            json.dump({"step": T0 + 60, "markets": rising}, f)
        self.assertEqual(s.tick(), 1)
        openings = S.openings_of(self.log()[-1])
        self.assertEqual((openings[0][0].mark, openings[0][0].twap60), (160 * F.E8, 1325 * F.E8 // 10))
        self.assertEqual(openings[1][0].flags, P.SESSION_OPEN | P.FEED_HALTED)    # no samples given

    def test_a_source_that_stops_is_reported(self):
        frozen = mock.Mock(flat_samples=True, snapshot=lambda now: {"step": T0, "markets": markets()})
        s = self.signer(source=frozen, max_age=120)
        self.assertEqual(s.tick(), 1)
        self.clock.now = T0 + 120
        self.assertEqual((s.tick(), "round" in s.errors), (0, False))
        for age in (121, 126):
            self.clock.now = T0 + age
            self.assertEqual(s.tick(), 0)
            self.assertIn("max_age", s.errors["round"])
        self.assertEqual(self.stderr.getvalue().count("max_age"), 1)    # one fault, said once
        self.assertEqual(len(self.log()), 1)

    def test_a_changed_reason_is_reported(self):
        s = self.signer()
        for reason in ("one", "one", "two"):
            s._report({"round": reason})
        self.assertEqual(self.stderr.getvalue().count("round: one"), 1)
        self.assertEqual(self.stderr.getvalue().count("round: two"), 1)

    def test_nothing_is_called_signed_before_it_is(self):
        s = self.signer(source=Source(self.clock, markets()))
        s.tick()
        s.source.observed = markets(**{"ETH-USD": None})
        self.clock.now += 60
        with mock.patch.object(s.core.pool.__class__, "reserve", side_effect=S.PoolExhausted("none left")):
            self.assertEqual(s.tick(), 0)
        self.assertEqual(set(s.errors), {"round", "ETH-USD"})
        self.assertNotIn("signed", s.errors["ETH-USD"])

    def test_an_unusable_market_is_halted_at_its_last_leaf(self):
        source = Source(self.clock, markets())
        s = self.signer(source=source)
        s.tick()
        bad = {"ETH-USD": None, "SOL-USD": {"price": 1.5}, "XRP-USD": {"price": 5, "prise": 6},
               "DOGE-USD": {"open": False, "price": 5}, "NVDA-USD": {"price": 5},
               "TSLA-USD": {"open": False}}
        source.observed = markets(200, **bad)
        self.clock.now += 60
        self.assertEqual(s.tick(), 1)
        openings = S.openings_of(self.log()[-1])
        self.assertEqual(openings[0][0].mark, 200 * F.E8)
        for mid, flags in ((1, 3), (2, 3), (4, 3), (7, 3), (8, 3), (9, 0)):
            self.assertEqual((openings[mid][0].mark, openings[mid][0].flags), (100 * F.E8, flags), mid)
        self.assertEqual(set(s.errors), set(bad) - {"TSLA-USD"})
        source.observed = {}
        self.clock.now += 60
        self.assertEqual(s.tick(), 0)
        self.assertIn("no usable observation", s.errors["round"])

    def test_a_market_without_any_price_stops_the_first_round(self):
        s = self.signer(source=Source(self.clock, markets(**{"ETH-USD": None})))
        self.assertEqual(s.tick(), 0)
        self.assertIn("ETH-USD", s.errors["round"])
        self.assertEqual((s.core.seq_no, self.log()), (0, []))


class SignerKey(Offline):
    def test_weak_permissions_are_refused(self):
        cfg = signer_config(self.base, 1)
        for mode in (0o640, 0o604, 0o620, 0o666, 0o644):
            os.chmod(cfg["keyfile"], mode)
            with self.assertRaises(SystemExit) as e:
                S.PerpSigner(cfg)
            self.assertNotIn(SECRETS[0].hex(), str(e.exception))
        os.chmod(cfg["keyfile"], 0o400)
        S.PerpSigner(cfg)

    def test_the_secret_never_leaves_the_key_file(self):
        secret = bytes(range(40, 72))
        committee = [A.xonly_pubkey(secret).hex()] + [k.hex() for k in KEYS[1:]]
        cfg = signer_config(self.base, 1, committee=committee)
        with open(cfg["keyfile"], "w") as f:
            f.write(secret.hex())
        with S.PerpSigner(cfg, clock=self.clock) as s:
            self.assertEqual(s.tick(), 1)
            self.clock.now += 31
            s.tick()
            shown = repr(s) + str(s.errors) + self.stderr.getvalue()
        for name in os.listdir(os.path.join(self.base, "1")):
            if name not in ("oracle.key", "events.log"):
                shown += Path(self.base, "1", name).read_text()
        self.assertIn("rotation", shown)
        self.assertNotIn(secret.hex(), shown.lower())

    def test_a_key_outside_the_committee_is_refused(self):
        others = [k.hex() for k in KEYS[1:]] + [A.xonly_pubkey(b"\x09" * 32).hex()]
        self.assertRaises(SystemExit, S.PerpSigner, signer_config(self.base, 1, committee=others))

    def test_a_second_signer_is_refused(self):
        self.signer()
        self.assertRaises(SystemExit, self.signer)

    def test_the_locks_are_on_the_files_themselves(self):
        cfg = signer_config(self.base, 1)
        self.signer().tick()
        for name in os.listdir(os.path.join(self.base, "1")):
            if name.endswith(".lock"):
                os.unlink(os.path.join(self.base, "1", name))
        self.assertRaises(SystemExit, self.signer)
        other = {"log": os.path.join(self.base, "other.log"), "beacon_log": os.path.join(self.base, "other-beacon.log"),
                 "state": os.path.join(self.base, "other.state")}
        link, copy = os.path.join(self.base, "link.key"), os.path.join(self.base, "copy.key")
        os.link(cfg["keyfile"], link)
        shutil.copy(cfg["keyfile"], copy)
        for changes in (other, other | {"keyfile": link},                     # one key under any name
                        other | {"keyfile": copy, "state": log_path(self.base, 1) + ".state"}):    # one state
            with self.assertRaisesRegex(SystemExit, "another process holds"):
                self.signer(**changes)

    def test_the_state_lock_follows_each_commit(self):
        s = self.signer()
        state = log_path(self.base, 1) + ".state"
        for _ in range(2):
            s.tick()
            self.assertRaises(SystemExit, S.lock_inode, state)
            self.clock.now += 60
        s.close()
        os.close(S.lock_inode(state))

    def test_the_mode_and_the_key_are_checked_under_the_lock(self):
        cfg = signer_config(self.base, 1)
        s = S.PerpSigner(cfg, clock=self.clock)
        for mode in (0o640, 0o700, 0o604):
            os.chmod(cfg["keyfile"], mode)
            self.assertRaises(SystemExit, s.open)
        os.chmod(cfg["keyfile"], 0o600)
        Path(cfg["keyfile"]).write_text(SECRETS[1].hex())
        with self.assertRaisesRegex(SystemExit, "changed while"):
            s.open()
        Path(cfg["keyfile"]).write_text(SECRETS[0].hex())
        with s:
            self.assertEqual(s.tick(), 1)

    def test_of_two_that_create_the_key_one_does(self):
        cfg = signer_config(self.base, 1)
        os.unlink(cfg["keyfile"])
        real, made = S.S.make_key, []

        def slow(path):
            made.append(path)
            time.sleep(0.2)
            return real(path)
        with mock.patch.object(S.S, "make_key", slow), ThreadPoolExecutor(4) as pool:
            keys = list(pool.map(lambda _: S.load_key(cfg, create=True), range(4)))
        self.assertEqual((len(made), len(set(keys))), (1, 1))

    def test_a_lost_key_is_not_replaced(self):
        self.signer().tick()
        cfg = signer_config(self.base, 1)
        os.unlink(cfg["keyfile"])
        self.assertRaises(SystemExit, S.load_key, cfg, create=True)
        self.assertFalse(os.path.exists(cfg["keyfile"]))


class SignerBeacons(Offline):
    def confirm(self, *events):
        append(os.path.join(self.base, "1", "events.log"), *events)

    def rotations(self):
        return records(os.path.join(self.base, "1", "perp-beacon.log"))

    def confirm_rotation(self, line, n):
        self.confirm(*({"event": "rotated", "txid": t, "vout": v, "new_txid": txid(n), "input_index": i,
                        "program": line["to"]} for i, (t, v) in enumerate(line["coins"])))

    def test_staggered_rotation_and_the_new_program(self):
        s = self.signer()
        s.tick()
        used = []
        for k in range(1, 13):                        # two whole periods, a batch every 30 seconds
            self.clock.now = T0 + 30 * k
            s.tick()
            self.assertEqual(len(self.rotations()), k)
            line = self.rotations()[-1]
            self.assertEqual(line["batch"], (k - 1) % 6)
            self.assertIn(len(line["coins"]), (10, 11))
            frm, to = bytes.fromhex(line["from"]), bytes.fromhex(line["to"])
            self.assertTrue(A.rotation_verify(KEYS[0], frm, to, bytes.fromhex(line["signature"])))
            self.assertEqual(A.beacon_program(KEYS[0], bytes.fromhex(line["nonce"])), to)
            self.confirm_rotation(line, 1000 + k)
            s.tick()
            if k % 2 == 0:
                used.append(self.log()[-1])
        coins = [tuple(r["beacon_coin"].values()) for r in self.log()]
        self.assertEqual(len(set(coins)), len(coins))
        self.assertEqual(len(self.log()), 7)
        left = {line["from"] for line in self.rotations()}
        self.assertNotIn(used[-1]["beacon"], left)
        self.assertEqual(len([c for c in s.core.pool.coins() if c.state != U.SPENT]), 64)
        self.assertEqual(s.errors, {})

    def test_an_exhausted_pool_signs_nothing(self):
        s = self.signer()
        s.tick()
        self.clock.now = T0 + 180                     # every coin is due and no rotation confirmed
        self.assertEqual(s.tick(), 0)
        self.assertIn("beacon coin", s.errors["round"])
        self.assertEqual((s.core.seq_no, len(self.log())), (1, 1))
        # The refusal kept the rotation it started, and a confirmation revives the signer.
        self.confirm_rotation(self.rotations()[0], 2000)
        self.assertEqual(s.tick(), 1)
        self.assertEqual(self.log()[-1]["beacon"], self.rotations()[0]["to"])

    def test_spent_coins_are_never_taken_back(self):
        s = self.signer()
        spent = [{"event": "spent", "txid": txid(i), "vout": 0} for i in range(64)]
        self.confirm(*spent)
        self.assertEqual(s.tick(), 0)
        self.assertIn("round", s.errors)
        self.confirm({"event": "recreated", "txid": txid(1), "vout": 0, "new_txid": txid(900), "input_index": 1},
                     {"event": "aborted", "txid": txid(2), "vout": 0}, {"event": "odd"}, [], spent[3])
        self.assertEqual(s.tick(), 0)
        self.assertEqual({c.state for c in s.core.pool.coins()}, {U.SPENT})
        s.close()
        self.assertEqual(self.signer().tick(), 0)     # nor by a restart
        self.assertEqual(self.log(), [])

    def test_a_recreated_coin_serves_again_as_its_successor(self):
        s = self.signer()
        s.tick()
        coin = self.log()[0]["beacon_coin"]
        self.confirm({"event": "recreated", "txid": coin["txid"], "vout": coin["vout"], "new_txid": txid(900),
                      "input_index": 3})
        self.clock.now += 1
        s.tick()
        self.assertEqual(s.core.pool.coin((coin["txid"], coin["vout"])).state, U.SPENT)
        self.assertEqual(s.core.pool.coin((txid(900), 6)).state, U.ACTIVE)

    def test_rotations_nobody_ordered(self):
        s = self.signer()
        s.tick()
        self.clock.now += 30
        s.tick()
        line = self.rotations()[0]
        moved = {"event": "rotated", "txid": line["coins"][0][0], "vout": 0, "new_txid": txid(901), "input_index": 0}
        self.confirm(moved | {"program": "cc" * 32})
        self.clock.now = T0 + 60                      # a batch is due and a minute is unsigned
        self.assertEqual(s.tick(), 0)
        self.assertEqual(s.core.pool.coin((moved["txid"], 0)).state, U.SPENT)
        self.assertEqual((set(s.errors), len(self.rotations())), ({"events"}, 1))
        self.assertEqual(s.tick(), 1)                 # the coin is settled, so the next pass signs
        self.assertEqual((s.errors, len(self.rotations())), ({}, 2))
        good = moved | {"txid": line["coins"][1][0], "program": line["to"]}
        self.confirm(good, good, moved | {"program": line["to"]})
        s.tick()
        self.assertEqual(s.errors, {})
        self.assertEqual(s.core.pool.coin((txid(901), 0)).program.hex(), line["to"])

    def test_a_rotation_out_of_turn_skips_the_tick(self):
        s = self.signer()
        s.tick()
        self.clock.now += 30
        s.tick()
        line = self.rotations()[0]
        coin = {"txid": line["coins"][0][0], "vout": line["coins"][0][1]}
        self.confirm(coin | {"event": "aborted"},     # active again, and then moved all the same
                     coin | {"event": "rotated", "new_txid": txid(901), "input_index": 0, "program": line["to"]})
        self.clock.now = T0 + 60                      # a batch is due and a minute is unsigned
        self.assertTrue([c for c in s.core.pool.coins(U.ACTIVE) if c.due > self.clock.now])
        self.assertEqual((s.tick(), set(s.errors)), (0, {"events"}))
        self.assertIn("moved out of turn; written off", s.errors["events"])
        self.assertEqual(s.core.pool.coin((coin["txid"], coin["vout"])).state, U.SPENT)
        self.assertEqual((len(self.log()), len(self.rotations())), (1, 1))
        self.assertEqual((s.tick(), s.errors), (1, {}))
        self.assertEqual((len(self.log()), len(self.rotations())), (2, 2))

    def test_an_unterminated_event_stops_the_signer_until_it_is_whole(self):
        s = self.signer()
        s.tick()
        events = Path(self.base, "1", "events.log")
        self.confirm({"event": "spent", "txid": txid(1), "vout": 0})
        whole = events.read_bytes()
        events.write_bytes(whole + b'{"event": "spent", "txid": "%s", "vout": 0}' % txid(2).encode())
        self.clock.now += 60                          # a batch is due and a minute is unsigned
        for _ in range(2):
            self.assertEqual((s.tick(), set(s.errors), s.core.events), (0, {"events"}, len(whole)))
            self.assertIn(f"incomplete line at byte {len(whole)}", s.errors["events"])
            self.assertEqual((len(self.log()), self.rotations()), (1, []))
        self.assertEqual(s.core.pool.coin((txid(1), 0)).state, U.SPENT)
        self.assertNotEqual(s.core.pool.coin((txid(2), 0)).state, U.SPENT)
        with open(events, "ab") as f:
            f.write(b"\n")
        self.assertEqual((s.tick(), s.errors, len(self.rotations())), (1, {}, 1))
        self.assertEqual(s.core.pool.coin((txid(2), 0)).state, U.SPENT)

    def test_an_event_that_cannot_be_applied_stops_the_signer_there(self):
        s = self.signer()
        s.tick()
        events = Path(self.base, "1", "events.log")
        self.confirm({"event": "spent", "txid": txid(1), "vout": 0})
        good = events.read_bytes()
        self.clock.now += 60
        for bad in (b"{half\n", b"[]\n", b"\xff\n", b"[" * 100_000 + b"\n",
                    b'{"event": "odd", "txid": "%s", "vout": 0}\n' % txid(2).encode(),
                    b'{"event": "spent", "txid": "%s", "vout": 0}\n' % txid(999).encode()):
            with self.subTest(bad=bad[:20]):
                events.write_bytes(good + bad + b'{"event": "spent", "txid": "%s", "vout": 0}\n' % txid(3).encode())
                self.assertEqual((s.tick(), set(s.errors)), (0, {"events"}))
                self.assertEqual(s.core.events, len(good))
                self.assertEqual(s.core.pool.coin((txid(1), 0)).state, U.SPENT)    # what came before counts
                self.assertNotEqual(s.core.pool.coin((txid(3), 0)).state, U.SPENT)
                self.assertEqual((len(self.log()), self.rotations()), (1, []))
        s.close()
        s = self.signer()                             # nor does a restart pass it
        self.assertEqual((s.tick(), s.core.events), (0, len(good)))
        events.write_bytes(good + b"\n")              # put right from that byte on; a blank line is no event
        self.assertEqual((s.tick(), s.errors, s.core.events), (1, {}, len(good) + 1))

    def test_an_unreadable_event_file_stops_the_signer(self):
        s = self.signer()
        self.confirm({"event": "spent", "txid": txid(1), "vout": 0})
        s.tick()
        self.clock.now += 60
        events = Path(self.base, "1", "events.log")
        good, at = events.read_bytes(), s.core.events
        for name, data in (("shrunk", good[:-5]), ("missing", None), ("an endless line", good + b"x" * 300)):
            with self.subTest(name), mock.patch.object(S, "EVENTS_MAX_BYTES", 200):
                events.unlink() if data is None else events.write_bytes(data)
                self.assertEqual((s.tick(), set(s.errors), s.core.events), (0, {"events"}, at))
        self.assertEqual((len(self.log()), self.rotations()), (1, []))
        events.write_bytes(good)
        self.confirm(*({"event": "spent", "txid": txid(i), "vout": 0} for i in range(2, 5)))
        with mock.patch.object(S, "EVENTS_MAX_BYTES", 250):
            self.assertEqual((s.tick(), set(s.errors)), (0, {"events"}))    # not while a spend is unread
            self.assertEqual((s.tick(), s.errors), (1, {}))

    def test_a_saved_pool_has_the_bounds_of_a_new_one(self):
        rows = [(txid(i), 0, b"\x01" * 32) for i in range(64)]
        saved = S.SavedPool(rows, T0, batches=2, tau_rot=2).dump()
        self.assertEqual(S.SavedPool.load(saved).tau_rot, 2)
        self.assertRaises(ValueError, S.SavedPool, rows, T0, batches=2, tau_rot=1)
        self.assertRaises(ValueError, S.SavedPool.load, saved | {"tau_rot": 1})

    def test_a_short_pool_is_refused(self):
        cfg = signer_config(self.base, 1)
        cfg["beacon"]["coins"].pop()
        self.assertRaises(SystemExit, S.PerpSigner(cfg, clock=self.clock).open)


class SignerRestart(Offline):
    def paths(self):
        log = log_path(self.base, 1)
        return log, log + ".state"

    def test_restarts_continue_the_sequence_on_fresh_coins(self):
        for k in range(4):
            self.clock.now = T0 + 25 * k
            s = self.signer()
            s.tick()
            s.close()
        rounds = self.log()
        self.assertEqual([(r["seq_no"], r["time"]) for r in rounds], [(1, T0), (2, T0 + 60)])
        self.assertNotEqual(rounds[0]["beacon_coin"], rounds[1]["beacon_coin"])

    def test_a_crash_after_the_commit_publishes_the_same_bytes(self):
        log, _ = self.paths()
        slow = signer_config(self.base, 1)["beacon"] | {"tau_rot": 3600}
        s = self.signer(beacon=slow)
        s.tick()
        self.clock.now += 60
        real = S._append_at
        for torn in (0, 1, 5000):
            with self.subTest(torn=torn):
                def crash(path, offset, text):
                    if path == log and text:
                        with open(path, "a") as f:
                            f.write(text[:torn])
                        raise OSError("disk")
                    return real(path, offset, text)
                with mock.patch.object(S, "_append_at", crash):
                    self.assertRaises(OSError, s.tick)
                seq, step = s.core.seq_no, s.core.step
                s.close()
                s = self.signer()
                last = self.log()[-1]
                self.assertEqual((last["seq_no"], last["time"]), (seq, step))
                self.assertTrue(S.root_of(last).verify(KEYS[0]))
                self.assertEqual(s.tick(), 0)
                self.assertEqual([r["seq_no"] for r in self.log()], list(range(1, seq + 1)))
                self.clock.now += 60

    def test_an_io_error_is_finished_by_the_next_tick(self):
        s = self.signer()
        with mock.patch.object(S.os, "write", side_effect=OSError("full")):
            self.assertRaises(OSError, s.tick)
        self.assertEqual(self.log(), [])
        self.assertEqual(s.tick(), 0)
        self.assertEqual([r["seq_no"] for r in self.log()], [1])

    def test_a_crash_before_the_commit_leaves_no_trace(self):
        s = self.signer()
        with mock.patch.object(S, "write_durable", side_effect=OSError("disk")):
            self.assertRaises(OSError, s.tick)
        self.assertEqual((self.log(), s.core.seq_no), ([], 0))
        self.assertEqual(s.tick(), 1)
        self.assertEqual([r["seq_no"] for r in self.log()], [1])

    def test_state_and_log_that_disagree_are_refused(self):
        log, state = self.paths()
        s = self.signer()
        s.tick()
        old = Path(state).read_bytes()
        self.clock.now += 60
        s.tick()
        s.close()
        good_state, good_log = Path(state).read_bytes(), Path(log).read_bytes()
        for name, state_bytes, log_bytes in (
                ("a state older than the log", old, good_log), ("no state", None, good_log),
                ("a corrupt state", good_state[:-40], good_log), ("not an object", b"[]", good_log),
                ("a truncated log", good_state, good_log[:100]), ("an edited log", good_state, good_log + b"{}\n")):
            with self.subTest(name):
                Path(log).write_bytes(log_bytes)
                if state_bytes is None:
                    os.unlink(state)
                else:
                    Path(state).write_bytes(state_bytes)
                self.assertRaises(SystemExit, self.signer)
        Path(state).write_bytes(good_state)
        Path(log).write_bytes(good_log)
        self.assertEqual(self.signer().tick(), 0)

    def test_a_log_moved_away_or_emptied_is_refused(self):
        log, _ = self.paths()
        s = self.signer()
        s.tick()
        self.clock.now += 60
        s.tick()
        whole = Path(log).read_bytes()
        os.rename(log, log + ".1")
        self.clock.now += 60
        self.assertRaises(S.JournalError, s.tick)
        s.close()
        self.assertRaises(S.JournalError, self.signer)
        Path(log).touch()
        self.assertRaises(S.JournalError, self.signer)
        self.assertEqual(Path(log).read_bytes(), b"")
        for text in ("", "x\n"):
            self.assertRaises(S.JournalError, S._append_at, log, 5, text)
        self.assertEqual(S._append_at(log, 0, ""), 0)
        Path(log).write_bytes(whole)
        self.assertEqual(self.signer().tick(), 1)
        self.assertEqual([r["seq_no"] for r in self.log()], [1, 2, 3])

    def interrupted(self, s, price=150):
        """The state file that a tick of `s` wrote and a crash kept from its name."""
        _, state = self.paths()
        kept, before = [], s.core.seq_no
        source, s.source = s.source, Source(self.clock, markets(price))

        def crash(tmp, path):
            kept.append(Path(tmp).read_bytes())
            raise OSError("crash")
        with mock.patch.object(S.os, "replace", crash):
            self.assertRaises(OSError, s.tick)
        s.source = source
        self.assertFalse(os.path.exists(state + ".tmp"))
        self.assertEqual(s.core.seq_no, before)
        return kept[0]

    def test_a_state_left_before_its_rename_is_finished(self):
        log, state = self.paths()
        for first in (True, False):
            with self.subTest(first=first):
                s = self.signer()
                left = self.interrupted(s)
                s.close()
                Path(state + ".tmp").write_bytes(left)
                signed = json.loads(json.loads(left)["logs"]["rounds"]["text"])
                s = self.signer()                     # offered another price for that minute
                self.assertFalse(os.path.exists(state + ".tmp"))
                self.assertEqual((s.tick(), self.log()[-1]), (0, signed))
                self.assertEqual([r["seq_no"] for r in self.log()], [1] if first else [1, 2])
                Path(state + ".tmp").write_bytes(Path(state).read_bytes())
                s.close()
                s = self.signer()                     # a copy of the state itself changes nothing
                self.assertEqual((s.tick(), os.path.exists(state + ".tmp")), (0, False))
                s.close()
                self.clock.now += 60

    def test_a_leftover_state_that_does_not_follow_is_refused(self):
        log, state = self.paths()
        s = self.signer()
        s.tick()
        old = Path(state).read_bytes()
        self.clock.now += 60
        good = self.interrupted(s)
        s.tick()
        self.clock.now += 60
        later = self.interrupted(s)
        s.close()
        now, lines = Path(state).read_bytes(), Path(log).read_bytes()

        def changed(**core):
            d = json.loads(later)
            d["data"]["core"].update(core)
            return json.dumps(d).encode()
        d = json.loads(later)
        d["data"]["bound"]["chain_id"] = "88" * 32
        for name, left in (("empty", b""), ("torn", later[:-40]), ("not an object", b"[]"), ("older", old),
                           ("another state for a signed minute", good), ("a skipped sequence", changed(seq_no=9)),
                           ("another minute", changed(step=T0 + 180)), ("another chain", json.dumps(d).encode())):
            with self.subTest(name):
                Path(state + ".tmp").write_bytes(left)
                self.assertRaises(S.JournalError, self.signer)
                self.assertEqual((Path(state).read_bytes(), Path(log).read_bytes()), (now, lines))
                self.assertEqual(Path(state + ".tmp").read_bytes(), left)
        os.unlink(state + ".tmp")
        Path(self.base, "elsewhere").write_bytes(later)
        os.symlink(os.path.join(self.base, "elsewhere"), state + ".tmp")
        self.assertRaises(S.JournalError, self.signer)

    def test_a_commit_that_fails_after_its_rename_is_never_signed_again(self):
        source = Source(self.clock, markets(100))
        s = self.signer(source=source)
        s.tick()
        _, state = self.paths()
        self.clock.now += 60
        real, calls = S._sync_dir, []

        def fail(path):
            calls.append(path)
            if len(calls) <= 2:                       # the commit, then the first reload
                raise OSError("disk")
            real(path)
        with mock.patch.object(S, "_sync_dir", fail):
            self.assertRaises(OSError, s.tick)
            self.assertEqual((s.core.seq_no, len(self.log())), (1, 1))    # memory is behind the disk
            committed = json.loads(json.loads(Path(state).read_text())["logs"]["rounds"]["text"])
            source.observed = markets(300)            # signing again would be another root
            self.assertRaises(OSError, s.tick)
            self.assertEqual(len(self.log()), 1)
            self.assertEqual(s.tick(), 0)
        self.assertEqual((s.core.seq_no, self.log()[1:]), (2, [committed]))
        self.clock.now += 60
        self.assertEqual(s.tick(), 1)
        self.assertEqual([r["seq_no"] for r in self.log()], [1, 2, 3])

    def test_a_signer_that_lost_state_and_logs_is_refused(self):
        log, state = self.paths()
        s = self.signer()
        cfg = signer_config(self.base, 1)
        marker = cfg["keyfile"] + ".initialized"
        self.assertFalse(os.path.exists(marker))      # a fresh install needs no flag
        s.tick()
        self.assertTrue(os.path.exists(marker))
        self.clock.now += 60
        left = self.interrupted(s)
        s.close()
        os.unlink(marker)
        self.signer().close()                         # a state without the file gets one
        self.assertTrue(os.path.exists(marker))
        self.assertRaises(S.JournalError, self.signer, state=state + ".new", log=log + ".new")
        os.unlink(state)
        os.unlink(log)
        self.assertRaises(S.JournalError, self.signer)
        Path(state + ".tmp").write_bytes(left)
        self.assertRaises(S.JournalError, self.signer)
        os.unlink(state + ".tmp")
        os.unlink(cfg["keyfile"])
        self.assertRaises(SystemExit, S.load_key, cfg, create=True)

    def test_the_marker_is_on_disk_before_a_pending_log_is_flushed(self):
        apart = os.path.join(self.base, "apart")
        os.makedirs(apart)
        log = os.path.join(apart, "rounds.log")
        where = {"log": log, "beacon_log": os.path.join(apart, "beacon.log"), "state": log + ".state"}
        s = self.signer(**where)
        keys, real, synced, failing = os.path.join(self.base, "1"), S._sync_dir, [], True

        def sync(path):
            home = os.path.dirname(os.path.abspath(path))    # the directory that _sync_dir syncs
            if home == keys:
                synced.append(os.path.exists(log))
                if failing:
                    raise OSError("disk")
            real(path)
        with mock.patch.object(S, "_sync_dir", sync):
            self.assertRaises(OSError, s.tick)        # committed, and the marker has its name
            self.assertTrue(os.path.exists(s._marker))
            self.assertRaises(OSError, s.tick)        # the same process tries again
            s.close()
            for tries in (3, 4):                      # and so does each restart
                self.assertRaises(OSError, self.signer, **where)
                self.assertEqual((synced, records(log)), ([False] * tries, []))
            failing = False
            s = self.signer(**where)
            self.assertEqual((synced, [r["seq_no"] for r in records(log)]), ([False] * 5, [1]))
            self.clock.now += 60
            self.assertEqual((s.tick(), len(synced)), (1, 5))    # once confirmed, not again

    def test_a_planted_link_is_not_written_through(self):
        target, path = Path(self.base, "precious"), os.path.join(self.base, "file")
        target.write_text("keep")
        os.symlink(target, path + ".tmp")
        S.write_durable(path, "new")
        self.assertEqual((target.read_text(), Path(path).read_text()), ("keep", "new"))
        self.assertFalse(os.path.islink(path) or os.path.lexists(path + ".tmp"))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with mock.patch.object(S.os, "unlink", side_effect=FileNotFoundError):    # planted just after the unlink
            os.symlink(target, path + ".tmp")
            self.assertRaises(FileExistsError, S.write_durable, path, "newer")
        self.assertEqual((target.read_text(), Path(path).read_text()), ("keep", "new"))

    def test_another_chain_is_refused(self):
        self.signer().close()
        s = self.signer()
        s.tick()
        s.close()
        self.assertRaises(SystemExit, self.signer, chain_id="88" * 32)


# ------------------------------------------------------------------ watcher

class SevenSigners(Offline):
    """Seven signers' first round, made once and copied for each test."""

    @classmethod
    def setUpClass(cls):
        cls.template = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.template)
        with quiet():
            for i in range(1, 8):
                with S.PerpSigner(signer_config(cls.template, i), clock=Clock()) as s:
                    assert s.tick() == 1

    def setUp(self):
        super().setUp()
        for i in range(1, 8):
            shutil.copytree(os.path.join(self.template, str(i)), os.path.join(self.base, str(i)))

    def watcher(self, *, config=None, **hooks):
        w = W.PerpWatcher(watcher_config(self.base, **(config or {})), clock=self.clock, **hooks)
        self.addCleanup(w.close)
        return w.open()

    def out(self, name):
        return records(os.path.join(self.base, "out", f"perp-{name}.log"))

    def second_root(self, index=3, **changes):
        """Signer `index` signing its last root again with `changes`."""
        att = S.root_of(self.log(index)[-1])
        other = replace(att, **({"markets_root": b"\x42" * 32} | changes)).sign(SECRETS[index - 1])
        return {"message": other.message().hex(), "signature": other.signature.hex()}

    def second_vote(self, index=3, **changes):
        checkpoint, _ = S.vote_of(self.log(index)[-1])
        other = replace(checkpoint, **changes)
        key, signature = other.sign(SECRETS[index - 1])
        return {"key": key.hex(), "checkpoint": other.message().hex(), "vote": signature.hex()}


class Quorum(SevenSigners):
    def test_seven_logs_make_one_bundle_and_one_certificate(self):
        w = self.watcher()
        self.assertEqual(w.round(), {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})
        self.assertEqual(w.errors, {})
        (bundle,), (cert,) = self.out("bundles"), self.out("certs")
        self.assertEqual((len(bundle["signers"]), len(bundle["medians"]), bundle["time_min"]), (5, 25, T0))
        self.assertEqual(bundle["medians"][0]["mark"], 100 * F.E8)
        self.assertFalse(bundle["beacons_checked"])
        for slot, signed in zip(bundle["slots"], bundle["attestations"], strict=True):
            self.assertEqual(slot["output"], 2 * slot["input"])
            self.assertTrue(S.root_of(signed).verify(KEYS[slot["signer"] - 1]))
        decoded = Q.QuorumStepCert.decode(bytes.fromhex(cert["cert"]))
        self.assertTrue(decoded.verify(KEYS, chain_id=CHAIN, epoch=7, step=T0, market_ids=IDS))
        self.assertEqual(w.round(), dict.fromkeys(w.round(), 0))
        w.close()
        self.assertEqual(set(self.watcher().round().values()), {0})
        self.assertEqual((len(self.out("bundles")), len(self.out("certs"))), (1, 1))

    def test_a_quorum_that_forms_across_restarts(self):
        held = {i: Path(log_path(self.base, i)).read_bytes() for i in (5, 6, 7)}
        for i in held:
            Path(log_path(self.base, i)).write_bytes(b"")
        w = self.watcher()
        self.assertEqual(set(w.round().values()), {0})
        w.close()
        Path(log_path(self.base, 6)).write_bytes(held[6])
        self.assertEqual(self.watcher().round(), {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})
        self.assertEqual(self.out("bundles")[0]["signers"], [1, 2, 3, 4, 6])
        self.assertEqual(self.out("certs")[0]["signers"], [1, 2, 3, 4, 6])

    def test_signers_fund_from_the_certificate_and_agree_again(self):
        w = self.watcher()
        w.round()
        self.clock.now += 60
        for i in range(1, 6):
            s = self.signer(i)
            self.assertEqual((s.tick(), s.errors), (1, {}))
            s.close()
        funded = S.openings_of(self.log(1)[-1])[0][0].i_fund
        self.assertEqual(funded, F.base_funding(100 * F.E8, 0))
        self.assertGreater(funded, 0)
        new = w.round()
        self.assertEqual((new["bundles"], new["certs"]), (1, 1))
        cert = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[-1]["cert"]))
        self.assertEqual((cert.checkpoint.step, cert.checkpoint.anchors[0].i_fund), (T0 + 60, funded))

    def test_stale_and_dead_observations_make_no_bundle(self):
        self.clock.now = T0 + 901
        self.assertEqual(self.watcher().round()["bundles"], 0)

    def test_the_live_beacon_hook(self):
        w = self.watcher(live_beacon=lambda i, att: att.beacon if i > 3 else None)
        self.assertEqual(w.round()["bundles"], 0)
        self.assertEqual(set(w.errors), {"signer 1", "signer 2", "signer 3"})

    def test_a_log_cannot_spoil_another_signers_openings(self):
        stolen = dict(self.log(1)[0], openings=[])
        text = Path(log_path(self.base, 2)).read_text()
        Path(log_path(self.base, 2)).write_text(json.dumps(stolen) + "\n" + text)
        for i in (6, 7):
            Path(log_path(self.base, i)).write_bytes(b"")
        self.assertEqual(self.watcher().round()["bundles"], 1)

    def test_malformed_and_foreign_records(self):
        good = self.log(1)[0]
        append(log_path(self.base, 1), [], 5, "x", {"message": 5}, {"message": "zz", "signature": ""},
               dict(good, signature="00" * 64, seq_no=9, message=self.second_root(1)["message"]),
               {"key": "11" * 32, "checkpoint": good["checkpoint"], "vote": good["vote"]})
        with open(log_path(self.base, 1), "ab") as f:
            f.write(b"\xff\xfe\n" + b"[" * 100_000 + b"\n{\"half\":")
        self.assertEqual(self.watcher().round(), {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})

    def test_far_future_votes_do_not_hold_up_the_quorum(self):
        with mock.patch.object(W, "MAX_STEPS", 3):
            append(log_path(self.base, 1), *(self.second_vote(1, step=T0 + 6000 + 60 * k) for k in range(6)))
            self.assertEqual(self.watcher().round()["certs"], 1)


class Equivocations(SevenSigners):
    def check_slash(self, slash, name):
        """The transaction burns 95% at output 0 and pays 5% at output 1."""
        amount = BOND_COIN["amount"]
        burn = 9_500 * amount // 10_000
        self.assertEqual((slash["template"], slash["path"], slash["key"]),
                         ("seqdex/oracle-bond-v2", name, KEYS[2].hex()))
        tx = T.Tx.parse(slash["tx"])
        self.assertEqual([(i.txid, i.vout) for i in tx.vin], [(BOND_COIN["txid"], 1)])
        self.assertEqual([(o.asset, o.amount, o.script.hex()) for o in tx.vout],
                         [(BOND_ASSET, burn, "6a"), (BOND_ASSET, amount - burn, PAY_TO)])
        self.assertEqual((burn, amount - burn), (950_019, 50_002))
        bond = W.PerpBond(KEYS[2], BOND_ASSET, 0x0040049E, bytes.fromhex(RECEIPT_CMR))
        self.assertEqual(slash["utxos"], [T.txout_hex(BOND_ASSET, amount, bytes.fromhex(bond.spk(0)))])
        self.assertEqual(slash["control_block"], bond.control_block(0).hex())
        self.assertEqual({k: v["value"] for k, v in slash["witness"].items() if k != "PATH"},
                         {"ORACLE": "0x" + KEYS[2].hex(), "STATE": "0", "NOTICE": str(0x0040049E),
                          "BOND_ASSET": "0x" + bytes.fromhex(BOND_ASSET)[::-1].hex(),
                          "RECEIPT_CMR": "0x" + RECEIPT_CMR})
        return slash["witness"]["PATH"]["value"]

    def test_two_roots_at_one_time(self):
        first, second = self.log(3)[0], self.second_root(seq_no=2)
        append(log_path(self.base, 3), second)
        w = self.watcher()
        self.assertEqual(w.round(), {"bundles": 1, "certs": 1, "conflicts": 1, "slashes": 1})
        (conflict,), (slash,) = self.out("conflicts"), self.out("slashes")
        self.assertEqual((conflict["kind"], conflict["signer"], conflict["slashable"]), (K.ROOT, 3, True))
        values = []
        for r in (first, second):
            a = S.root_of(r)
            values.append(f"({T0}, 0x{a.markets_root.hex()}, {a.seq_no}, 0x{a.beacon.hex()}, 0x{r['signature']})")
        self.assertEqual(self.check_slash(slash, "slash_f3_root"), f"Right(Left(({values[0]}, {values[1]})))")

    def test_two_roots_at_one_sequence_from_another_log(self):
        append(log_path(self.base, 6), self.second_root(time=T0 + 60))
        self.assertEqual(self.watcher().round()["slashes"], 1)
        self.assertEqual(self.out("conflicts")[0]["slot"], ["seq_no", 1])

    def check_votes(self, second, epochs):
        append(log_path(self.base, 3), second)
        self.assertEqual(self.watcher().round()["slashes"], 1)
        (conflict,), (slash,) = self.out("conflicts"), self.out("slashes")
        self.assertEqual(conflict["kind"], K.STEP)
        value = self.check_slash(slash, "slash_qc")
        votes = []
        for r, epoch in zip((self.log(3)[0], second), epochs, strict=True):
            message = bytes.fromhex(r["checkpoint"])
            rows = [message[i:i + 50].hex() for i in range(78, len(message), 50)]
            cells = ", ".join(f"Some((0x{x[:64]}, 0x{x[64:96]}, 0x{x[96:]}))" for x in rows)
            cells += ", None" * (25 - len(rows))
            votes.append(f"({epoch}, {len(rows)}, [{cells}], 0x{r['vote']})")
        head = f"0x{CHAIN.hex()}, 0x{Q.committee_digest(KEYS).hex()}, {T0}"
        self.assertEqual(value, f"Right(Right(Left(({head}, {votes[0]}, {votes[1]}))))")

    def test_two_votes_for_one_step(self):
        self.check_votes(self.second_vote(anchors=(Q.Anchor(0, 5), Q.Anchor(22, 6))), (7, 7))

    def test_two_votes_across_epochs(self):
        self.check_votes(self.second_vote(epoch=8), (7, 8))

    def test_one_root_under_two_beacons_is_recorded_and_not_slashed(self):
        root = S.root_of(self.log(3)[0]).markets_root
        append(log_path(self.base, 3), self.second_root(markets_root=root, beacon=b"\x13" * 32))
        new = self.watcher().round()
        self.assertEqual((new["conflicts"], new["slashes"]), (1, 0))
        self.assertFalse(self.out("conflicts")[0]["slashable"])

    def test_a_restart_neither_forgets_nor_repeats(self):
        w = self.watcher()
        w.round()
        w.close()
        append(log_path(self.base, 3), self.second_root())        # the first root is known from the state only
        w = self.watcher()
        self.assertEqual(w.round(), {"bundles": 0, "certs": 0, "conflicts": 1, "slashes": 1})
        w.close()
        append(log_path(self.base, 4), self.second_root(), self.second_root(markets_root=b"\x43" * 32))
        os.unlink(log_path(self.base, 3))                         # and its cursor outlives the source
        w = self.watcher()
        self.assertEqual(w.round(), {"bundles": 0, "certs": 0, "conflicts": 0, "slashes": 0})
        self.assertIn(log_path(self.base, 3), w.errors)
        self.assertEqual((len(self.out("conflicts")), len(self.out("slashes"))), (1, 1))

    def test_a_crash_between_commit_and_logs_loses_and_repeats_nothing(self):
        append(log_path(self.base, 3), self.second_root())
        w = self.watcher()
        with mock.patch.object(S.os, "write", side_effect=OSError("full")):
            self.assertRaises(OSError, w.round)
        self.assertEqual(self.out("slashes"), [])
        w.close()
        self.assertEqual(set(self.watcher().round().values()), {0})
        for name in ("bundles", "certs", "conflicts", "slashes"):
            self.assertEqual(len(self.out(name)), 1, name)

    def test_a_failed_commit_is_done_again(self):
        append(log_path(self.base, 3), self.second_root())
        w = self.watcher()
        with mock.patch.object(S, "write_durable", side_effect=OSError("disk")):
            self.assertRaises(OSError, w.round)
        self.assertEqual(w.round(), {"bundles": 1, "certs": 1, "conflicts": 1, "slashes": 1})

    def test_the_chain_hooks(self):
        append(log_path(self.base, 3), self.second_root())
        coins, sent = [dict(BOND_COIN)], []

        def broadcast(slash):
            sent.append(slash["coin"]["txid"])
            if len(sent) == 1:
                raise OSError("node away")
            return slash["txid"]

        w = self.watcher(find_coins=lambda bond: coins, broadcast=broadcast)
        self.assertEqual(w.round()["slashes"], 1)
        self.assertEqual(len(w.errors), 1)
        self.assertEqual(w.round()["slashes"], 0)
        coins.append({"txid": "cd" * 32, "vout": 0, "amount": 100, "state": 1})    # found later, under notice
        coins.append({"txid": "ce" * 32, "vout": 0, "amount": 1})                  # too small to split
        self.assertEqual(w.round()["slashes"], 1)
        w.round()
        self.assertEqual(sent, ["ab" * 32, "ab" * 32, "cd" * 32])
        late = self.out("slashes")[1]
        self.assertEqual((late["burn"]["amount"], late["presenter"]["amount"]), (95, 5))
        self.assertEqual(late["witness"]["STATE"]["value"], "1")

    def test_evidence_is_kept_unless_told_otherwise(self):
        w = self.watcher()
        w.round()
        w.close()
        self.clock.now += 400 * 86400
        w = self.watcher()
        w.round()
        self.clock.now += W.PRUNE_EVERY + 1
        w.round()
        self.assertEqual(len(w.detector.rows()), 14)
        append(log_path(self.base, 3), self.second_root())        # a year late, and still a slash
        self.assertEqual(w.round()["slashes"], 1)

    def test_a_window_of_zero_days_is_not_for_ever(self):
        w = self.watcher(config={"retain_days": 0})
        w.round()
        self.assertEqual(len(w.detector.rows()), 14)
        self.clock.now += W.PRUNE_EVERY + 1
        w.round()
        self.assertEqual(w.detector.rows(), [])

    def test_old_evidence_is_dropped(self):
        w = self.watcher(config={"retain_days": 1})
        w.round()
        first = os.path.join(self.base, "out", "perp-evidence.log.0")
        self.assertEqual(len(records(first)), 14)
        w.close()
        self.clock.now += 2 * 86400
        w = self.watcher(config={"retain_days": 1})
        self.assertFalse(os.path.exists(first))
        self.assertEqual(w.detector.rows(), [])
        w.round()
        w.close()
        self.assertEqual(set(self.watcher().round().values()), {0})


class Bond(unittest.TestCase):
    def evidence(self, *roots):
        detector = K.EquivocationDetector(KEYS)
        for root in roots:
            found = detector.observe_root(P.AttestationV3(KEYS[2], T0, root * 32, 1, b"\xaa" * 32).sign(SECRETS[2]))
        return found

    def test_the_address_vectors(self):
        """From sequentia-contracts, templates/seqdex_oracle_bond_2/vectors.json."""
        key = "04e735a2a3b97c355b36aaedc221c8e467bacc976684ca694ad130f7630de6ec"
        asset = bytes.fromhex("faf4732db47da96b9e3b5bce4348aa40986d2fb1ca969a5d6825e2bb7c1e7f11")[::-1].hex()
        cmr = bytes.fromhex("bff929f0fa17d2b14baa4fb4230e202f2380073d88d15c80c1f72a661a0d8c40")
        for notice, state, program, block in (
                (0x401000, 0, "c64ac84686b63e838487358b004e7402f4998d21beb4ea312c10d0489739d495",
                 "be/3ff05b568d8590bad3589ad82dc8f5e8919665372d39baf6159d1e266ecd3dce"),
                (0x401003, 1, "6b6c80dbae7e779135af65ec21af3fb60a940b832fed408002aeea76aade6877",
                 "be/44dbde04233ce1411b35b74f406a824c2e15536e22bc8dea722786c6037968e1"),
                (0x401004, 0, "98647fe6de797da847daec17b3171fca6bad8184f8ba152490f4a58682c07a36",
                 "bf/7dbeadcfd6310ac3306860369f21c2daeb77cc5ad9af22f36d44c0356398047a")):
            bond = W.PerpBond(bytes.fromhex(key), asset, notice, cmr)
            self.assertEqual(bond.spk(state), "5120" + program)
            self.assertEqual(bond.control_block(state).hex(), block.replace("/", A.NUMS.hex()))

    def test_the_burn(self):
        for amount, burn in ((1, 0), (19, 18), (20, 19), (21, 19), (100, 95),
                             (18_446_744_073_709_551_615, 17_524_406_870_024_074_034)):
            self.assertEqual(W.burn_least(amount), burn)
            self.assertEqual(W.burn_least(amount), 9_500 * amount // 10_000)

    def test_fees_and_refusals(self):
        bond = W.PerpBond(KEYS[2], BOND_ASSET, 0x40049E, bytes(32))
        fault, pay_to = self.evidence(b"a", b"b"), bytes.fromhex(PAY_TO)
        slash = W.compose_slash(bond, BOND_COIN, fault, pay_to, 2)
        self.assertEqual([o.amount for o in T.Tx.parse(slash["tx"]).vout], [950_019, 50_000, 2])
        self.assertTrue(T.Tx.parse(slash["tx"]).vout[2].is_fee)
        other = W.PerpBond(KEYS[1], BOND_ASSET, 0x40049E, bytes(32))
        for fee, outputs in ((50_001, [950_019, 1, 50_001]), (50_002, [950_019, 50_002]), (2**60, [950_019, 50_002])):
            slash = W.compose_slash(bond, BOND_COIN, fault, pay_to, fee)    # too small for the fee: none
            self.assertEqual([o.amount for o in T.Tx.parse(slash["tx"]).vout], outputs)
            self.assertEqual(slash["fee"], outputs[2] if len(outputs) == 3 else 0)
        for args in ((other, BOND_COIN, fault, pay_to), (bond, BOND_COIN | {"amount": 1}, fault, pay_to, 5),
                     (bond, BOND_COIN, fault, b""), (bond, BOND_COIN | {"amount": True}, fault, pay_to),
                     (bond, BOND_COIN | {"txid": "ab"}, fault, pay_to),
                     (bond, BOND_COIN | {"state": 2}, fault, pay_to),
                     (bond, BOND_COIN, replace(fault, second=fault.first), pay_to)):
            self.assertRaises(ValueError, W.compose_slash, *args)
        self.assertRaises(ValueError, W.PerpBond, KEYS[2], BOND_ASSET, 144, bytes(32))    # a lock in blocks

    def test_an_anchor_of_another_length_is_refused(self):
        vote = Q.Checkpoint(CHAIN, Q.committee_digest(KEYS), 7, T0, (Q.Anchor(0, 5),))
        self.assertIn("Some(", W._vote_value(vote.message(), bytes(64)))
        for size in (49, 51):
            row = mock.Mock(message=lambda size=size: bytes(size))
            with mock.patch.object(W.Checkpoint, "decode", return_value=mock.Mock(epoch=7, anchors=(row,))):
                self.assertRaises(ValueError, W._vote_value, vote.message(), bytes(64))

    def test_satisfy_places_the_witness(self):
        bond = W.PerpBond(KEYS[2], BOND_ASSET, 0x40049E, bytes(32))
        slash = W.compose_slash(bond, BOND_COIN, self.evidence(b"a", b"b"), bytes.fromhex(PAY_TO))
        ran = {"cmr": W.CMR, "executed": True, "witness_hex": "01", "program_hex": "02"}
        with mock.patch.object(W.B, "seqc", return_value=ran) as run:
            tx = T.Tx.parse(W.satisfy(slash, "seqc", "source", "00" * 32)["raw"])
        self.assertEqual(run.call_args.args[1]["witness"], slash["witness"])
        self.assertEqual([x.hex() for x in tx.vin[0].witness], ["01", "02", W.CMR, slash["control_block"]])
        self.assertEqual(tx.txid(), slash["txid"])
        for bad in (ran | {"cmr": "00"}, ran | {"executed": False}):
            with mock.patch.object(W.B, "seqc", return_value=bad):
                self.assertRaises(ValueError, W.satisfy, slash, "seqc", "source", "00" * 32)


class Reading(Offline):
    def read(self, data, cursor, **kw):
        path = os.path.join(self.base, "log")
        Path(path).write_bytes(data)
        return W.read_new(path, cursor, **kw)

    def test_only_whole_new_lines(self):
        lines, cursor = self.read(b"a\nb\nhal", {})
        self.assertEqual((lines, cursor), ([b"a", b"b"], {"offset": 4, "inside": False}))
        self.assertEqual(self.read(b"a\nb\nhal", cursor), ([], cursor))
        lines, cursor = self.read(b"a\nb\nhalf\n", cursor)
        self.assertEqual((lines, cursor["offset"]), ([b"half"], 9))

    def test_a_replaced_log_is_read_again(self):
        cursor = {"offset": 9, "inside": False}
        self.assertEqual(self.read(b"new\n", cursor)[0], [b"new"])
        self.assertEqual(self.read(b"longer than before\n", cursor)[0], [b"longer than before"])
        self.assertEqual(self.read(b"", cursor), ([], {"offset": 0, "inside": False}))

    def test_bounded_reads_pass_an_endless_line(self):
        data, cursor, got = b"x" * 50 + b"\nok\nfine\n", {}, []
        for _ in range(12):
            lines, cursor = self.read(data, cursor, max_bytes=16)
            got += lines
        self.assertEqual((got, cursor["offset"]), ([b"ok", b"fine"], len(data)))

    def test_a_log_replaced_inside_an_endless_line_is_read_again(self):
        lines, cursor = self.read(b"x" * 16, {}, max_bytes=16)
        self.assertEqual((lines, cursor), ([], {"offset": 16, "inside": True}))
        self.assertEqual(self.read(b"x" * 16, cursor), ([], cursor))    # the line may still grow
        self.assertEqual(self.read(b"new\n", cursor), ([b"new"], {"offset": 4, "inside": False}))
        self.assertEqual(self.read(b"", cursor), ([], {"offset": 0, "inside": False}))
        self.assertEqual(self.read(b"a line of 15 by\nnext\n", cursor)[0], [b"a line of 15 by", b"next"])

        def gone(request, timeout):
            if request.get_header("Range") != "bytes=0-15":
                raise urllib.error.HTTPError(request.full_url, 416, "range", {}, None)
            return contextlib.nullcontext(mock.Mock(spec=["status", "headers", "read"], status=206, read=body.read,
                                                    headers={"Content-Range": "bytes 0-3/4"}))
        body = io.BytesIO(b"new\n")
        with mock.patch.object(W.W, "_build_tracked_opener", lambda sockets: mock.Mock(open=gone)):
            self.assertEqual(W.read_new("https://x/log", cursor, max_bytes=16),
                             ([b"new"], {"offset": 4, "inside": False}))

    def test_only_regular_files_are_read(self):
        fifo = os.path.join(self.base, "fifo")
        os.mkfifo(fifo)
        before = len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None
        for path in (fifo, self.base, "/dev/zero"):
            began = time.monotonic()
            with self.assertRaisesRegex(ValueError, "not a regular file"):
                W.read_new(path, {}, timeout=5)
            self.assertLess(time.monotonic() - began, 4)
        if before is not None:
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_a_stalled_disk_times_out(self):
        path = os.path.join(self.base, "log")
        Path(path).write_bytes(b"a\n")
        with mock.patch.object(W.os, "pread", lambda *_: time.sleep(1)):
            self.assertRaises(TimeoutError, W.read_new, path, {}, timeout=0.1)

    def test_a_stalled_reader_is_the_only_one_for_its_path(self):
        path = os.path.join(self.base, "log")
        Path(path).write_bytes(b"a\n")
        resume, threads, opened = threading.Event(), [], []
        self.addCleanup(resume.set)
        thread, open_, pread = threading.Thread, os.open, os.pread

        def start(**kw):
            threads.append(thread(**kw))
            return threads[-1]

        def count(name, *args):
            opened.append(name)
            return open_(name, *args)

        def stall(*args):
            resume.wait(60)
            return pread(*args)
        with mock.patch.object(W.threading, "Thread", start), mock.patch.object(W.os, "open", count), \
                mock.patch.object(W.os, "pread", stall):
            with self.assertRaisesRegex(TimeoutError, "exceeded"):
                W.read_new(path, {}, timeout=0.5)
            for name in (path, path, os.path.relpath(path)):
                began = time.monotonic()
                with self.assertRaisesRegex(TimeoutError, "previous read still blocked"):
                    W.read_new(name, {}, timeout=30)
                self.assertLess(time.monotonic() - began, 5)
                self.assertEqual((len(threads), opened), (1, [path]))
            resume.set()
            threads[0].join(30)
            self.assertFalse(threads[0].is_alive())
            self.assertEqual(W.read_new(path, {}, timeout=30)[0], [b"a"])
            self.assertEqual((len(threads), opened), (2, [path] * 2))
        with mock.patch.object(thread, "start", side_effect=RuntimeError("no thread")):
            self.assertRaises(RuntimeError, W.read_new, path, {})
        self.assertEqual(W.read_new(path, {})[0], [b"a"])    # a reader that never ran blocks nothing

    def test_urls(self):
        body = b"a\nbb\nccc\n"

        class Response(io.BytesIO):
            def __init__(self, status, data, headers):
                super().__init__(data)
                self.status, self.headers = status, headers

        def server(honours):
            def serve(request, timeout):
                first, last = (int(x) for x in request.get_header("Range")[6:].split("-"))
                if not honours:
                    return Response(200, body, {})
                if first >= len(body):
                    raise urllib.error.HTTPError(request.full_url, 416, "range", {}, None)
                return Response(206, body[first:last + 1], {"Content-Range": f"bytes {first}-{last}/{len(body)}"})
            return mock.Mock(open=serve)

        for honours in (True, False):
            with mock.patch.object(W.W, "_build_tracked_opener", lambda sockets: server(honours)):
                lines, cursor = W.read_new("https://x/log", {}, max_bytes=5)
                self.assertEqual(lines, [b"a", b"bb"])
                if not honours:                       # never the whole log again for its tail
                    with self.assertRaisesRegex(ValueError, "answered 200, not 206"):
                        W.read_new("https://x/log", cursor, max_bytes=5)
                    continue
                lines, cursor = W.read_new("https://x/log", cursor, max_bytes=5)
                self.assertEqual((lines, cursor["offset"]), ([b"ccc"], 9))
                self.assertEqual(W.read_new("https://x/log", cursor)[0], [])
                self.assertEqual(W.read_new("https://x/log", {"offset": 99})[0], [b"a", b"bb", b"ccc"])
        for headers in ({}, {"Content-Range": "bytes 0-4/9"}):
            wrong = mock.Mock(open=lambda request, timeout: Response(206, body, headers))
            with mock.patch.object(W.W, "_build_tracked_opener", lambda sockets: wrong):
                with self.assertRaisesRegex(ValueError, "another range"):
                    W.read_new("https://x/log", {"offset": 5})

    def test_a_stalled_url_times_out(self):
        stalled = mock.Mock(open=lambda request, timeout: time.sleep(1))
        with mock.patch.object(W.W, "_build_tracked_opener", lambda sockets: stalled):
            self.assertRaises(TimeoutError, W.read_new, "http://x/log", {}, timeout=0.1)


class Configs(Offline):
    def test_unknown_and_wrong_settings_are_refused(self):
        for changes in ({"source": {"type": "odd"}}, {"source": {"type": "file"}}, {"epoch": -1},
                        {"source": {"type": "static", "markets": {"BTCUSD": {}}}}, {"chain_id": "77"},
                        {"source": {"type": "http", "url": "http://feed.example/x"}}, {"poll": 0},
                        {"committee": [KEYS[0].hex()] * 7}, {"beacon": {"coin": []}}, {"max_age": "1"},
                        {"peers": []}, {"peers": [5]}, {"leader_timeout": 0},
                        {"max_deviation_bps": -1}, {"max_deviation_bps": 5001},
                        {"max_deviation_bps": True}, {"max_premium_e8": -1},
                        {"max_premium_e8": 2_000_001}, {"max_premium_e8": True},
                        {"max_funding_rate_e8": -1}, {"max_funding_rate_e8": 100_001},
                        {"max_spread_bps": -1}, {"max_spread_bps": 5001}):
            with self.assertRaises(SystemExit, msg=str(changes)):
                S.PerpSigner(signer_config(self.base, 1, **changes))
        for changes in ({"signers": []}, {"pay_to": ""}, {"seqc": "seqc"}, {"max_bytes": 0}, {"fee_atoms": -1}):
            with self.assertRaises(SystemExit, msg=str(changes)):
                W.PerpWatcher(watcher_config(self.base, **changes))
        path = os.path.join(self.base, "c.json")
        for cfg in (signer_config(self.base, 1, typo=1), [], {"keyfile": "x"}):
            Path(path).write_text(json.dumps(cfg))
            self.assertRaises(SystemExit, S.load_config, path)

    def test_the_examples_load(self):
        deploy = os.path.join(ROOT, "deploy")
        cfg = S.load_config(os.path.join(deploy, "perp-signer.example.json"))
        self.assertIsInstance(S.build_source(cfg["source"], 5), S.JsonSource)
        S.refuse_unknown("beacon", cfg["beacon"], S.BEACON_KEYS)
        cfg = W.load_config(os.path.join(deploy, "perp-watcher.example.json"))
        self.assertEqual(len(cfg["signers"]), 7)
        for s in cfg["signers"]:
            S.refuse_unknown("signer", s, W.SIGNER_KEYS)


def live_markets(base_price, *, spread_bps=0, premium_e8=0, open_seconds=0, cycle=0):
    """All 25 markets with signer-specific live prices, 5s TWAP samples and futures legs."""
    out = {}
    for m in C.CATALOG:
        p = (base_price + m.market_id) * F.E8 * (10_000 + spread_bps) // 10_000
        obs = {"open": True, "premium_e8": premium_e8}
        if m.roll_seconds:
            f1 = p
            f2 = (base_price + m.market_id + 2) * F.E8 * (10_000 + spread_bps) // 10_000
            idx = F.futures_index(f1, f2, open_seconds)
            mark = F.mark_price(idx, premium_e8)
            obs.update(futures=[f1, f2], open_seconds=open_seconds, cycle=cycle,
                       samples=[mark - (11 - k) * 100 for k in range(11)])
        else:
            mark = F.mark_price(p, premium_e8)
            obs.update(price=p, samples=[mark - (11 - k) * 100 for k in range(11)])
        out[m.symbol] = obs
    return out


class LiveSource:
    flat_samples = False

    def __init__(self, clock, fn):
        self.clock, self.fn = clock, fn

    def snapshot(self, now):
        step = int(self.clock.now) // 60 * 60
        return {"step": step, "markets": self.fn(step)}


class SharedProposals(Offline):
    def peer_paths(self):
        return [log_path(self.base, i) for i in range(1, 8)]

    def watcher(self, **changes):
        w = W.PerpWatcher(watcher_config(self.base, **changes), clock=self.clock)
        self.addCleanup(w.close)
        return w.open()

    def out(self, name):
        return records(os.path.join(self.base, "out", f"perp-{name}.log"))

    def peer_signer(self, index, source, **changes):
        defaults = {"peers": self.peer_paths(), "leader_timeout": 15, "max_deviation_bps": 100}
        return self.signer(index, source=source, **(defaults | changes))

    def test_five_of_seven_with_differing_live_feeds_converge_across_minutes(self):
        spreads = {1: -30, 2: -15, 3: 0, 4: 12, 5: 28, 6: -7, 7: 19}
        premiums = {1: -5_000, 2: -2_000, 3: 0, 4: 2_500, 5: 6_000, 6: 1_000, 7: -3_000}
        # Two signers stay offline; the five online signers have distinct live feeds.
        l0 = Q.slot_leader(T0, 0, epoch=7)
        offline = {Q.slot_leader(T0, 5, epoch=7), Q.slot_leader(T0, 6, epoch=7)}
        online = [i for i in range(1, 8) if i not in offline]
        self.assertEqual(len(online), 5)
        self.assertIn(l0, online)

        sources = {
            i: LiveSource(
                self.clock,
                lambda step, i=i: live_markets(
                    100 + (step - T0) // 60 * 5,
                    spread_bps=spreads[i],
                    premium_e8=premiums[i],
                    open_seconds=600 + (step - T0),
                ),
            )
            for i in online
        }
        w = self.watcher()

        # Minute 1: followers tick BEFORE the slot leader, then complete their votes on the next pass.
        followers = [i for i in online if i != l0]
        for i in followers:
            s = self.peer_signer(i, sources[i])
            self.assertEqual((s.tick(), s.errors), (1, {}))
            self.assertLess(s.core.voted_step, T0)
            s.close()
        # Leader ticks and signs both its proposal and its vote in one pass.
        s_leader = self.peer_signer(l0, sources[l0])
        self.assertEqual((s_leader.tick(), s_leader.errors), (1, {}))
        self.assertEqual(s_leader.core.voted_step, T0)
        s_leader.close()
        # Followers restart from persisted state and cast identical votes for the leader's checkpoint.
        for i in followers:
            s = self.peer_signer(i, sources[i])
            self.assertEqual((s.tick(), s.errors), (1, {}))
            self.assertEqual(s.core.voted_step, T0)
            s.close()
        # Format 3 roots remain signer-specific while QuorumStepCert votes match byte for byte.
        roots = {S.root_of(self.log(i)[0]).markets_root for i in online}
        self.assertEqual(len(roots), 5)
        voted_cps = {
            next(r["checkpoint"] for r in self.log(i) if "checkpoint" in r)
            for i in online
        }
        self.assertEqual(len(voted_cps), 1)
        self.assertEqual(w.round(), {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})

        # Minute 2: signers read the Minute-1 QuorumStepCert, accrue funding + WTI/BRENT/COPPER roll,
        # and converge again even when the Minute-2 primary leader is offline.
        self.clock.now = T0 + 60
        for i in online:
            s = self.peer_signer(i, sources[i])
            self.assertEqual((s.tick(), s.errors), (1, {}))
            s.close()
        # Advance clock past leader_timeout in case T0+60's rank-0 leader is in `offline`.
        self.clock.now = T0 + 60 + 30
        for i in online:
            s = self.peer_signer(i, sources[i])
            s.tick()
            self.assertEqual((s.core.voted_step, s.errors), (T0 + 60, {}))
            s.close()
        self.assertEqual(w.round(), {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})
        certs = self.out("certs")
        self.assertEqual(len(certs), 2)
        cert2 = Q.QuorumStepCert.decode(bytes.fromhex(certs[1]["cert"]))
        self.assertTrue(cert2.verify(KEYS, chain_id=CHAIN, epoch=7, step=T0 + 60, market_ids=IDS))
        self.assertEqual(cert2.checkpoint.anchors[22].roll_seconds, 660)
        self.assertNotEqual(cert2.checkpoint.anchors[0].i_fund, 0)

    def test_signers_reject_manipulated_leader_proposal_and_rotate_to_fallback(self):
        l0 = Q.slot_leader(T0, 0, epoch=7)
        l1 = Q.slot_leader(T0, 1, epoch=7)
        honest = [Q.slot_leader(T0, r, epoch=7) for r in range(1, 6)]
        self.assertEqual(honest[0], l1)

        # Rank-0 leader proposes prices 300 bps above honest feeds (exceeding 100 bps bound).
        bad_src = LiveSource(self.clock, lambda step: live_markets(100, spread_bps=300))
        s0 = self.peer_signer(l0, bad_src)
        self.assertEqual(s0.tick(), 1)
        s0.close()

        # Plant a foreign-chain proposal signed by l1 and stripped openings for l1 in l0's log:
        # neither can spoil l1's real proposal or openings once l1 unlocks.
        other_cp = Q.Checkpoint(b"\x99" * 32, Q.committee_digest(KEYS), 7, T0,
                                (Q.Anchor(0, 0),))
        foreign_prop = Q.CheckpointProposal(KEYS[l1 - 1], b"\x55" * 32, 1,
                                            other_cp).sign(SECRETS[l1 - 1])
        append(log_path(self.base, l0), {"proposal": foreign_prop.message().hex(),
                                         "proposal_signature": foreign_prop.signature.hex()})

        honest_sources = {
            i: LiveSource(self.clock, lambda step, k=k: live_markets(100, spread_bps=(k - 2) * 8))
            for k, i in enumerate(honest)
        }
        for i in honest:
            s = self.peer_signer(i, honest_sources[i])
            self.assertEqual(s.tick(), 1)
            self.assertLess(s.core.voted_step, T0)
            self.assertIn("proposal", s.errors)
            self.assertIn(f"signer {l0}", s.errors["proposal"])
            s.close()
        append(log_path(self.base, l0), dict(self.log(l1)[0], openings=[]))

        # After leader_timeout, all five honest signers reject l0, rotate to l1, and certify l1.
        self.clock.now = T0 + 15
        for i in honest:
            s = self.peer_signer(i, honest_sources[i])
            self.assertEqual((s.tick(), s.errors), (1, {}))
            self.assertEqual(s.core.voted_step, T0)
            s.close()

        w = self.watcher()
        self.assertEqual(w.round(), {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})
        cert = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[0]["cert"]))
        l1_prop = S.proposal_of(self.log(l1)[0])
        self.assertEqual(cert.checkpoint, l1_prop.checkpoint)
        self.assertEqual(set(self.out("certs")[0]["signers"]), set(honest))

    def test_two_offline_leaders_rotate_and_interrupted_commits_never_double_sign(self):
        # Ranks 0 and 1 are both offline; ranks 2..6 (five signers) are online.
        online = [Q.slot_leader(T0, r, epoch=7) for r in range(2, 7)]
        l2 = online[0]
        sources = {
            i: LiveSource(self.clock, lambda step, r=r: live_markets(100, spread_bps=(r - 2) * 6))
            for r, i in enumerate(online)
        }

        # Simulate a crash just before rename during Phase 1 on l2; restart adopts state.tmp cleanly.
        state_l2 = log_path(self.base, l2) + ".state"
        kept = []
        s2 = self.peer_signer(l2, sources[l2])
        with mock.patch.object(S.os, "replace",
                               side_effect=lambda tmp, _: (kept.append(Path(tmp).read_bytes()),
                                                           (_ for _ in ()).throw(OSError("crash")))):
            self.assertRaises(OSError, s2.tick)
        s2.close()
        Path(state_l2 + ".tmp").write_bytes(kept[0])
        s2 = self.peer_signer(l2, sources[l2])
        self.assertEqual(s2.tick(), 0)
        self.assertEqual((s2.core.seq_no, s2.core.step, s2.core.voted_step), (1, T0, 0))
        s2.close()

        for i in online[1:]:
            s = self.peer_signer(i, sources[i])
            self.assertEqual(s.tick(), 1)
            self.assertEqual(s.core.voted_step, 0)
            s.close()

        # At T0 + 15 only rank 1 is unlocked (also offline), so nobody votes prematurely.
        self.clock.now = T0 + 15
        for i in online:
            s = self.peer_signer(i, sources[i])
            self.assertEqual((s.tick(), s.core.voted_step), (0, 0))
            s.close()

        # At T0 + 30 rank 2 (l2) unlocks; interrupt Phase-2 vote commit on l2 and verify adoption.
        self.clock.now = T0 + 30
        kept_vote = []
        s2 = self.peer_signer(l2, sources[l2])
        with mock.patch.object(S.os, "replace",
                               side_effect=lambda tmp, _: (kept_vote.append(Path(tmp).read_bytes()),
                                                           (_ for _ in ()).throw(OSError("crash")))):
            self.assertRaises(OSError, s2.tick)
        s2.close()
        Path(state_l2 + ".tmp").write_bytes(kept_vote[0])
        s2 = self.peer_signer(l2, sources[l2])
        self.assertEqual(s2.tick(), 0)
        self.assertEqual(s2.core.voted_step, T0)
        s2.close()

        for i in online[1:]:
            s = self.peer_signer(i, sources[i])
            self.assertEqual((s.tick(), s.errors), (1, {}))
            self.assertEqual(s.core.voted_step, T0)
            s.close()

        w = self.watcher()
        self.assertEqual(w.round(), {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})
        cert = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[0]["cert"]))
        self.assertEqual(cert.checkpoint, S.proposal_of(self.log(l2)[0]).checkpoint)

    def test_double_signed_proposals_and_votes_are_caught_without_weakening_slashing(self):
        # Choose a minute where bonded signer 3 is the rank-0 slot leader.
        step = T0
        while Q.slot_leader(step, 0, epoch=7) != 3:
            step += 60
        self.clock.now = step
        src3 = LiveSource(self.clock, lambda s: live_markets(100, spread_bps=0))
        s3 = self.peer_signer(3, src3)
        self.assertEqual(s3.tick(), 1)
        s3.close()
        first_rec = self.log(3)[0]
        first_prop = S.proposal_of(first_rec)

        # Signer 3 equivocates with a second signed CheckpointProposal for the same minute.
        rival_anchors = (replace(first_prop.checkpoint.anchors[0], premium_e8=9_999),) + first_prop.checkpoint.anchors[1:]
        rival_cp = replace(first_prop.checkpoint, anchors=rival_anchors)
        second_prop = Q.CheckpointProposal(KEYS[2], first_prop.markets_root, first_prop.seq_no,
                                           rival_cp).sign(SECRETS[2])
        append(log_path(self.base, 3), {"proposal": second_prop.message().hex(),
                                        "proposal_signature": second_prop.signature.hex()})

        # Honest followers detect signer 3's proposal equivocation, refuse signer 3, and rotate to rank 1.
        honest = [Q.slot_leader(step, r, epoch=7) for r in range(1, 6)]
        sources = {
            i: LiveSource(self.clock, lambda s, k=k: live_markets(100, spread_bps=(k - 2) * 5))
            for k, i in enumerate(honest)
        }
        for i in honest:
            s = self.peer_signer(i, sources[i])
            self.assertEqual(s.tick(), 1)
            self.assertEqual(s.core.voted_step, 0)
            self.assertIn("signer 3 equivocated", s.errors["proposal"])
            s.close()

        self.clock.now = step + 15
        for i in honest:
            s = self.peer_signer(i, sources[i])
            self.assertEqual((s.tick(), s.errors), (1, {}))
            self.assertEqual(s.core.voted_step, step)
            s.close()

        w = self.watcher()
        self.assertEqual(w.round(), {"bundles": 1, "certs": 1, "conflicts": 1, "slashes": 0})
        (prop_conflict,) = self.out("conflicts")
        self.assertEqual((prop_conflict["kind"], prop_conflict["signer"], prop_conflict["slashable"]),
                         (K.PROPOSAL, 3, False))

        # When signer 3 also double-signs a QuorumStepCert vote for the same step, oracle-bond-v2 slashes 95%.
        _, vote2 = rival_cp.sign(SECRETS[2])
        append(log_path(self.base, 3), S.vote_record(rival_cp, (KEYS[2], vote2)))
        self.assertEqual(w.round(), {"bundles": 0, "certs": 0, "conflicts": 1, "slashes": 1})
        self.assertEqual(self.out("conflicts")[1]["kind"], K.STEP)
        self.assertTrue(self.out("conflicts")[1]["slashable"])
        self.assertEqual(self.out("slashes")[0]["path"], "slash_qc")

    def test_missed_certificate_recovers_without_permanent_freeze(self):
        # C1: 5 of 7 signers are online (2 permanently offline). One of the 5 online signers
        # misses reading a certificate; the committee recovers and certifies subsequent minutes.
        offline = {Q.slot_leader(T0 + 60, 5, epoch=7), Q.slot_leader(T0 + 60, 6, epoch=7)}
        online = [i for i in range(1, 8) if i not in offline]
        laggy = Q.slot_leader(T0 + 60, 4, epoch=7)
        self.assertIn(laggy, online)
        sources = {
            i: LiveSource(
                self.clock,
                lambda step, i=i: live_markets(
                    100 + (step - T0) // 60 * 2,
                    spread_bps=(i - 3) * 5,
                    premium_e8=(i - 3) * 1_000,
                    open_seconds=600 + (step - T0),
                ),
            )
            for i in online
        }
        w = self.watcher()
        missing_certs = os.path.join(self.base, "missing-certs.log")
        long_beacon = signer_config(self.base, 1)["beacon"] | {"tau_rot": 3600}

        def make_signer(index, **extra):
            cfg_beacon = signer_config(self.base, index)["beacon"] | {"tau_rot": 3600}
            return self.peer_signer(index, sources[index], beacon=cfg_beacon, **extra)

        def run_minute(step, *, laggy_certs=None):
            self.clock.now = step
            for i in online:
                extra = {} if (i != laggy or laggy_certs is None) else {"certs": laggy_certs}
                s = make_signer(i, **extra)
                s.tick()
                s.close()
            self.clock.now = step + 45
            for i in online:
                extra = {} if (i != laggy or laggy_certs is None) else {"certs": laggy_certs}
                s = make_signer(i, **extra)
                s.tick()
                s.close()
            return w.round()

        # Minute 1 (T0): initial certificate at (i_fund = 0, roll_seconds = 600).
        self.assertIsNotNone(long_beacon)
        self.assertEqual(run_minute(T0)["certs"], 1)

        # Minute 2 (T0 + 60): test Phase-2 PendingRound.cert_checkpoint refresh first:
        # `laggy` (rank 4) runs Phase 1 without seeing cert(T0), then refreshes cert(T0) in Phase 2!
        self.clock.now = T0 + 60
        s_lag = make_signer(laggy, certs=missing_certs)
        self.assertEqual(s_lag.tick(), 1)
        self.assertIsNotNone(s_lag.core.pending)
        self.assertIsNone(s_lag.core.pending.cert_checkpoint)
        s_lag.close()
        for i in online:
            if i != laggy:
                s = make_signer(i)
                s.tick()
                s.close()
        self.clock.now = T0 + 60 + 10
        for i in online:
            s = make_signer(i)
            s.tick()
            self.assertEqual(s.core.voted_step, T0 + 60)
            s.close()
        self.assertEqual(w.round()["certs"], 1)
        cert_t1 = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[-1]["cert"]))
        fund_t1 = cert_t1.checkpoint.anchors[0].i_fund
        self.assertNotEqual(fund_t1, 0)
        self.assertEqual(cert_t1.checkpoint.anchors[22].roll_seconds, 660)

        # Minute 3 (T0 + 120): `laggy` misses cert(T0 + 60) for the ENTIRE minute!
        # Signers 1..4 adopt cert(T0 + 60) = (fund_t1, 660) and accrue, while `laggy` stays on
        # its older certified baseline (0, 600), so T0 + 120 forms no certificate (4 < 5 votes).
        self.assertEqual(run_minute(T0 + 120, laggy_certs=missing_certs)["certs"], 0)

        # Minute 4 (T0 + 180): `laggy` regains access to perp-certs.log (whose newest cert is
        # cert(T0 + 60), step < (T0 + 180) - 60). All 5 signers adopt cert(T0 + 60) as hold
        # baseline without accruing, converge, and certify T0 + 180!
        self.assertEqual(run_minute(T0 + 180)["certs"], 1)
        cert_t3 = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[-1]["cert"]))
        self.assertEqual(cert_t3.checkpoint.step, T0 + 180)
        self.assertEqual(cert_t3.checkpoint.anchors[0].i_fund, fund_t1)
        self.assertEqual(cert_t3.checkpoint.anchors[22].roll_seconds, 660)

        # Minute 5 (T0 + 240): cert(T0 + 180) == step - 60 authorizes normal accrual & roll again!
        self.assertEqual(run_minute(T0 + 240)["certs"], 1)
        cert_t4 = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[-1]["cert"]))
        self.assertEqual(cert_t4.checkpoint.step, T0 + 240)
        self.assertNotEqual(cert_t4.checkpoint.anchors[0].i_fund, fund_t1)
        self.assertEqual(cert_t4.checkpoint.anchors[22].roll_seconds, 840)
        self.assertTrue(offline.isdisjoint(self.out("certs")[-1]["signers"]))

    def test_byzantine_leader_premium_saturation_is_rejected_by_honest_signers(self):
        # H1: Bootstrap open session at T0, then at T0 + 60 rank-0 leader proposes premium +100,000
        # (mark within 10 bps <= 100 bps, saturating funding at +50,000) while honest premium is 0.
        step2 = T0 + 60
        l0 = Q.slot_leader(step2, 0, epoch=7)
        l1 = Q.slot_leader(step2, 1, epoch=7)
        honest = [Q.slot_leader(step2, r, epoch=7) for r in range(1, 6)]
        participants = [l0] + honest
        honest_sources = {
            i: LiveSource(self.clock, lambda step, k=k: live_markets(100, spread_bps=(k - 2) * 4,
                                                                     premium_e8=0))
            for k, i in enumerate(participants)
        }
        w = self.watcher()
        for i in participants:
            s = self.peer_signer(i, honest_sources[i])
            s.tick()
            s.close()
        self.clock.now = T0 + 30
        for i in participants:
            s = self.peer_signer(i, honest_sources[i])
            s.tick()
            s.close()
        self.assertEqual(w.round()["certs"], 1)

        # At T0 + 60 (sessions already open, so premium_e8 is active and funding accrues),
        # l0 proposes +100,000 premium while honest signers observe 0.
        self.clock.now = step2
        bad_src = LiveSource(self.clock, lambda step: live_markets(100, premium_e8=100_000))
        s0 = self.peer_signer(l0, bad_src)
        self.assertEqual(s0.tick(), 1)
        s0.close()

        for i in honest:
            s = self.peer_signer(i, honest_sources[i])
            self.assertEqual(s.tick(), 1)
            self.assertLess(s.core.voted_step, step2)
            self.assertIn("premium deviates", s.errors.get("proposal", ""))
            s.close()

        self.clock.now = step2 + 15
        for i in honest:
            s = self.peer_signer(i, honest_sources[i])
            self.assertEqual((s.tick(), s.errors), (1, {}))
            self.assertEqual(s.core.voted_step, step2)
            s.close()
        self.assertEqual(w.round()["certs"], 1)
        cert = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[-1]["cert"]))
        l1_prop = next(S.proposal_of(r) for r in self.log(l1)
                       if "proposal" in r and r["time"] == step2)
        self.assertEqual(cert.checkpoint, l1_prop.checkpoint)
        self.assertEqual(cert.checkpoint.anchors[0].premium_e8, 0)

    def test_two_stalling_peers_publish_phase1_promptly_and_converge(self):
        # H2: Phase 1 commits and flushes own root + proposal BEFORE reading any peers;
        # 2 stalling peers run in parallel under one shared deadline; verified records are cached.
        stalled_a = "https://stall-a.example/perp-rounds.log"
        stalled_b = "https://stall-b.example/perp-rounds.log"
        online = [Q.slot_leader(T0, r, epoch=7) for r in range(5)]
        offline_peer = Q.slot_leader(T0, 6, epoch=7)
        l0 = online[0]
        peer_list = [log_path(self.base, i) for i in online] + [stalled_a, stalled_b]
        sources = {
            i: LiveSource(self.clock, lambda step, r=r: live_markets(100, spread_bps=(r - 2) * 5))
            for r, i in enumerate(online)
        }
        real_fetch = S.W.fetch
        published_before_peer_read = []
        active_signer_log = [None]

        def fake_fetch(source, timeout=20.0, max_bytes=8388608, tail=True):
            cur_log = active_signer_log[0]
            if cur_log is not None and source in peer_list:
                published_before_peer_read.append(bool(records(cur_log)))
            if source in (stalled_a, stalled_b):
                time.sleep(0.45)
                raise TimeoutError(f"{source} stalled")
            return real_fetch(source, timeout=timeout, max_bytes=max_bytes, tail=tail)

        with mock.patch.object(S.W, "fetch", fake_fetch):
            # Followers and leader tick with 2 peers each stalling 0.45s under a 0.15s shared timeout.
            for i in online[1:] + [l0]:
                active_signer_log[0] = log_path(self.base, i)
                s = self.signer(i, source=sources[i], peers=peer_list,
                                timeout=0.15, leader_timeout=2)
                began = time.monotonic()
                self.assertEqual(s.tick(), 1)
                elapsed = time.monotonic() - began
                # Sequential 0.45s stalls would take >= 0.90s; shared 0.15s deadline returns fast.
                self.assertLess(elapsed, 0.55)
                s.close()

            self.assertTrue(published_before_peer_read)
            self.assertTrue(all(published_before_peer_read))

            # Append an irrelevant older-step proposal/vote to an offline peer log and verify
            # caching + step skipping without touching any active signer's journaled log.
            old_cp = Q.Checkpoint(CHAIN, Q.committee_digest(KEYS), 7, T0 - 60,
                                  tuple(Q.Anchor(m.market_id, 0) for m in C.CATALOG))
            old_prop = Q.CheckpointProposal(KEYS[l0 - 1], b"\x33" * 32, 99,
                                            old_cp).sign(SECRETS[l0 - 1])
            old_vote = old_cp.sign(SECRETS[l0 - 1])
            os.makedirs(os.path.join(self.base, str(offline_peer)), exist_ok=True)
            append(log_path(self.base, offline_peer),
                   {"proposal": old_prop.message().hex(),
                    "proposal_signature": old_prop.signature.hex()},
                   S.vote_record(old_cp, old_vote))
            peer_files = [log_path(self.base, i) for i in online] + [log_path(self.base, offline_peer)]

            active_signer_log[0] = None
            follower = online[1]
            sf = self.signer(follower, source=sources[follower], peers=peer_files,
                             timeout=1, leader_timeout=15)
            # First tick after leader published verifies records once and casts follower's vote.
            self.assertEqual(sf.tick(), 1)
            self.assertEqual(sf.core.voted_step, T0)
            sf.close()

            # Remaining followers cast their votes.
            for i in online[2:]:
                s = self.signer(i, source=sources[i], peers=peer_files,
                                timeout=1, leader_timeout=15)
                self.assertEqual(s.tick(), 1)
                self.assertEqual(s.core.voted_step, T0)
                s.close()

        w = self.watcher()
        self.assertEqual(w.round()["certs"], 1)

        # Verify across two Phase-2 ticks on the same open signer that cached peer records do not
        # re-run schnorr_verify on the second tick.
        self.clock.now = T0 + 60
        l0_next = Q.slot_leader(T0 + 60, 0, epoch=7)
        waiters = [i for i in online if i != l0_next][:4]
        for i in waiters[1:]:
            s = self.peer_signer(i, LiveSource(self.clock, lambda step: live_markets(102)))
            s.tick()
            s.close()
        sw = self.peer_signer(waiters[0], LiveSource(self.clock, lambda step: live_markets(102)))
        self.assertEqual(sw.tick(), 1)
        self.assertLess(sw.core.voted_step, T0 + 60)
        # Drain the second overdue 30s beacon batch before counting peer-verification calls.
        self.clock.now = T0 + 61
        self.assertEqual(sw.tick(), 0)
        calls = []
        real_verify = A.schnorr_verify
        with mock.patch.object(A, "schnorr_verify",
                               side_effect=lambda *args: (calls.append(1), real_verify(*args))[1]):
            self.clock.now = T0 + 65
            self.assertEqual(sw.tick(), 0)
        self.assertEqual(len(calls), 0)
        sw.close()

    def test_late_signer_starts_leader_timeout_at_publish_and_avoids_self_vote(self):
        # M1: Snapshot/signer starts at T0 + 35 (> 2 * leader_timeout). Rank-2 signer must NOT
        # self-vote on its first pass, and must measure leader_timeout from its own publish time.
        l0 = Q.slot_leader(T0, 0, epoch=7)
        l2 = Q.slot_leader(T0, 2, epoch=7)
        online = [Q.slot_leader(T0, r, epoch=7) for r in (0, 2, 3, 4, 5)]
        sources = {
            i: LiveSource(self.clock, lambda step, k=k: live_markets(100, spread_bps=(k - 2) * 4))
            for k, i in enumerate(online)
        }
        self.clock.now = T0 + 35
        s2 = self.peer_signer(l2, sources[l2])
        self.assertEqual(s2.tick(), 1)
        self.assertEqual(s2.core.voted_step, 0)
        self.assertEqual(s2.core.pending.published_at, T0 + 35)
        # 5s after publish (< 15s leader_timeout), rank 2 still has not unlocked itself.
        self.clock.now = T0 + 40
        self.assertEqual((s2.tick(), s2.core.voted_step), (0, 0))
        s2.close()

        # Primary leader l0 publishes at T0 + 42; all 5 signers converge on l0 without split votes.
        self.clock.now = T0 + 42
        for i in online:
            s = self.peer_signer(i, sources[i])
            s.tick()
            s.close()
        for i in online:
            s = self.peer_signer(i, sources[i])
            s.tick()
            self.assertEqual(s.core.voted_step, T0)
            s.close()
        w = self.watcher()
        self.assertEqual(w.round(), {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})
        cert = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[0]["cert"]))
        self.assertEqual(cert.checkpoint, S.proposal_of(self.log(l0)[0]).checkpoint)

    def test_closed_market_with_differing_frozen_local_mark_converges(self):
        # M2: Signer 5 goes offline before a 500 bps Friday close rally on NVDA-USD and WTI-USD,
        # then returns over the weekend while both markets are closed.
        w = self.watcher()

        def weekend_markets(base_price, *, closed=False, close_price=100):
            m = live_markets(base_price)
            if closed:
                m["NVDA-USD"] = {"open": False, "price": close_price * F.E8}
                m["WTI-USD"] = {"open": False,
                                "futures": [close_price * F.E8, (close_price + 2) * F.E8],
                                "open_seconds": 600, "cycle": 0}
            else:
                p_nvda = close_price * F.E8
                m["NVDA-USD"] = {"open": True, "price": p_nvda, "premium_e8": 0,
                                 "samples": [p_nvda] * 11}
                f1, f2 = close_price * F.E8, (close_price + 2) * F.E8
                idx = F.futures_index(f1, f2, 600)
                m["WTI-USD"] = {"open": True, "futures": [f1, f2], "open_seconds": 600,
                                "cycle": 0, "premium_e8": 0, "samples": [idx] * 11}
            return m

        state_cfg = {"closed": False, "close_price": 100, "btc_base": 100}
        src = LiveSource(
            self.clock,
            lambda step: weekend_markets(
                state_cfg["btc_base"],
                closed=state_cfg["closed"],
                close_price=state_cfg["close_price"],
            ),
        )

        def make_weekend_signer(index):
            cfg_beacon = signer_config(self.base, index)["beacon"] | {"tau_rot": 3600}
            return self.peer_signer(index, src, beacon=cfg_beacon)

        # Minute 1 (T0): signers 1..6 certify $100 open print.
        for i in range(1, 7):
            s = make_weekend_signer(i)
            s.tick()
            s.close()
        for i in range(1, 7):
            s = make_weekend_signer(i)
            s.tick()
            s.close()
        self.assertEqual(w.round()["certs"], 1)

        # Minute 2 (T0 + 60, Friday close rally to $105 = +500 bps > 100 bps): signer 5 is down;
        # signers 1, 2, 3, 4, 6 certify $105!
        self.clock.now = T0 + 60
        state_cfg.update(close_price=105, btc_base=101)
        for i in (1, 2, 3, 4, 6):
            s = make_weekend_signer(i)
            s.tick()
            s.close()
        self.clock.now = T0 + 60 + 30
        for i in (1, 2, 3, 4, 6):
            s = make_weekend_signer(i)
            s.tick()
            s.close()
        self.assertEqual(w.round()["certs"], 1)

        # Weekend minutes: signer 6 is offline and signer 5 returns (frozen local mark $100 vs $105)!
        # Run 7 consecutive weekend minutes so every signer (including signer 5) serves as slot leader.
        state_cfg.update(closed=True, close_price=105)
        weekend_online = (1, 2, 3, 4, 5)
        for k in range(2, 9):
            step = T0 + 60 * k
            state_cfg["btc_base"] = 100 + k
            self.clock.now = step
            for i in weekend_online:
                s = make_weekend_signer(i)
                s.tick()
                s.close()
            self.clock.now = step + 30
            for i in weekend_online:
                s = make_weekend_signer(i)
                s.tick()
                self.assertEqual((s.core.voted_step, s.errors), (step, {}))
                s.close()
            self.assertEqual(w.round()["certs"], 1)

    def test_contract_cycle_handoff_4_3_split_recovers_with_five_of_seven(self):
        # 4-3 split right across a futures roll handoff minute, recovering with 5-of-7 online.
        w = self.watcher()
        missing_certs = os.path.join(self.base, "missing-certs.log")
        roll_plan = {
            T0: (C.ROLL_SECONDS, 0, 100),
            T0 + 60: (0, 1, 102),
            T0 + 120: (60, 1, 103),
            T0 + 180: (120, 1, 104),
        }
        sources = {
            i: LiveSource(
                self.clock,
                lambda step, i=i: live_markets(
                    roll_plan[step][2],
                    spread_bps=(i - 4) * 4,
                    open_seconds=roll_plan[step][0],
                    cycle=roll_plan[step][1],
                ),
            )
            for i in range(1, 8)
        }

        def make_signer(index, **extra):
            cfg_beacon = signer_config(self.base, index)["beacon"] | {"tau_rot": 3600}
            return self.peer_signer(index, sources[index], beacon=cfg_beacon, **extra)

        # Minute 1 (T0): all 7 signers certify completed prior roll (432,000, cycle=0).
        self.clock.now = T0
        for i in range(1, 8):
            s = make_signer(i)
            s.tick()
            s.close()
        self.clock.now = T0 + 15
        for i in range(1, 8):
            s = make_signer(i)
            s.tick()
            self.assertEqual(s.core.voted_step, T0)
            s.close()
        self.assertEqual(w.round()["certs"], 1)
        cert0 = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[-1]["cert"]))
        self.assertEqual((cert0.checkpoint.anchors[22].roll_seconds,
                          cert0.checkpoint.anchors[22].cycle), (C.ROLL_SECONDS, 0))

        # Minute 2 (T0 + 60, handoff minute): signers 1..4 see cert(T0) and advance cycle=1,
        # while signers 5..7 miss cert(T0) and stay at cycle=0 -> 4-3 split, 0 certs formed.
        self.clock.now = T0 + 60
        for i in range(1, 8):
            extra = {"certs": missing_certs} if i >= 5 else {}
            s = make_signer(i, **extra)
            s.tick()
            s.close()
        self.clock.now = T0 + 60 + 45
        for i in range(1, 8):
            extra = {"certs": missing_certs} if i >= 5 else {}
            s = make_signer(i, **extra)
            s.tick()
            if i <= 4:
                self.assertEqual(s.core.markets[22].state.cycle, 1)
            else:
                self.assertEqual(s.core.markets[22].state.cycle, 0)
            s.close()
        self.assertEqual(w.round()["certs"], 0)

        # Minute 3 (T0 + 120): 2 of the cycle-1 group (signers 1, 2) go offline, leaving 5-of-7
        # online = {3, 4} (local cycle=1) + {5, 6, 7} (local cycle=0). All 5 read cert(T0),
        # transition to held (0, cycle=1), converge, and certify T0 + 120!
        online = (3, 4, 5, 6, 7)
        self.clock.now = T0 + 120
        for i in online:
            s = make_signer(i)
            s.tick()
            self.assertEqual((s.core.markets[22].state.cycle,
                              s.core.markets[22].state.roll_seconds), (1, 0))
            s.close()
        self.clock.now = T0 + 120 + 45
        for i in online:
            s = make_signer(i)
            s.tick()
            self.assertEqual((s.core.voted_step, s.errors), (T0 + 120, {}))
            s.close()
        self.assertEqual(w.round()["certs"], 1)
        cert2 = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[-1]["cert"]))
        self.assertEqual((cert2.checkpoint.step,
                          cert2.checkpoint.anchors[22].roll_seconds,
                          cert2.checkpoint.anchors[22].cycle), (T0 + 120, 0, 1))

        # Minute 4 (T0 + 180): cert(T0 + 120) == step - 60 resumes normal roll progress (120, cycle=1).
        self.clock.now = T0 + 180
        for i in online:
            s = make_signer(i)
            s.tick()
            s.close()
        self.clock.now = T0 + 180 + 45
        for i in online:
            s = make_signer(i)
            s.tick()
            self.assertEqual(s.core.voted_step, T0 + 180)
            s.close()
        self.assertEqual(w.round()["certs"], 1)
        cert3 = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[-1]["cert"]))
        self.assertEqual((cert3.checkpoint.anchors[22].roll_seconds,
                          cert3.checkpoint.anchors[22].cycle), (120, 1))

    def test_future_dated_roots_are_dropped_and_per_key_cache_is_bounded(self):
        l0 = Q.slot_leader(T0, 0, epoch=7)
        follower = Q.slot_leader(T0, 1, epoch=7)
        byz = Q.slot_leader(T0, 6, epoch=7)
        os.makedirs(os.path.join(self.base, str(byz)), exist_ok=True)
        # Inject future-dated signed roots and 12 conflicting roots at T0 from `byz`.
        future_lines = []
        for idx, fut_time in enumerate((T0 + 60, T0 + 3600, 2**32 - 1), start=100):
            att = P.AttestationV3(KEYS[byz - 1], fut_time, bytes([idx]) * 32, idx,
                                  b"\xaa" * 32).sign(SECRETS[byz - 1])
            future_lines.append({"message": att.message().hex(), "signature": att.signature.hex()})
        flood_lines = []
        for k in range(1, 13):
            att = P.AttestationV3(KEYS[byz - 1], T0, bytes([k]) * 32, k,
                                  b"\xbb" * 32).sign(SECRETS[byz - 1])
            flood_lines.append({"message": att.message().hex(), "signature": att.signature.hex()})
        append(log_path(self.base, byz), *future_lines, *flood_lines)

        src = LiveSource(self.clock, lambda step: live_markets(100))
        sf = self.peer_signer(follower, src)
        self.assertEqual(sf.tick(), 1)
        # Zero future-dated roots are admitted to _verified_roots or _detector.
        self.assertTrue(all(att.time <= T0 for att in sf._verified_roots.values()))
        self.assertTrue(all(v[0] <= T0 for v in sf._detector._messages.values()))
        byz_cached = [att for att in sf._verified_roots.values() if att.key == KEYS[byz - 1]]
        self.assertLessEqual(len(byz_cached), S.MAX_ROOTS_PER_KEY_STEP)
        self.assertIn(KEYS[byz - 1], sf._equivocators)
        sf.close()

    def test_phase2_rejects_certificate_rollback_and_persists_closed_anchor_refresh(self):
        # Part 1: core.cert_step = B (T0 + 60); stale cert A (T0) is rejected in Phase 1 and Phase 2.
        w = self.watcher()
        closed_flag = {"closed": False, "wti_f2": 102 * F.E8}

        def feed_fn(step):
            m = live_markets(100 + (step - T0) // 60)
            if closed_flag["closed"]:
                m["WTI-USD"] = {"open": False,
                                "futures": [100 * F.E8, closed_flag["wti_f2"]],
                                "open_seconds": 0, "cycle": 0}
            else:
                f1, f2 = 100 * F.E8, closed_flag["wti_f2"]
                idx = F.futures_index(f1, f2, 0)
                m["WTI-USD"] = {"open": True, "futures": [f1, f2], "open_seconds": 0,
                                "cycle": 0, "premium_e8": 0, "samples": [idx] * 11}
            return m

        src = LiveSource(self.clock, feed_fn)

        def make_s(index, **extra):
            cfg_beacon = signer_config(self.base, index)["beacon"] | {"tau_rot": 3600}
            return self.peer_signer(index, src, beacon=cfg_beacon, **extra)

        for step in (T0, T0 + 60, T0 + 120):
            self.clock.now = step
            for i in range(1, 6):
                s = make_s(i)
                s.tick()
                s.close()
            self.clock.now = step + 30
            for i in range(1, 6):
                s = make_s(i)
                s.tick()
                s.close()
            self.assertEqual(w.round()["certs"], 1)

        all_certs = self.out("certs")
        self.assertEqual([c["step"] for c in all_certs], [T0, T0 + 60, T0 + 120])
        stale_certs_path = os.path.join(self.base, "stale-certs.log")
        append(stale_certs_path, all_certs[0])  # only cert A (T0 < B = T0 + 60)

        # At T0 + 180, target signer (one of 1..5) already persisted core.cert_step = T0 + 60
        # during T0 + 120, and now reads stale_certs_path containing only cert A (T0).
        self.clock.now = T0 + 180
        target = next(i for i in range(1, 6) if i != Q.slot_leader(T0 + 180, 0, epoch=7))
        st = make_s(target, certs=stale_certs_path)
        self.assertEqual(st.core.cert_step, T0 + 60)
        self.assertEqual(st.tick(), 1)
        self.assertEqual(st.core.cert_step, T0 + 60)
        self.assertEqual(st.core.pending.cert_checkpoint.step, T0 + 60)
        # Even if legacy state had pending.cert_checkpoint = None with core.cert_step = T0 + 60,
        # Phase 2 refuses rollback to stale cert A (T0).
        legacy_trial = replace(st.core, cert_checkpoint=None,
                               pending=replace(st.core.pending, cert_checkpoint=None))
        st._vote_pending(legacy_trial, T0 + 180 + 5, {}, first_pass=False)
        self.assertEqual(legacy_trial.cert_step, T0 + 60)
        self.assertIsNone(legacy_trial.pending.cert_checkpoint)
        st.close()

        # Part 2: Closed-market Phase-2 refresh updates persisted Priced legs/anchor on disk.
        base2 = os.path.join(self.base, "refresh_case")
        os.makedirs(os.path.join(base2, "out"))
        clock2 = Clock(T0)
        w2 = W.PerpWatcher(watcher_config(base2), clock=clock2).open()
        self.addCleanup(w2.close)
        mode = {"closed": False, "f2": 102 * F.E8}

        def feed2(step, *, f2_override=None):
            m = live_markets(100)
            f2 = mode["f2"] if f2_override is None else f2_override
            if mode["closed"]:
                m["WTI-USD"] = {"open": False, "futures": [100 * F.E8, f2],
                                "open_seconds": 0, "cycle": 0}
            else:
                idx = F.futures_index(100 * F.E8, f2, 0)
                m["WTI-USD"] = {"open": True, "futures": [100 * F.E8, f2], "open_seconds": 0,
                                "cycle": 0, "premium_e8": 5_000,
                                "samples": [F.mark_price(idx, 5_000)] * 11}
            return m

        peers2 = [log_path(base2, i) for i in range(1, 8)]
        missing2 = os.path.join(base2, "no-certs.log")

        def open_s2(i, *, f2_override=None, certs_override=None):
            cfg_b = signer_config(base2, i)["beacon"] | {"tau_rot": 3600}
            extra = {"beacon": cfg_b}
            if certs_override is not None:
                extra["certs"] = certs_override
            s = S.PerpSigner(
                signer_config(base2, i, peers=peers2, leader_timeout=15, **extra),
                source=LiveSource(clock2, lambda step: feed2(step, f2_override=f2_override)),
                clock=clock2,
            ).open()
            self.addCleanup(s.close)
            return s

        # T0: signers 1..5 certify WTI at (100, 102, premium=5000), while signer 6 (uncertified)
        # signed (100, 102.10) without receiving cert(T0) yet.
        for i in range(1, 6):
            s = open_s2(i)
            s.tick()
            s.close()
        s6 = open_s2(6, f2_override=10_210_000_000, certs_override=missing2)
        s6.tick()
        s6.close()
        clock2.now = T0 + 15
        for i in range(1, 6):
            s = open_s2(i)
            s.tick()
            s.close()
        self.assertEqual(w2.round()["certs"], 1)
        cert_base = Q.QuorumStepCert.decode(
            bytes.fromhex(records(os.path.join(base2, "out", "perp-certs.log"))[0]["cert"]))

        # T0 + 60: WTI is closed. Signer 6 runs Phase 1 before seeing cert(T0), so its local
        # closed legs start at (100, 102.10). Then Phase 2 sees cert(T0) and refreshes persisted state!
        clock2.now = T0 + 60
        mode["closed"] = True
        s6 = open_s2(6, certs_override=missing2)
        self.assertEqual(s6.tick(), 1)
        self.assertEqual(s6.core.markets[22].legs, (100 * F.E8, 10_210_000_000))
        s6.close()
        for i in range(1, 6):
            s = open_s2(i)
            s.tick()
            s.close()
        clock2.now = T0 + 60 + 15
        s6 = open_s2(6)
        self.assertEqual(s6.tick(), 1)
        self.assertEqual(s6.core.voted_step, T0 + 60)
        self.assertEqual(s6.core.markets[22].legs, (100 * F.E8, 102 * F.E8))
        self.assertEqual(s6.core.markets[22].anchor(), cert_base.checkpoint.anchors[22])
        s6.close()
        # Reload from disk and verify persisted state matches the certified anchor.
        s6_reloaded = open_s2(6)
        self.assertEqual(s6_reloaded.core.markets[22].legs, (100 * F.E8, 102 * F.E8))
        self.assertEqual(s6_reloaded.core.markets[22].anchor(), cert_base.checkpoint.anchors[22])
        s6_reloaded.close()

    def test_bounded_peer_executor_guards_stalled_path_and_closes_cleanly(self):
        l0 = Q.slot_leader(T0, 0, epoch=7)
        follower = Q.slot_leader(T0, 2, epoch=7)
        stalled_idx = Q.slot_leader(T0, 6, epoch=7)
        stalled_path = log_path(self.base, stalled_idx)
        os.makedirs(os.path.dirname(stalled_path), exist_ok=True)
        Path(stalled_path).write_text("{}\n")

        src = LiveSource(self.clock, lambda step: live_markets(100))
        resume = threading.Event()
        self.addCleanup(resume.set)
        stalled_calls = []
        real_fetch = S.W.fetch

        def gated_fetch(source, timeout=20.0, max_bytes=8388608, tail=True):
            if not source.startswith(("http://", "https://")) and (
                    os.path.abspath(source) == os.path.abspath(stalled_path)):
                stalled_calls.append(1)
                resume.wait(30)
            return real_fetch(source, timeout=timeout, max_bytes=max_bytes, tail=tail)

        with mock.patch.object(S.W, "fetch", gated_fetch):
            sf = self.signer(follower, source=src, peers=self.peer_paths(),
                             timeout=0.1, leader_timeout=15)
            self.assertEqual(sf.tick(), 1)
            pool1 = sf._peer_pool
            self.assertIsNotNone(pool1)
            self.assertIn(f"peer {stalled_path}", sf.errors)
            # Second and third ticks reuse the exact same executor and do not spawn another read
            # on stalled_path while the first read is still blocked.
            for offset in (2, 4):
                self.clock.now = T0 + offset
                self.assertEqual(sf.tick(), 0)
                self.assertIs(sf._peer_pool, pool1)
                self.assertEqual(len(stalled_calls), 1)
                self.assertIn("previous read still blocked", sf.errors[f"peer {stalled_path}"])
            # Healthy leader publishes; follower reads leader on the reused pool and votes cleanly!
            sl = self.signer(l0, source=src, peers=self.peer_paths(),
                             timeout=0.1, leader_timeout=15)
            self.assertEqual(sl.tick(), 1)
            sl.close()
            self.clock.now = T0 + 6
            self.assertEqual(sf.tick(), 1)
            self.assertEqual(sf.core.voted_step, T0)
            self.assertEqual(len(stalled_calls), 1)
            # close() returns promptly without hanging on the stalled reader.
            began_close = time.monotonic()
            sf.close()
            self.assertLess(time.monotonic() - began_close, 1.0)
            resume.set()

    def test_repeated_polls_do_not_reverify_valid_or_invalid_signatures(self):
        l0 = Q.slot_leader(T0, 0, epoch=7)
        l1 = Q.slot_leader(T0, 1, epoch=7)
        follower = Q.slot_leader(T0, 2, epoch=7)
        voter = Q.slot_leader(T0, 3, epoch=7)
        cfg_b = lambda idx: signer_config(self.base, idx)["beacon"] | {"tau_rot": 3600}

        # Rank-0 leader publishes a valid signed proposal that is 300 bps out of bounds,
        # so follower must verify and reject l0 on poll 1 and stay pending across polls 2 and 3.
        s0 = self.peer_signer(l0, LiveSource(self.clock, lambda step: live_markets(100, spread_bps=300)),
                              beacon=cfg_b(l0))
        self.assertEqual(s0.tick(), 1)
        s0.close()
        s1 = self.peer_signer(l1, LiveSource(self.clock, lambda step: live_markets(100)),
                              beacon=cfg_b(l1))
        self.assertEqual(s1.tick(), 1)
        s1.close()

        # Add 1 valid vote for l1 plus corrupt/invalid root, proposal, vote and cert signatures!
        l1_prop = S.proposal_of(self.log(l1)[0])
        valid_vote = l1_prop.checkpoint.sign(SECRETS[voter - 1])
        bad_sig = "00" * 64
        append(
            log_path(self.base, l0),
            S.vote_record(l1_prop.checkpoint, valid_vote),
            dict(self.log(l0)[0], signature=bad_sig),
            {"proposal": l1_prop.message().hex(), "proposal_signature": bad_sig},
            {"format": 3, "kind": "vote", "key": KEYS[voter - 1].hex(), "time": T0,
             "checkpoint": l1_prop.checkpoint.message().hex(), "vote": bad_sig},
        )
        bad_cert = Q.QuorumStepCert(
            l1_prop.checkpoint,
            tuple((KEYS[r], bytes(64)) for r in range(5)),
        )
        append(os.path.join(self.base, "out", "perp-certs.log"),
               {"kind": "cert", "step": T0 - 60, "epoch": 7, "cert": bad_cert.encode().hex()})

        sf = self.peer_signer(follower, LiveSource(self.clock, lambda step: live_markets(100)),
                              beacon=cfg_b(follower))
        self.assertEqual(sf.tick(), 1)
        self.assertEqual(sf.core.voted_step, 0)
        self.assertIn(f"signer {l0}", sf.errors.get("proposal", ""))

        calls = []
        real_verify = A.schnorr_verify
        with mock.patch.object(A, "schnorr_verify",
                               side_effect=lambda *args: (calls.append(1), real_verify(*args))[1]):
            for dt in (4, 8):
                self.clock.now = T0 + dt
                self.assertEqual(sf.tick(), 0)
                self.assertEqual(sf.core.voted_step, 0)
        self.assertEqual(len(calls), 0)
        sf.close()

    def test_leader_timeout_origin_is_captured_after_phase1_flush(self):
        l1 = Q.slot_leader(T0, 1, epoch=7)
        cfg_b = signer_config(self.base, l1)["beacon"] | {"tau_rot": 3600}
        s1 = self.peer_signer(l1, LiveSource(self.clock, lambda step: live_markets(100)),
                              beacon=cfg_b, leader_timeout=15)
        real_flush = s1.journal.flush
        flushed = [False]

        def slow_phase1_flush():
            real_flush()
            if not flushed[0] and records(log_path(self.base, l1)):
                flushed[0] = True
                self.clock.now = T0 + 9

        with mock.patch.object(s1.journal, "flush", slow_phase1_flush):
            self.assertEqual(s1.tick(), 1)
        self.assertTrue(flushed[0])
        self.assertEqual(s1.core.pending.published_at, T0 + 9)
        self.assertEqual(s1.core.voted_step, 0)

        # At T0 + 20 (20s after tick start, but only 11s < 15s after flush), rank 1 stays locked.
        self.clock.now = T0 + 20
        self.assertEqual((s1.tick(), s1.core.voted_step), (0, 0))
        # At T0 + 24 (15s after Phase-1 flush), rank 1 unlocks and votes cleanly.
        self.clock.now = T0 + 24
        self.assertEqual((s1.tick(), s1.core.voted_step), (1, T0))
        s1.close()

    def test_unfinished_pending_round_does_not_block_new_minute_phase1_publish(self):
        l2 = Q.slot_leader(T0, 2, epoch=7)
        cfg_b = signer_config(self.base, l2)["beacon"] | {"tau_rot": 3600}
        src = LiveSource(self.clock, lambda step: live_markets(100 + (step - T0) // 60))
        s2 = self.peer_signer(l2, src, beacon=cfg_b, leader_timeout=60)
        # Minute T0 publishes Phase 1 and remains pending (no other peers online).
        self.assertEqual(s2.tick(), 1)
        self.assertEqual((s2.core.step, s2.core.voted_step), (T0, 0))

        # Advance to T0 + 60: Phase 1 for T0 + 60 must flush BEFORE any peer read runs!
        self.clock.now = T0 + 60
        peer_reads_saw_t1_flushed = []
        real_read_peers = s2._read_peer_records

        def check_flushed_first(errors):
            times = [r["time"] for r in self.log(l2) if "proposal" in r]
            peer_reads_saw_t1_flushed.append(T0 + 60 in times)
            return real_read_peers(errors)

        with mock.patch.object(s2, "_read_peer_records", check_flushed_first):
            self.assertEqual(s2.tick(), 1)
        self.assertEqual(peer_reads_saw_t1_flushed, [True])
        self.assertEqual((s2.core.step, s2.core.seq_no, s2.core.voted_step), (T0 + 60, 2, 0))
        # No vote was ever cast for T0, and sequence numbers are strictly monotonic [1, 2].
        self.assertEqual([r["seq_no"] for r in self.log(l2)], [1, 2])
        self.assertFalse(any("vote" in r for r in self.log(l2)))
        s2.close()

    def test_equivocator_exclusion_is_scoped_per_step_across_restart(self):
        # Find step_next = step + 60 where signer 3 is rank-0 slot leader at step_next.
        step = T0
        while Q.slot_leader(step + 60, 0, epoch=7) != 3:
            step += 60
        step_next = step + 60
        self.clock.now = step
        equiv_relay = os.path.join(self.base, "equiv-relay.log")
        peer_list = self.peer_paths() + [equiv_relay]

        def make_s(i):
            cfg_b = signer_config(self.base, i)["beacon"] | {"tau_rot": 3600}
            return self.peer_signer(
                i, LiveSource(self.clock, lambda st, i=i: live_markets(100 + (st - step) // 60,
                                                                       spread_bps=(i - 4) * 3)),
                peers=peer_list,
                beacon=cfg_b,
            )

        # At `step`, signer 3 publishes a proposal plus conflicting root, proposal and vote.
        s3 = make_s(3)
        self.assertEqual(s3.tick(), 1)
        s3.close()
        rec0 = self.log(3)[0]
        prop0 = S.proposal_of(rec0)
        att0 = S.root_of(rec0)
        rival_att0 = replace(att0, markets_root=b"\x77" * 32, signature=b"").sign(SECRETS[2])
        rival_cp0 = replace(prop0.checkpoint,
                            anchors=(replace(prop0.checkpoint.anchors[0], premium_e8=5_000),)
                            + prop0.checkpoint.anchors[1:])
        rival_prop0 = Q.CheckpointProposal(KEYS[2], prop0.markets_root, prop0.seq_no,
                                           rival_cp0).sign(SECRETS[2])
        v_a = prop0.checkpoint.sign(SECRETS[2])
        v_b = rival_cp0.sign(SECRETS[2])
        append(
            equiv_relay,
            {"message": rival_att0.message().hex(), "signature": rival_att0.signature.hex()},
            {"proposal": rival_prop0.message().hex(),
             "proposal_signature": rival_prop0.signature.hex()},
            S.vote_record(prop0.checkpoint, v_a),
            S.vote_record(rival_cp0, v_b),
        )

        # Honest signers (all 6 others) run at `step`: Keep signer_stay open across minutes,
        # while signer_restart closes and restarts from disk between `step` and `step_next`!
        others = [i for i in range(1, 8) if i != 3]
        stay_id, restart_id = others[0], others[1]
        s_stay = make_s(stay_id)
        self.assertEqual(s_stay.tick(), 1)
        self.assertIn(KEYS[2], s_stay._equivocators)
        for i in others[1:]:
            s = make_s(i)
            s.tick()
            s.close()
        self.clock.now = step + 15
        s_stay.tick()
        self.assertEqual(s_stay.core.voted_step, step)
        for i in others[1:]:
            s = make_s(i)
            s.tick()
            self.assertEqual(s.core.voted_step, step)
            s.close()
        w = self.watcher()
        self.assertEqual(w.round()["certs"], 1)

        # At `step_next`, signer 3 is rank-0 slot leader and publishes one valid monotonic round
        # while all `step` equivocation records remain in signer 3's log.
        self.clock.now = step_next
        s3 = make_s(3)
        self.assertEqual(s3.tick(), 1)
        self.assertEqual(s3.core.voted_step, step_next)
        s3.close()

        # Both the continuously-open s_stay AND freshly-restarted s_restart agree on signer 3!
        self.assertEqual((s_stay.tick(), s_stay.errors), (1, {}))
        self.assertEqual(s_stay.core.voted_step, step_next)
        s_stay.close()

        s_restart = make_s(restart_id)
        self.assertEqual((s_restart.tick(), s_restart.errors), (1, {}))
        self.assertEqual(s_restart.core.voted_step, step_next)
        s_restart.close()

        vote_stay = next(r["checkpoint"] for r in self.log(stay_id)
                         if "checkpoint" in r and r["time"] == step_next)
        vote_restart = next(r["checkpoint"] for r in self.log(restart_id)
                            if "checkpoint" in r and r["time"] == step_next)
        prop3_next = next(S.proposal_of(r) for r in self.log(3)
                          if "proposal" in r and r["time"] == step_next)
        self.assertEqual(vote_stay, prop3_next.checkpoint.message().hex())
        self.assertEqual(vote_restart, vote_stay)

    def test_epoch_and_committee_change_clears_foreign_cert_checkpoint_and_certifies(self):
        spreads = {i: (i - 4) * 4 for i in range(1, 8)}
        premiums = {i: (i - 4) * 1_500 for i in range(1, 8)}
        sources = {
            i: LiveSource(
                self.clock,
                lambda step, i=i: live_markets(
                    100 + (step - T0) // 60,
                    spread_bps=spreads[i],
                    premium_e8=premiums[i],
                    open_seconds=600 + (step - T0),
                ),
            )
            for i in range(1, 8)
        }

        def make_s(i, *, epoch=7, **extra):
            cfg_b = signer_config(self.base, i)["beacon"] | {"tau_rot": 3600}
            return self.peer_signer(i, sources[i], epoch=epoch, beacon=cfg_b, **extra)

        w7 = self.watcher(epoch=7)
        for step in (T0, T0 + 60):
            self.clock.now = step
            for i in range(1, 8):
                s = make_s(i, epoch=7)
                self.assertEqual(s.tick(), 1)
                s.close()
            self.clock.now = step + 15
            for i in range(1, 8):
                s = make_s(i, epoch=7)
                s.tick()
                self.assertEqual(s.core.voted_step, step)
                s.close()
            self.assertEqual(w7.round()["certs"], 1)
        w7.close()

        for i in range(1, 8):
            saved = json.loads(Path(log_path(self.base, i) + ".state").read_text())["data"]["core"]
            self.assertEqual(saved["cert_step"], T0)
            self.assertEqual(Q.Checkpoint.decode(bytes.fromhex(saved["cert_checkpoint"])).epoch, 7)

        # Verify interrupted-commit (.state.tmp) recovery across the epoch 7 -> epoch 8 transition.
        self.clock.now = T0 + 120
        state1 = log_path(self.base, 1) + ".state"
        s1 = make_s(1, epoch=8)
        self.assertEqual((s1.core.cert_step, s1.core.seq_no), (T0, 2))
        self.assertIsNone(s1.core.cert_checkpoint)
        captured_tmp = []

        def crash_replace(tmp, dst):
            captured_tmp.append(Path(tmp).read_bytes())
            raise OSError("interrupted epoch-8 commit")

        with mock.patch.object(S.os, "replace", crash_replace):
            self.assertRaises(OSError, s1.tick)
        s1.close()
        Path(state1 + ".tmp").write_bytes(captured_tmp[0])

        # Reopening signer 1 at epoch 8 adopts .state.tmp cleanly via normalized _follows().
        s1 = make_s(1, epoch=8)
        self.assertFalse(os.path.exists(state1 + ".tmp"))
        self.assertEqual((s1.core.seq_no, s1.core.step, s1.core.cert_step), (3, T0 + 120, T0))
        self.assertIsNone(s1.core.cert_checkpoint)
        s1.close()

        # Restart remaining signers 2..7 and watcher at epoch 8 using the same state files.
        for i in range(2, 8):
            s = make_s(i, epoch=8)
            self.assertEqual((s.core.cert_step, s.core.cert_checkpoint), (T0, None))
            self.assertEqual(s.tick(), 1)
            s.close()
        self.clock.now = T0 + 120 + 15
        for i in range(1, 8):
            s = make_s(i, epoch=8)
            s.tick()
            self.assertEqual(s.core.voted_step, T0 + 120)
            s.close()
        w8 = self.watcher(epoch=8)
        self.assertEqual(w8.round()["certs"], 1)
        cert_e8 = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[-1]["cert"]))
        self.assertTrue(cert_e8.verify(KEYS, chain_id=CHAIN, epoch=8, step=T0 + 120,
                                       market_ids=IDS))

        # Next minute in epoch 8 adopts cert_e8 and resumes certified accrual.
        self.clock.now = T0 + 180
        for i in range(1, 8):
            s = make_s(i, epoch=8)
            self.assertEqual(s.tick(), 1)
            self.assertEqual(s.core.cert_step, T0 + 120)
            self.assertEqual(s.core.cert_checkpoint.epoch, 8)
            s.close()
        self.clock.now = T0 + 180 + 15
        for i in range(1, 8):
            s = make_s(i, epoch=8)
            s.tick()
            self.assertEqual(s.core.voted_step, T0 + 180)
            s.close()
        self.assertEqual(w8.round()["certs"], 1)
        w8.close()

        # Committee rotation with an active pending round clears both cert_checkpoint fields
        # while preserving cert_step and seq_no watermarks.
        self.clock.now = T0 + 240
        follower = next(i for i in range(1, 7) if i != Q.slot_leader(T0 + 240, 0, epoch=8))
        sf = make_s(follower, epoch=8)
        self.assertEqual(sf.tick(), 1)
        self.assertIsNotNone(sf.core.cert_checkpoint)
        self.assertIsNotNone(sf.core.pending.cert_checkpoint)
        prev_seq = sf.core.seq_no
        sf.close()

        new_key7 = A.xonly_pubkey((99).to_bytes(32, "big")).hex()
        new_committee = [k.hex() for k in KEYS[:6]] + [new_key7]
        sf_rot = make_s(follower, epoch=8, committee=new_committee)
        self.assertEqual((sf_rot.core.cert_step, sf_rot.core.seq_no), (T0 + 180, prev_seq))
        self.assertIsNone(sf_rot.core.cert_checkpoint)
        self.assertIsNone(sf_rot.core.pending.cert_checkpoint)
        sf_rot.close()

    def test_ex_dividend_open_freezes_certified_funding_across_divergent_signers(self):
        w = self.watcher()
        step_ex = T0 + 180
        l0_ex = Q.slot_leader(step_ex, 0, epoch=7)
        l0_t1 = Q.slot_leader(T0 + 60, 0, epoch=7)
        if l0_ex == l0_t1:
            step_ex = T0 + 240
            l0_ex = Q.slot_leader(step_ex, 0, epoch=7)
        self.assertNotEqual(l0_ex, l0_t1)
        online = sorted({l0_ex, l0_t1} | {i for i in range(1, 8) if i not in (l0_ex, l0_t1)})[:5]
        if l0_ex not in online:
            online[0] = l0_ex
        if l0_t1 not in online:
            online[1] = l0_t1
        online = sorted(set(online))
        while len(online) < 5:
            online.append(next(i for i in range(1, 8) if i not in online))
        extra_t1 = next(i for i in range(1, 8) if i not in online)
        laggy = next(i for i in online if i not in (l0_ex, l0_t1))

        nvda_prems = {i: (idx - 2) * 12_000 for idx, i in enumerate(online)}
        nvda_prems[l0_t1] = -20_000
        nvda_prems[l0_ex] = 25_000
        nvda_prems[extra_t1] = -15_000
        phase = {"mode": "open", "btc": 100}

        def div_feed(step, i):
            m = live_markets(phase["btc"], spread_bps=(i - 4) * 3)
            p_nvda = 100 * F.E8 * (10_000 + (i - 4) * 8) // 10_000
            if phase["mode"] == "open":
                prem = nvda_prems.get(i, 0)
                mk = F.mark_price(p_nvda, prem)
                m["NVDA-USD"] = {"open": True, "price": p_nvda, "premium_e8": prem,
                                 "samples": [mk] * 11}
            elif phase["mode"] == "closed":
                m["NVDA-USD"] = {"open": False, "price": p_nvda}
            else:
                ex_p = 95 * F.E8 * (10_000 + (i - 4) * 8) // 10_000
                m["NVDA-USD"] = {"open": True, "price": ex_p, "premium_e8": 0,
                                 "dividend": [100, 5]}
            return m

        def make_s(i):
            cfg_b = signer_config(self.base, i)["beacon"] | {"tau_rot": 3600}
            return self.peer_signer(
                i, LiveSource(self.clock, lambda st, i=i: div_feed(st, i)), beacon=cfg_b)

        # Minute T0: initial open session certified.
        for i in online + [extra_t1]:
            s = make_s(i)
            s.tick()
            s.close()
        self.clock.now = T0 + 15
        for i in online + [extra_t1]:
            s = make_s(i)
            s.tick()
            s.close()
        self.assertEqual(w.round()["certs"], 1)

        # Minute T0 + 60: `laggy` is offline while 5 others accrue divergent NVDA leaf funding.
        self.clock.now = T0 + 60
        phase["btc"] = 101
        t1_group = [i for i in online if i != laggy] + [extra_t1]
        for i in t1_group:
            s = make_s(i)
            s.tick()
            s.close()
        self.clock.now = T0 + 60 + 15
        for i in t1_group:
            s = make_s(i)
            s.tick()
            s.close()
        self.assertEqual(w.round()["certs"], 1)
        cert_t1 = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[-1]["cert"]))
        certified_nvda_fund = cert_t1.checkpoint.anchors[8].i_fund
        self.assertNotEqual(certified_nvda_fund, 0)

        # Close NVDA across remaining minutes before `step_ex`; verify pre-open local leaf i_fund
        # diverges across the 5 online signers (including l0_ex != certified_nvda_fund).
        phase["mode"] = "closed"
        for close_step in range(T0 + 120, step_ex, 60):
            self.clock.now = close_step
            phase["btc"] += 1
            for i in online:
                s = make_s(i)
                s.tick()
                s.close()
            self.clock.now = close_step + 15
            for i in online:
                s = make_s(i)
                s.tick()
                self.assertEqual(s.core.voted_step, close_step)
                s.close()
            self.assertEqual(w.round()["certs"], 1)

        pre_open_leaf_funds = {}
        for i in online:
            s = make_s(i)
            pre_open_leaf_funds[i] = s.core.markets[8].state.leaf.i_fund
            s.close()
        self.assertGreater(len(set(pre_open_leaf_funds.values())), 2)
        self.assertNotEqual(pre_open_leaf_funds[l0_ex], certified_nvda_fund)
        self.assertEqual(pre_open_leaf_funds[laggy], 0)

        # Ex-dividend open at `step_ex`: all 5 signers freeze NVDA funding at certified_nvda_fund
        # and converge cleanly on l0_ex's proposal.
        self.clock.now = step_ex
        phase["mode"] = "ex_div"
        phase["btc"] += 1
        for i in online:
            s = make_s(i)
            self.assertEqual(s.tick(), 1)
            self.assertEqual(s.core.markets[8].state.leaf.i_fund, certified_nvda_fund)
            s.close()
        self.clock.now = step_ex + 15
        for i in online:
            s = make_s(i)
            s.tick()
            self.assertEqual((s.core.voted_step, s.errors), (step_ex, {}))
            s.close()
        self.assertEqual(w.round()["certs"], 1)
        cert_ex = Q.QuorumStepCert.decode(bytes.fromhex(self.out("certs")[-1]["cert"]))
        self.assertEqual(cert_ex.checkpoint.anchors[8].i_fund, certified_nvda_fund)

    def test_legacy_pending_cert_checkpoint_older_than_cert_step_never_used(self):
        w = self.watcher()
        roll_plan = {
            T0: (0, 0, 100, 0),
            T0 + 60: (C.ROLL_SECONDS, 0, 101, 20_000),
            T0 + 120: (0, 1, 102, 20_000),
            T0 + 180: (0, 1, 103, 20_000),
        }
        src = LiveSource(
            self.clock,
            lambda st: live_markets(
                roll_plan[st][2],
                premium_e8=roll_plan[st][3],
                open_seconds=roll_plan[st][0],
                cycle=roll_plan[st][1],
            ),
        )

        def make_s(i, **extra):
            cfg_b = signer_config(self.base, i)["beacon"] | {"tau_rot": 3600}
            return self.peer_signer(i, src, beacon=cfg_b, **extra)

        for st in (T0, T0 + 60):
            self.clock.now = st
            for i in range(1, 8):
                s = make_s(i)
                s.tick()
                s.close()
            self.clock.now = st + 15
            for i in range(1, 8):
                s = make_s(i)
                s.tick()
                s.close()
            self.assertEqual(w.round()["certs"], 1)

        step3 = T0 + 180
        l0 = Q.slot_leader(step3, 0, epoch=7)
        l1 = Q.slot_leader(step3, 1, epoch=7)
        follower = next(i for i in range(1, 8) if i not in (l0, l1))

        # At T0 + 120, signers adopt cert_b (step = T0 + 60, completed WTI roll 432,000);
        # `follower` misses cert_b in Phase 1 (stays at cycle 0), refreshes to cert_b in Phase 2,
        # and at step3 = T0 + 180 with certs unavailable executes the persisted roll handoff (0, 1).
        self.clock.now = T0 + 120
        missing_certs = os.path.join(self.base, "missing-certs.log")
        for i in range(1, 8):
            extra = {"certs": missing_certs} if i == follower else {}
            s = make_s(i, **extra)
            self.assertEqual(s.tick(), 1)
            if i == follower:
                self.assertEqual(s.core.markets[22].state.cycle, 0)
            s.close()
        self.clock.now = T0 + 120 + 15
        for i in range(1, 8):
            s = make_s(i)
            s.tick()
            s.close()
        sf_pre = make_s(follower, certs=missing_certs)
        self.assertEqual((sf_pre.core.cert_step, sf_pre.core.markets[22].state.cycle),
                         (T0 + 60, 0))
        sf_pre.close()

        certs_all = self.out("certs")
        cp_a = Q.QuorumStepCert.decode(bytes.fromhex(certs_all[0]["cert"])).checkpoint
        cp_b = Q.QuorumStepCert.decode(bytes.fromhex(certs_all[1]["cert"])).checkpoint
        self.assertLess(cp_a.step, cp_b.step)
        self.assertNotEqual(cp_a.anchors[0].i_fund, cp_b.anchors[0].i_fund)
        stale_only = os.path.join(self.base, "only-a.log")
        append(stale_only, certs_all[0])

        # At step3 = T0 + 180, rank-0 leader l0 builds a proposal from stale A while rank-1 leader
        # l1 builds a valid held proposal from B.
        self.clock.now = step3

        # l1 ticks normally using persisted B = T0 + 60.
        sl1 = make_s(l1, certs=missing_certs)
        self.assertEqual(sl1.tick(), 1)
        sl1.close()

        # Tamper l0's persisted baseline back to A before l0 signs step3 so l0 proposes A-funding!
        l0_state_path = log_path(self.base, l0) + ".state"
        l0_saved = json.loads(Path(l0_state_path).read_text())
        l0_saved["data"]["core"]["cert_step"] = T0
        l0_saved["data"]["core"]["cert_checkpoint"] = cp_a.message().hex()
        for mid_k, p_d in l0_saved["data"]["core"]["markets"].items():
            a_mid = cp_a.anchors[int(mid_k)]
            p_d["certified"] = [a_mid.i_fund, a_mid.roll_seconds, a_mid.cycle]
            p_d["cycle"] = a_mid.cycle
            p_d["roll_seconds"] = a_mid.roll_seconds
        Path(l0_state_path).write_text(json.dumps(l0_saved))
        sl0 = make_s(l0, certs=stale_only)
        self.assertEqual(sl0.tick(), 1)
        sl0.close()
        l0_prop = next(S.proposal_of(r) for r in self.log(l0)
                       if "proposal" in r and r["time"] == step3)
        l1_prop = next(S.proposal_of(r) for r in self.log(l1)
                       if "proposal" in r and r["time"] == step3)
        self.assertEqual(l0_prop.checkpoint.anchors[0].i_fund, cp_a.anchors[0].i_fund)
        self.assertEqual(l1_prop.checkpoint.anchors[0].i_fund, cp_b.anchors[0].i_fund)

        # Follower signs Phase 1 at step3; save clean state snapshot with cert_step = B.
        sf = make_s(follower, certs=missing_certs)
        self.assertEqual(sf.tick(), 1)
        self.assertEqual((sf.core.markets[22].state.roll_seconds,
                          sf.core.markets[22].state.cycle), (0, 1))
        self.assertLess(sf.core.voted_step, step3)
        sf.close()
        f_state_path = log_path(self.base, follower) + ".state"
        f_log_path = log_path(self.base, follower)
        clean_state_bytes = Path(f_state_path).read_bytes()
        clean_log_bytes = Path(f_log_path).read_bytes()

        # Case (a): core.cert_step = B, core.cert_checkpoint = B, legacy pending.cert_checkpoint = A.
        tampered_a = json.loads(clean_state_bytes)
        tampered_a["data"]["core"]["pending"]["cert_checkpoint"] = cp_a.message().hex()
        Path(f_state_path).write_text(json.dumps(tampered_a))
        sf_a = make_s(follower, certs=stale_only)
        self.assertEqual(sf_a.core.pending.cert_checkpoint, cp_b)
        self.clock.now = step3 + 20
        self.assertEqual(sf_a.tick(), 1)
        self.assertEqual(sf_a.core.voted_step, step3)
        voted_a = S.vote_of(self.log(follower)[-1])[0]
        self.assertEqual(voted_a, l1_prop.checkpoint)
        sf_a.close()

        # Case (b): core.cert_step = B, core.cert_checkpoint = None (legacy), pending.cert_checkpoint = A,
        # and local market funding also tampered to A so an uncertified fallback would have accepted l0!
        Path(f_log_path).write_bytes(clean_log_bytes)
        tampered_b = json.loads(clean_state_bytes)
        tampered_b["data"]["core"].pop("cert_checkpoint", None)
        tampered_b["data"]["core"]["pending"]["cert_checkpoint"] = cp_a.message().hex()
        for mid_k, p_d in tampered_b["data"]["core"]["markets"].items():
            a_mid = cp_a.anchors[int(mid_k)]
            leaf_obj = P.MarketLeaf.decode(bytes.fromhex(p_d["leaf"]))
            p_d["leaf"] = replace(leaf_obj, i_fund=a_mid.i_fund).preimage().hex()
            p_d["certified"] = [a_mid.i_fund, a_mid.roll_seconds, a_mid.cycle]
        Path(f_state_path).write_text(json.dumps(tampered_b))

        self.clock.now = step3 + 20
        sf_b = make_s(follower, certs=stale_only)
        self.assertIsNone(sf_b.core.pending.cert_checkpoint)
        self.assertTrue(sf_b.core.pending.cert_required)
        self.assertEqual(sf_b.tick(), 0)
        self.assertLess(sf_b.core.voted_step, step3)
        sf_b.close()

        # Across a second reopen with only stale A available, voting remains withheld.
        self.clock.now = step3 + 25
        sf_b2 = make_s(follower, certs=stale_only)
        self.assertEqual(sf_b2.tick(), 0)
        self.assertLess(sf_b2.core.voted_step, step3)
        sf_b2.close()

        # Once cert B is readable again, Phase 2 recovers B and votes for l1 (never l0).
        Path(f_log_path).write_bytes(clean_log_bytes)
        tampered_c = json.loads(clean_state_bytes)
        tampered_c["data"]["core"].pop("cert_checkpoint", None)
        tampered_c["data"]["core"]["pending"]["cert_checkpoint"] = cp_a.message().hex()
        Path(f_state_path).write_text(json.dumps(tampered_c))
        self.clock.now = step3 + 25
        sf_c = make_s(follower)
        self.assertEqual(sf_c.tick(), 1)
        self.assertEqual(sf_c.core.voted_step, step3)
        self.assertEqual(S.vote_of(self.log(follower)[-1])[0], l1_prop.checkpoint)
        sf_c.close()

    def test_legacy_cert_required_persists_across_step_rollover_until_cert_recovered(self):
        w = self.watcher()
        step3 = T0 + 180
        step4 = T0 + 240
        btc_plan = {T0: 100, T0 + 60: 101, T0 + 120: 102, step3: 103, step4: 104}
        src = LiveSource(
            self.clock,
            lambda st: live_markets(btc_plan[st], premium_e8=20_000, open_seconds=0, cycle=0),
        )

        def make_s(i, **extra):
            cfg_b = signer_config(self.base, i)["beacon"] | {"tau_rot": 3600}
            return self.peer_signer(i, src, beacon=cfg_b, **extra)

        for st in (T0, T0 + 60):
            self.clock.now = st
            for i in range(1, 8):
                s = make_s(i)
                s.tick()
                s.close()
            self.clock.now = st + 15
            for i in range(1, 8):
                s = make_s(i)
                s.tick()
                s.close()
            self.assertEqual(w.round()["certs"], 1)

        l0_3 = Q.slot_leader(step3, 0, epoch=7)
        l1_3 = Q.slot_leader(step3, 1, epoch=7)
        l0_4 = Q.slot_leader(step4, 0, epoch=7)
        l1_4 = Q.slot_leader(step4, 1, epoch=7)
        follower = next(i for i in range(1, 8) if i not in {l0_3, l1_3, l0_4, l1_4})

        # At T0 + 120, signers adopt cert_b (step = T0 + 60).
        self.clock.now = T0 + 120
        for i in range(1, 8):
            s = make_s(i)
            self.assertEqual(s.tick(), 1)
            s.close()
        self.clock.now = T0 + 120 + 15
        for i in range(1, 8):
            s = make_s(i)
            s.tick()
            s.close()

        certs_all = self.out("certs")
        cp_a = Q.QuorumStepCert.decode(bytes.fromhex(certs_all[0]["cert"])).checkpoint
        cp_b = Q.QuorumStepCert.decode(bytes.fromhex(certs_all[1]["cert"])).checkpoint
        self.assertNotEqual(cp_a.anchors[0].i_fund, cp_b.anchors[0].i_fund)
        stale_only = os.path.join(self.base, "only-a-rollover.log")
        missing_certs = os.path.join(self.base, "missing-certs-rollover.log")
        append(stale_only, certs_all[0])

        # Follower signs Phase 1 at step3, then has legacy state: core.cert_step = B,
        # core.cert_checkpoint = None, pending.cert_checkpoint = A < B, and local funding = A.
        self.clock.now = step3
        sf = make_s(follower, certs=missing_certs)
        self.assertEqual(sf.tick(), 1)
        sf.close()
        f_state_path = log_path(self.base, follower) + ".state"
        tampered = json.loads(Path(f_state_path).read_text())
        tampered["data"]["core"].pop("cert_checkpoint", None)
        tampered["data"]["core"]["pending"]["cert_checkpoint"] = cp_a.message().hex()
        for mid_k, p_d in tampered["data"]["core"]["markets"].items():
            a_mid = cp_a.anchors[int(mid_k)]
            leaf_obj = P.MarketLeaf.decode(bytes.fromhex(p_d["leaf"]))
            p_d["leaf"] = replace(leaf_obj, i_fund=a_mid.i_fund).preimage().hex()
            p_d["certified"] = [a_mid.i_fund, a_mid.roll_seconds, a_mid.cycle]
        Path(f_state_path).write_text(json.dumps(tampered))

        self.clock.now = step3 + 20
        sf_3 = make_s(follower, certs=stale_only)
        self.assertTrue(sf_3.core.pending.cert_required)
        self.assertEqual(sf_3.tick(), 0)
        self.assertLess(sf_3.core.voted_step, step3)

        # At step4 = step3 + 60, rank-0 leader l0_4 proposes from stale/uncertified A baseline
        # while rank-1 leader l1_4 proposes from valid B baseline.
        self.clock.now = step4
        sl1 = make_s(l1_4, certs=missing_certs)
        self.assertEqual(sl1.tick(), 1)
        sl1.close()

        l0_state_path = log_path(self.base, l0_4) + ".state"
        l0_saved = json.loads(Path(l0_state_path).read_text())
        l0_saved["data"]["core"]["cert_step"] = T0
        l0_saved["data"]["core"]["cert_checkpoint"] = cp_a.message().hex()
        for mid_k, p_d in l0_saved["data"]["core"]["markets"].items():
            a_mid = cp_a.anchors[int(mid_k)]
            p_d["certified"] = [a_mid.i_fund, a_mid.roll_seconds, a_mid.cycle]
        Path(l0_state_path).write_text(json.dumps(l0_saved))
        sl0 = make_s(l0_4, certs=stale_only)
        self.assertEqual(sl0.tick(), 1)
        sl0.close()
        l0_prop4 = next(S.proposal_of(r) for r in self.log(l0_4)
                        if "proposal" in r and r["time"] == step4)
        l1_prop4 = next(S.proposal_of(r) for r in self.log(l1_4)
                        if "proposal" in r and r["time"] == step4)
        self.assertEqual(l0_prop4.checkpoint.anchors[0].i_fund, cp_a.anchors[0].i_fund)
        self.assertEqual(l1_prop4.checkpoint.anchors[0].i_fund, cp_b.anchors[0].i_fund)

        # Follower rolls over from step3 to step4 with certificates still unavailable:
        # Phase 1 signs step4, preserves cert_required=True, and Phase 2 still withholds voting.
        self.assertEqual(sf_3.tick(), 1)
        self.assertEqual(sf_3.core.step, step4)
        self.assertIsNotNone(sf_3.core.pending)
        self.assertIsNone(sf_3.core.pending.cert_checkpoint)
        self.assertTrue(sf_3.core.pending.cert_required)
        self.assertLess(sf_3.core.voted_step, step4)
        sf_3.close()

        # After reopen and leader grace at step4 + 20 with certs still unavailable, cert_required
        # remains True and voting on l0_4's uncertified/stale-A proposal is still withheld.
        self.clock.now = step4 + 20
        sf_4 = make_s(follower, certs=stale_only)
        self.assertTrue(sf_4.core.pending.cert_required)
        self.assertEqual(sf_4.tick(), 0)
        self.assertTrue(sf_4.core.pending.cert_required)
        self.assertLess(sf_4.core.voted_step, step4)
        sf_4.close()

        # An epoch change on that persisted cert_required=True state clears cert_required.
        step4_state_bytes = Path(f_state_path).read_bytes()
        sf_e8 = make_s(follower, certs=missing_certs, epoch=8)
        self.assertFalse(sf_e8.core.pending.cert_required)
        sf_e8.close()
        Path(f_state_path).write_bytes(step4_state_bytes)

        # Once cert B becomes readable again, cert_required clears and follower votes for l1_4.
        self.clock.now = step4 + 25
        sf_rec = make_s(follower)
        self.assertEqual(sf_rec.tick(), 1)
        self.assertEqual(sf_rec.core.voted_step, step4)
        self.assertIsNone(sf_rec.core.pending)
        self.assertEqual(sf_rec.core.cert_checkpoint, cp_b)
        self.assertEqual(S.vote_of(self.log(follower)[-1])[0], l1_prop4.checkpoint)
        sf_rec.close()

    def test_step_rollover_promotes_highest_authenticated_seq_no_to_prior_roots(self):
        step = T0
        while (Q.slot_leader(step + 60, 0, epoch=7) != 3
               or Q.slot_leader(step, 0, epoch=7) == 3):
            step += 60
        step_next = step + 60
        self.clock.now = step
        l0_step = Q.slot_leader(step, 0, epoch=7)
        unevaluated = next(Q.slot_leader(step, r, epoch=7) for r in range(2, 7)
                           if Q.slot_leader(step, r, epoch=7) != 3)
        watcher_idx = next(i for i in range(1, 8) if i not in (3, l0_step, unevaluated))

        relay_k = os.path.join(self.base, "relay-k.log")
        relay_u = os.path.join(self.base, "relay-u.log")
        peer_list = self.peer_paths() + [relay_k, relay_u]
        src = LiveSource(self.clock, lambda st: live_markets(100 + (st - step) // 60))

        def make_s(i):
            cfg_b = signer_config(self.base, i)["beacon"] | {"tau_rot": 3600}
            return self.peer_signer(i, src, peers=peer_list, beacon=cfg_b)

        # Rank-0 leader at `step` publishes a valid proposal.
        sl0 = make_s(l0_step)
        self.assertEqual(sl0.tick(), 1)
        sl0.close()

        # Peer 3 equivocates at `step` with two authenticated roots at seq_no 40 and 55,
        # while unevaluated follower `unevaluated` (rank >= 2) publishes an authenticated root
        # at seq_no 30 (neither enters core.peer_seqs because rank-0 leader already succeeded).
        att_40 = P.AttestationV3(KEYS[2], step, b"\x40" * 32, 40, b"\xaa" * 32).sign(SECRETS[2])
        att_55 = P.AttestationV3(KEYS[2], step, b"\x55" * 32, 55, b"\xaa" * 32).sign(SECRETS[2])
        att_30 = P.AttestationV3(KEYS[unevaluated - 1], step, b"\x30" * 32, 30,
                                 b"\xbb" * 32).sign(SECRETS[unevaluated - 1])
        append(relay_k,
               {"message": att_40.message().hex(), "signature": att_40.signature.hex()},
               {"message": att_55.message().hex(), "signature": att_55.signature.hex()})
        append(relay_u,
               {"message": att_30.message().hex(), "signature": att_30.signature.hex()})

        s_open = make_s(watcher_idx)
        self.assertEqual(s_open.tick(), 1)
        self.assertEqual(s_open.core.voted_step, step)
        self.assertNotIn(KEYS[2], s_open.core.peer_seqs)
        self.assertNotIn(KEYS[unevaluated - 1], s_open.core.peer_seqs)

        # Truncate relay logs before `step_next` so the `step` lines disappear from disk, and
        # have peer 3 (rank-0 leader at `step_next`) propose with stale seq_no = 45 (40 < 45 <= 55).
        Path(relay_k).write_text("")
        Path(relay_u).write_text("")
        self.clock.now = step_next
        s3 = make_s(3)
        s3.core.seq_no = 44
        s3.journal.commit({"bound": s3._bound(), "core": s3.core.dump()}, {})
        s3.journal.flush()
        self.assertEqual(s3.tick(), 1)
        s3.close()
        self.assertEqual([r["seq_no"] for r in self.log(3) if "seq_no" in r][-1], 45)

        # Rollover promotes 55 for peer 3 and 30 for `unevaluated` into _prior_roots, so peer 3's
        # seq_no = 45 proposal at `step_next` is rejected as non-monotonic!
        self.assertEqual(s_open.tick(), 1)
        self.assertEqual(s_open._prior_roots[KEYS[2]][1].seq_no, 55)
        self.assertEqual(s_open._prior_roots[KEYS[unevaluated - 1]][1].seq_no, 30)
        self.assertLess(s_open.core.voted_step, step_next)
        self.assertIn("non-monotonic sequence", s_open.errors.get("proposal", ""))
        s_open.close()


class Programs(Offline):
    """The two executables, as an operator runs them."""

    def command(self, name, cfg, *args):
        path = os.path.join(self.base, f"{name}.json")
        Path(path).write_text(json.dumps(cfg))
        return [sys.executable, str(ROOT / "bin" / f"sequentia-oracle-{name}"), "--config", path, *args]

    def run_it(self, name, cfg, *args):
        return subprocess.run(self.command(name, cfg, *args), capture_output=True, text=True, timeout=60)

    def test_create_key_print_pubkey_and_once(self):
        cfg = signer_config(self.base, 1)
        os.unlink(cfg["keyfile"])
        self.assertNotEqual(self.run_it("perp-signer", cfg, "--print-pubkey").returncode, 0)
        made = self.run_it("perp-signer", cfg, "--create-key")
        self.assertEqual(made.returncode, 0, made.stderr)
        self.assertEqual(os.stat(cfg["keyfile"]).st_mode & 0o777, 0o600)
        secret = Path(cfg["keyfile"]).read_text().strip()
        key = A.xonly_pubkey(bytes.fromhex(secret)).hex()
        again = self.run_it("perp-signer", cfg, "--create-key")       # keeps the key there is
        shown = self.run_it("perp-signer", cfg, "--print-pubkey")
        self.assertEqual([p.stdout.strip() for p in (made, again, shown)], [key] * 3)
        cfg["committee"][0] = key
        once = self.run_it("perp-signer", cfg, "--once")
        self.assertEqual((once.returncode, json.loads(once.stdout)), (0, {"signed": 1, "seq_no": 1, "errors": {}}))
        self.assertEqual(len(self.log()), 1)
        for p in (made, again, shown, once):
            self.assertNotIn(secret, p.stdout + p.stderr)
        os.chmod(cfg["keyfile"], 0o644)
        for flag in ("--once", "--print-pubkey", "--create-key"):
            weak = self.run_it("perp-signer", cfg, flag)
            self.assertEqual((weak.returncode, weak.stdout), (1, ""))

    def test_once_with_a_halted_market_signs_and_exits_2(self):
        self.clock.now = int(time.time()) - 60
        s = self.signer()
        s.tick()
        s.close()
        cfg = signer_config(self.base, 1, source={"type": "static", "markets": markets(**{"ETH-USD": None})})
        once = self.run_it("perp-signer", cfg, "--create-key", "--once")
        key, out = once.stdout.splitlines()
        self.assertEqual((once.returncode, key, json.loads(out)["signed"]), (2, KEYS[0].hex(), 1))
        self.assertEqual(list(json.loads(out)["errors"]), ["ETH-USD"])
        self.assertEqual(S.openings_of(self.log()[-1])[1][0].flags, P.SESSION_OPEN | P.FEED_HALTED)

    def test_seven_signers_and_the_watcher(self):
        # One minute for all seven, whatever the clock does between them.
        now = int(time.time())
        feed = os.path.join(self.base, "feed.json")
        Path(feed).write_text(json.dumps({"step": now // 60 * 60, "markets": markets()}))
        first = self.run_it("perp-signer", signer_config(self.base, 1, source={"type": "file", "path": feed}), "--once")
        self.assertEqual(json.loads(first.stdout)["signed"], 1)
        for i in range(2, 8):
            with S.PerpSigner(signer_config(self.base, i, source={"type": "file", "path": feed})) as s:
                self.assertEqual(s.tick(), 1)
        once = self.run_it("perp-watcher", watcher_config(self.base), "--once")
        self.assertEqual(once.returncode, 0, once.stderr)
        self.assertEqual(json.loads(once.stdout)["new"], {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})
        again = self.run_it("perp-watcher", watcher_config(self.base), "--once")
        self.assertEqual(set(json.loads(again.stdout)["new"].values()), {0})

    def test_the_loops_stop_on_a_signal(self):
        for i in range(1, 8):
            os.makedirs(os.path.join(self.base, str(i)), exist_ok=True)
            Path(log_path(self.base, i)).touch()
        for name, cfg, sig in (("perp-signer", signer_config(self.base, 1), signal.SIGTERM),
                               ("perp-watcher", watcher_config(self.base), signal.SIGINT)):
            p = subprocess.Popen(self.command(name, cfg), stderr=subprocess.PIPE, text=True)
            first = p.stderr.readline()
            while "; " not in first:
                first = p.stderr.readline()
            time.sleep(0.5)
            p.send_signal(sig)
            _, err = p.communicate(timeout=30)
            self.assertEqual(p.returncode, 0, err)
            self.assertIn("stopped", err)
            self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
