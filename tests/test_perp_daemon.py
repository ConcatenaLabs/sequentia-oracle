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
import time
import unittest
import urllib.error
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
        s.tick()
        self.assertEqual(s.core.pool.coin((moved["txid"], 0)).state, U.ROTATING)
        self.confirm(moved | {"program": line["to"]}, moved | {"program": line["to"]})
        s.tick()
        self.assertEqual(s.core.pool.coin((txid(901), 0)).program.hex(), line["to"])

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

    def test_a_log_moved_away_starts_again(self):
        log, _ = self.paths()
        s = self.signer()
        s.tick()
        os.rename(log, log + ".1")
        self.clock.now += 60
        self.assertEqual(s.tick(), 1)
        self.assertEqual([r["seq_no"] for r in self.log()], [2])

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
        for args in ((other, BOND_COIN, fault, pay_to), (bond, BOND_COIN, fault, pay_to, 50_002),
                     (bond, BOND_COIN, fault, b""), (bond, BOND_COIN | {"amount": True}, fault, pay_to),
                     (bond, BOND_COIN | {"txid": "ab"}, fault, pay_to),
                     (bond, BOND_COIN | {"state": 2}, fault, pay_to),
                     (bond, BOND_COIN, replace(fault, second=fault.first), pay_to)):
            self.assertRaises(ValueError, W.compose_slash, *args)
        self.assertRaises(ValueError, W.PerpBond, KEYS[2], BOND_ASSET, 144, bytes(32))    # a lock in blocks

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
                lines, cursor = W.read_new("https://x/log", cursor, max_bytes=5)
                self.assertEqual((lines, cursor["offset"]), ([b"ccc"], 9))
                self.assertEqual(W.read_new("https://x/log", cursor)[0], [])
                self.assertEqual(W.read_new("https://x/log", {"offset": 99})[0], [b"a", b"bb", b"ccc"])

    def test_a_stalled_url_times_out(self):
        stalled = mock.Mock(open=lambda request, timeout: time.sleep(1))
        with mock.patch.object(W.W, "_build_tracked_opener", lambda sockets: stalled):
            self.assertRaises(TimeoutError, W.read_new, "http://x/log", {}, timeout=0.1)


class Configs(Offline):
    def test_unknown_and_wrong_settings_are_refused(self):
        for changes in ({"source": {"type": "odd"}}, {"source": {"type": "file"}}, {"epoch": -1},
                        {"source": {"type": "static", "markets": {"BTCUSD": {}}}}, {"chain_id": "77"},
                        {"source": {"type": "http", "url": "http://feed.example/x"}}, {"poll": 0},
                        {"committee": [KEYS[0].hex()] * 7}, {"beacon": {"coin": []}}, {"max_age": "1"}):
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
