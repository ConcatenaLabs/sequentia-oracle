#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license.
"""The signer as a process: what it signs, in which formats, and what it will not.

The feed is a local HTTP server, so every price below is known exactly.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, ROOT)

from sequentia_oracle import attestation as A    # noqa: E402
from sequentia_oracle import feed as F           # noqa: E402
from sequentia_oracle import signer as S         # noqa: E402

BIN = os.path.join(ROOT, "bin", "sequentia-oracle-signer")
GOLD = "aa" * 32
USDX = "bb" * 32
FEED = {"tBTC": 60000, "GOLD": {"price": 3000}, "USDX": {"price": 1}}


# A registry's minimal index: asset id -> [.., ticker, name, precision].
REGISTRY = {GOLD: [0, "GOLD", "Gold", 8], USDX: [0, "USDX", "Dollar", 8],
            "cc" * 32: [0, "TWIN", "One", 8], "dd" * 32: [0, "TWIN", "Two", 8]}


class Feed(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/index.minimal.json":
            body = json.dumps(REGISTRY).encode()
        else:
            body = json.dumps({**FEED, "_meta": {"updated": int(time.time())}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class SignerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.srv = ThreadingHTTPServer(("127.0.0.1", cls.port), Feed)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="seqoracle-")
        FEED.update({"tBTC": 60000, "GOLD": {"price": 3000}, "USDX": {"price": 1}})

    def tearDown(self):
        shutil.rmtree(self.dir)

    def cfg(self, **over):
        c = {
            "keyfile": os.path.join(self.dir, "oracle.key"),
            "interval": 1,
            "markets": ["GOLD/USDX", "BTC/USDX"],
            "assets": {"GOLD": GOLD, "USDX": USDX, "BTC": "unit:BTC"},
            "precisions": {"GOLD": 8, "USDX": 2, "BTC": 8},
            "symbols": {"BTC": "tBTC"},
            "precision": 5,
            "flat_rounds": 0,
            "source": {"type": "http_bulk", "url": f"http://127.0.0.1:{self.port}/prices"},
        }
        c.update(over)
        return c

    def logs(self, signer):
        def read(p):
            if not os.path.exists(p):
                return []
            with open(p) as f:
                return [json.loads(x) for x in f if x.strip()]
        return read(signer.log_v1), read(signer.log_v2)

    def test_one_round_signs_both_formats_for_one_observation(self):
        s = S.Signer(self.cfg(), create_key=True)
        self.assertEqual(oct(os.stat(self.cfg()["keyfile"]).st_mode & 0o777), "0o600")
        self.assertEqual(s.tick(), 2)
        v1, v2 = self.logs(s)
        self.assertEqual(len(v1), 2)
        self.assertEqual(len(v2), 2)
        by1 = {d["market"]: d for d in v1}
        by2 = {d["market"]: d for d in v2}
        # GOLD at 3,000 USD in a 2-decimal USDX: a GOLD atom buys
        # 3000 * 10^(2-8) = 0.003 USDX atoms, times 10^5.
        self.assertEqual(by1["GOLD/USDX"]["price"], 300)
        self.assertEqual(by1["BTC/USDX"]["price"], 6000)
        for m in ("GOLD/USDX", "BTC/USDX"):
            a1, d2 = by1[m], by2[m]
            att = A.AttestationV2.from_dict(d2)
            self.assertTrue(att.verify(s.key), m)
            self.assertTrue(A.v1_verify(s.key, a1), m)
            self.assertEqual((a1["timestamp"], a1["price"], a1["price_scale"]),
                             (att.time, att.price, 10 ** att.precision), m)
            self.assertEqual(A.v1_line(a1), json.dumps(a1, sort_keys=True, separators=(",", ":")))
        g = A.AttestationV2.from_dict(by2["GOLD/USDX"])
        self.assertEqual(g.base, bytes.fromhex(GOLD)[::-1])
        self.assertEqual(g.quote, bytes.fromhex(USDX)[::-1])
        self.assertEqual(A.AttestationV2.from_dict(by2["BTC/USDX"]).base, A.unit_id("BTC"))
        with open(s.status_path) as f:
            st = json.load(f)
        self.assertEqual(st["key"], s.key.hex())
        self.assertEqual(st["markets"]["GOLD/USDX"]["price"], 300)

    def test_an_observation_is_signed_once(self):
        s = S.Signer(self.cfg(), create_key=True)
        s.tick()
        # The feed stamps each answer with the second it is served; a round in
        # the same second with the same prices has nothing new to sign.
        observed = s.source.observed_at()
        s.source.observed_at = lambda: observed
        self.assertEqual(s.tick(), 0)
        # A new price stamped with a time already signed is a second price for
        # one pair and time: the conflict that slashes the bond. Not signed.
        FEED["GOLD"] = {"price": 3100}
        self.assertEqual(s.tick(), 0)
        self.assertIn("conflict that slashes", s.errors["GOLD/USDX"])
        # Signed once the feed's time moves on: both markets, at the new time.
        s.source.observed_at = lambda: observed + 1
        self.assertEqual(s.tick(), 2)
        # A restarted signer reads its logs back and does not sign it again,
        # nor a second price at that time.
        s2 = S.Signer(self.cfg())
        s2.source.refresh = lambda: None
        s2.source._snapshot = s.source._snapshot
        s2.source._fetched = s.source._fetched
        s2.source._updated = s.source._updated
        s2.source.observed_at = lambda: observed + 1
        self.assertEqual(s2.tick(), 0)
        FEED["GOLD"] = {"price": 3200}
        s2.source.refresh()
        self.assertEqual(s2.tick(), 0)
        v1, v2 = self.logs(s2)
        self.assertEqual((len(v1), len(v2)), (4, 4))
        # No two records of the log are a conflict.
        by = {}
        for d in v2:
            k = (d["base"], d["quote"], d["precision"], d["time"])
            self.assertEqual(by.setdefault(k, d["price"]), d["price"], k)

    def test_formats_can_be_one_or_the_other(self):
        s = S.Signer(self.cfg(formats=[2]), create_key=True)
        s.tick()
        v1, v2 = self.logs(s)
        self.assertEqual((len(v1), len(v2)), (0, 2))
        cfg = self.cfg(formats=[1], keyfile=os.path.join(self.dir, "v1only", "oracle.key"))
        cfg.pop("assets")
        s = S.Signer(cfg, create_key=True)
        s.tick()
        v1, _ = self.logs(s)
        self.assertEqual(len(v1), 2)

    def test_a_jump_is_held_until_it_holds(self):
        s = S.Signer(self.cfg(max_jump=0.5, jump_rounds=3), create_key=True)
        s.tick()
        FEED["GOLD"] = {"price": 30000}          # tenfold: a feed that changed units
        for _ in range(2):
            time.sleep(1.05)
            s.tick()
            self.assertIn("max_jump", s.errors.get("GOLD/USDX", ""))
        time.sleep(1.05)
        s.tick()
        self.assertNotIn("GOLD/USDX", s.errors)
        self.assertEqual(s.latest["GOLD/USDX"][1], 3000)

    def test_a_frozen_board_is_not_signed(self):
        s = S.Signer(self.cfg(flat_rounds=2), create_key=True)
        s.tick()
        time.sleep(1.05)
        s.tick()
        self.assertTrue(s.frozen)
        self.assertIn("same price", s.errors["GOLD/USDX"])
        v1, v2 = self.logs(s)
        self.assertEqual((len(v1), len(v2)), (2, 2))

    def test_config_refusals(self):
        def refused(cfg, text, create=True):
            with self.assertRaises(SystemExit) as cm:
                S.Signer(cfg, create_key=create)
            self.assertIn(text, str(cm.exception))
        refused(self.cfg(precisions={"GOLD": 8}), "precisions missing for BTC, USDX")
        refused(self.cfg(assets={"GOLD": GOLD}), "assets missing for BTC, USDX")
        refused(self.cfg(assets={"GOLD": GOLD, "USDX": GOLD, "BTC": "unit:BTC"}), "same asset")
        refused(self.cfg(assets={"GOLD": "xyz", "USDX": USDX, "BTC": "unit:BTC"}), "64 hex")
        refused(self.cfg(precision=19), "precision must be")
        refused(self.cfg(formats=[3]), "formats")
        refused(self.cfg(source={"type": "http_bulk", "url": "http://198.51.100.1/p"}), "plain http")
        refused(self.cfg(source={"type": "static", "prices": {}, "url": "x"}), "does not understand")
        with self.assertRaises(SystemExit):
            path = os.path.join(self.dir, "c.json")
            with open(path, "w") as f:
                json.dump(dict(self.cfg(), price_scale=100000), f)
            S.load_config(path)
        refused(self.cfg(), "no oracle key", create=False)
        self.assertFalse(os.path.exists(self.cfg()["keyfile"]))

    def test_key_rules(self):
        s = S.Signer(self.cfg(), create_key=True)
        s.tick()
        key = self.cfg()["keyfile"]
        os.chmod(key, 0o640)
        with self.assertRaises(SystemExit) as cm:
            S.Signer(self.cfg())
        self.assertIn("readable by other users", str(cm.exception))
        os.chmod(key, 0o600)
        os.rename(key, key + ".moved")
        with self.assertRaises(SystemExit) as cm:
            S.Signer(self.cfg(), create_key=True)
        self.assertIn("has signed before", str(cm.exception))
        self.assertFalse(os.path.exists(key))
        with open(key, "w") as f:
            f.write("00" * 32)
        os.chmod(key, 0o600)
        with self.assertRaises(SystemExit) as cm:
            S.Signer(self.cfg())
        self.assertIn("usable key", str(cm.exception))

    def test_one_signer_per_log(self):
        a = S.Signer(self.cfg(), create_key=True)
        a.lock()
        b = S.Signer(self.cfg())
        with self.assertRaises(SystemExit) as cm:
            b.lock()
        self.assertIn("another signer", str(cm.exception))

    # ------------------------------------------------------------- the beacon

    def beacon_cfg(self, **b):
        return self.cfg(beacon=dict({"rotate_every": 0}, **b))

    def read_beacon(self, s):
        with open(s.beacon_log) as f:
            return [json.loads(x) for x in f if x.strip()]

    def test_every_record_names_the_current_beacon(self):
        s = S.Signer(self.beacon_cfg(), create_key=True)
        self.assertEqual(s.tick(), 2)
        epochs = A.beacon_epochs(s.key, self.read_beacon(s))
        self.assertEqual(len(epochs), 1)
        b1 = epochs[0]["program"]
        self.assertNotEqual(b1, A.NO_BEACON)
        self.assertEqual(b1, A.BeaconScript(s.key, epochs[0]["nonce"]).program)
        _, v2 = self.logs(s)
        for d in v2:
            att = A.AttestationV2.from_dict(d)
            self.assertTrue(att.verify(s.key))
            self.assertEqual(att.beacon, b1)
        with open(s.status_path) as f:
            st = json.load(f)
        self.assertEqual(st["beacon"]["program"], b1.hex())
        self.assertEqual(st["beacon"]["epoch"], 0)

    def test_a_request_rotates_and_the_observation_is_signed_again(self):
        s = S.Signer(self.beacon_cfg(), create_key=True)
        s.tick()
        observed = s.source.observed_at()
        s.source.observed_at = lambda: observed
        self.assertEqual(s.tick(), 0)             # nothing new, no request
        with open(s.beacon_request, "w") as f:
            f.write("")
        self.assertEqual(s.tick(), 2)             # the same observation, new beacon
        self.assertFalse(os.path.exists(s.beacon_request))
        epochs = A.beacon_epochs(s.key, self.read_beacon(s))
        self.assertEqual(len(epochs), 2)
        b1, b2 = epochs[0]["program"], epochs[1]["program"]
        self.assertTrue(A.rotation_verify(s.key, b1, b2, epochs[1]["signature"]))
        v1, v2 = self.logs(s)
        # format 1 has no beacon: its record is not written twice
        self.assertEqual((len(v1), len(v2)), (2, 4))
        olds = [A.AttestationV2.from_dict(d) for d in v2[:2]]
        news = [A.AttestationV2.from_dict(d) for d in v2[2:]]
        for o, n in zip(olds, news):
            self.assertEqual((o.price, o.time, o.beacon), (n.price, n.time, b1))
            self.assertEqual(n.beacon, b2)
        self.assertEqual(s.tick(), 0)
        # A restart finds epoch 1 and does not sign the observation a third time.
        s2 = S.Signer(self.beacon_cfg())
        self.assertEqual(s2.beacon, b2)
        s2.source.refresh = lambda: None
        s2.source._snapshot = s.source._snapshot
        s2.source._fetched = s.source._fetched
        s2.source._updated = s.source._updated
        s2.source.observed_at = lambda: observed
        self.assertEqual(s2.tick(), 0)

    def test_the_schedule_rotates(self):
        s = S.Signer(self.beacon_cfg(rotate_every=600), create_key=True)
        s.tick()
        t0 = s.epochs[-1]["time"]
        self.assertFalse(s.maybe_rotate(now=t0 + 599))
        self.assertTrue(s.maybe_rotate(now=t0 + 600))
        self.assertEqual(len(A.beacon_epochs(s.key, self.read_beacon(s))), 2)
        # every rotation is to a program never used before
        for _ in range(3):
            self.assertTrue(s.maybe_rotate(now=time.time() + 10_000))
        progs = [e["program"] for e in A.beacon_epochs(s.key, self.read_beacon(s))]
        self.assertEqual(len(set(progs)), 5)

    def test_beacon_refusals(self):
        def refused(cfg, text):
            with self.assertRaises(SystemExit) as cm:
                S.Signer(cfg, create_key=True)
            self.assertIn(text, str(cm.exception))
        refused(self.cfg(beacon={"every": 5}), "does not understand every")
        refused(self.cfg(beacon={}, formats=[1]), "add 2 to `formats`")
        s = S.Signer(self.beacon_cfg(), create_key=True)
        s.tick()
        with open(s.beacon_request, "w") as f:
            f.write("")
        s.tick()
        log = s.beacon_log
        with open(log) as f:
            lines = f.read().splitlines()
        # a rotation whose signature is another's
        d = json.loads(lines[1])
        d["signature"] = "00" * 64
        with open(log, "w") as f:
            f.write(lines[0] + "\n" + json.dumps(d) + "\n")
        refused(self.beacon_cfg(), "rotation signature does not verify")
        # a program its nonce does not derive
        d = json.loads(lines[1])
        d["nonce"] = "11" * 32
        with open(log, "w") as f:
            f.write(lines[0] + "\n" + json.dumps(d) + "\n")
        refused(self.beacon_cfg(), "not its nonce's")
        # the beacon log lost while the format-2 log names a beacon
        os.unlink(log)
        refused(self.beacon_cfg(), "Restore the beacon log")

    def test_the_command(self):
        path = os.path.join(self.dir, "signer.json")
        with open(path, "w") as f:
            json.dump(self.cfg(), f)
        r = subprocess.run([sys.executable, BIN, "--config", path, "--print-pubkey"],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no oracle key", r.stderr)
        r = subprocess.run([sys.executable, BIN, "--config", path, "--create-key", "--once"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["signed"], 2)
        self.assertIn("CREATED a new key", r.stderr)
        r = subprocess.run([sys.executable, BIN, "--config", path, "--print-pubkey"],
                           capture_output=True, text=True)
        key = r.stdout.strip()
        with open(os.path.join(self.dir, "attestations-v2.log")) as f:
            for line in f:
                self.assertTrue(A.AttestationV2.from_dict(json.loads(line)).verify(bytes.fromhex(key)))
        # The key never reaches stdout, stderr or a log.
        def text(path):
            with open(path) as f:
                return f.read()
        secret = text(self.cfg()["keyfile"]).strip()
        for name in os.listdir(self.dir):
            if name != "oracle.key" and os.path.isfile(os.path.join(self.dir, name)):
                self.assertNotIn(secret, text(os.path.join(self.dir, name)), name)
        self.assertNotIn(secret, r.stdout + r.stderr)

    def test_the_example_configuration_is_one_the_signer_takes(self):
        cfg = S.load_config(os.path.join(ROOT, "deploy", "signer.example.json"))
        cfg.update(keyfile=os.path.join(self.dir, "oracle.key"), log_v1=None,
                   log_v2=None, status=None)
        s = S.Signer(cfg, create_key=True)
        self.assertEqual(s.formats, [1, 2])
        self.assertEqual(s.price_scale, 100_000)
        self.assertEqual(s.refs["BTC"], A.unit_id("BTC"))

    def test_asset_ids_from_a_registry(self):
        tool = os.path.join(ROOT, "tools", "resolve_assets.py")
        reg = f"http://127.0.0.1:{self.port}"
        r = subprocess.run([sys.executable, tool, "--registry", reg, "GOLD", "USDX", "BTC=unit:BTC"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"GOLD": GOLD, "USDX": USDX, "BTC": "unit:BTC"})
        r = subprocess.run([sys.executable, tool, "--registry", reg, "TWIN", "NONE"],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("lists 2 assets with ticker TWIN", r.stderr)
        self.assertIn("lists 0 assets with ticker NONE", r.stderr)

    def test_quote_price_worked_example(self):
        self.assertEqual(F.quote_price(3000, 1, 8, 8, 100_000), 300_000_000)
        self.assertEqual(S.precision_of_scale(100_000), 5)
        with self.assertRaises(ValueError):
            S.precision_of_scale(250)

    def test_clock_tolerance_rejects_future_timestamps_without_poisoning_latest(self):
        custom_meta = {"updated": None}

        class ClockFeed(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                u = int(time.time()) if custom_meta["updated"] is None else custom_meta["updated"]
                body = json.dumps({**FEED, "_meta": {"updated": u}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        port = free_port()
        srv = ThreadingHTTPServer(("127.0.0.1", port), ClockFeed)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{port}/prices"
            s = S.Signer(self.cfg(source={"type": "http_bulk", "url": url}), create_key=True)
            t0 = int(time.time())
            custom_meta["updated"] = t0
            self.assertEqual(s.tick(), 2)
            self.assertEqual(s.latest["GOLD/USDX"], (t0, 300))

            # Far-future `_meta.updated` (e.g. 2^32 - 1 or > now + CLOCK_TOLERANCE) is rejected
            # and never locks out subsequent real-time signings.
            for bad_ts in (int(time.time() + F.CLOCK_TOLERANCE + 5), 0xFFFFFFFF, True, -5):
                custom_meta["updated"] = bad_ts
                FEED["GOLD"] = {"price": 3050}
                self.assertEqual(s.tick(), 0)
                self.assertIsNotNone(s.source_error)
                self.assertEqual(s.latest["GOLD/USDX"], (t0, 300))

            # Direct `observed_at()` returning a future timestamp is also refused in Signer.tick().
            custom_meta["updated"] = t0 + 1
            s.source.refresh()
            s.source.observed_at = lambda: time.time() + F.CLOCK_TOLERANCE + 10
            self.assertEqual(s.tick(), 0)
            self.assertIn("future timestamp", s.errors["GOLD/USDX"])
            self.assertEqual(s.latest["GOLD/USDX"], (t0, 300))

            # Returning to real time signs immediately without lockout.
            del s.source.observed_at
            custom_meta["updated"] = int(time.time()) + 2
            self.assertEqual(s.tick(), 2)
            self.assertEqual(s.latest["GOLD/USDX"][1], 305)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_http_price_source_uses_real_updated_and_fails_closed_when_missing_or_stale(self):
        per_symbol = {
            "GOLD": {"price": 3000, "updated": 1790000000},
            "USDX": {"price": 1, "updated": 1790000005},
            "tBTC": {"price": 60000, "updated": 1790000002},
        }

        class PerSymbolFeed(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                sym = self.path.lstrip("/")
                body = json.dumps(per_symbol[sym]).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        port = free_port()
        srv = ThreadingHTTPServer(("127.0.0.1", port), PerSymbolFeed)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{port}"
        try:
            now = int(time.time())
            per_symbol["GOLD"] = {"price": 3000, "updated": now - 10}
            per_symbol["USDX"] = {"price": 1, "updated": now - 40}
            per_symbol["tBTC"] = {"price": 60000, "updated": now - 8}

            s = S.Signer(self.cfg(source={"type": "http", "url": url, "feed_max_age": 120}),
                         create_key=True)
            self.assertEqual(s.tick(), 2)
            # Two-leg markets take max(leg_timestamps) once both legs pass freshness/clock checks.
            self.assertEqual(int(s.source.observed_at("GOLD/USDX")), now - 10)
            self.assertEqual(int(s.source.observed_at("BTC/USDX", s.aliases)), now - 8)
            self.assertEqual(s.latest["GOLD/USDX"], (now - 10, 300))
            self.assertEqual(s.latest["BTC/USDX"], (now - 8, 6000))

            # Polling again when neither leg updated does not fabricate a fresh timestamp.
            time.sleep(0.05)
            self.assertEqual(s.tick(), 0)
            _, v2 = self.logs(s)
            self.assertEqual(len(v2), 2)

            # When GOLD updates while pegged USDX keeps its older (still-fresh) timestamp,
            # GOLD/USDX advances to GOLD's new timestamp instead of freezing as same-time!
            per_symbol["GOLD"] = {"price": 3050, "updated": now - 2}
            self.assertEqual(s.tick(), 1)
            self.assertEqual(s.latest["GOLD/USDX"], (now - 2, 305))

            # Stale `updated` on either leg beyond `feed_max_age` fails closed.
            per_symbol["USDX"] = {"price": 1, "updated": int(time.time()) - 300}
            self.assertEqual(s.tick(), 0)
            self.assertIn("stale feed", s.errors["GOLD/USDX"])
            self.assertIn("stale feed", s.errors["BTC/USDX"])

            # Missing `updated` fails closed when `feed_max_age > 0`...
            src_checked = F.HttpPriceSource(url, feed_max_age=120)
            per_symbol["GOLD"] = {"price": 3100}
            with self.assertRaisesRegex(ValueError, "no `updated`"):
                src_checked.reference_price("GOLD")
            per_symbol["GOLD"] = 3100
            with self.assertRaisesRegex(ValueError, "no `updated`"):
                src_checked.reference_price("GOLD")

            # ...and falls back cleanly to local observation time when `feed_max_age == 0`
            # (matching undated mock price servers), while still enforcing CLOCK_TOLERANCE.
            src_undated = F.HttpPriceSource(url, feed_max_age=0)
            t_before = time.time()
            per_symbol["GOLD"] = {"price": 3100}
            self.assertEqual(src_undated.reference_price("GOLD"), 3100.0)
            self.assertGreaterEqual(src_undated.observed_at(), t_before)
            per_symbol["USDX"] = 1
            self.assertEqual(src_undated.reference_price("USDX"), 1.0)
            self.assertGreaterEqual(src_undated.observed_at("GOLD/USDX"), t_before)

            # Future `updated` beyond CLOCK_TOLERANCE fails closed even with feed_max_age=0.
            src_undated.refresh()
            per_symbol["GOLD"] = {"price": 3100, "updated": int(time.time() + F.CLOCK_TOLERANCE + 20)}
            with self.assertRaisesRegex(ValueError, "future"):
                src_undated.reference_price("GOLD")
            self.assertEqual(src_undated.observed_at(), 0.0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_jump_guard_blocks_compounding_step_ladder(self):
        s = S.Signer(self.cfg(max_jump=0.5, jump_rounds=3), create_key=True)
        t0 = int(time.time()) - 20
        s.source.refresh()
        s.source.observed_at = lambda: t0
        self.assertEqual(s.tick(), 2)
        self.assertEqual(s.latest["GOLD/USDX"], (t0, 300))

        # Step-ladder: +60% initial jump (300 -> 480), then +50% every round
        # (480 -> 720 -> 1080 -> 1620 -> 2430). BTC/USDX continues signing (1),
        # while GOLD/USDX must NOT slip through at round 3.
        ladder = [4800, 7200, 10800, 16200, 24300]
        for idx, gprice in enumerate(ladder, start=1):
            FEED["GOLD"] = {"price": gprice}
            s.source.refresh()
            ts = t0 + idx
            s.source.observed_at = lambda ts=ts: ts
            self.assertEqual(s.tick(), 1, f"step {idx} ({gprice}) must sign only BTC/USDX")
            self.assertIn("max_jump", s.errors.get("GOLD/USDX", ""))
            self.assertEqual(s.latest["GOLD/USDX"], (t0, 300))

        # Round 3 of the ladder (10800 -> 1080) reset the hold counter to 1 with anchor 1080;
        # Round 5 (24300 -> 2430) reset the hold counter to 1 with anchor 2430.
        # Once 24300 actually holds steady for 2 more rounds (rounds 2 and 3 of 3), it signs.
        s.source.observed_at = lambda: t0 + 6
        self.assertEqual(s.tick(), 1)
        self.assertIn("held 2 of 3", s.errors["GOLD/USDX"])
        s.source.observed_at = lambda: t0 + 7
        self.assertEqual(s.tick(), 2)
        self.assertNotIn("GOLD/USDX", s.errors)
        self.assertEqual(s.latest["GOLD/USDX"], (t0 + 7, 2430))

    def test_restore_preserves_quiet_and_renamed_markets_past_tail_bytes(self):
        s = S.Signer(self.cfg(max_jump=0.5, jump_rounds=3), create_key=True)
        t0 = int(time.time()) - 5000
        s.source.refresh()
        s.source.observed_at = lambda: t0
        self.assertEqual(s.tick(), 2)
        gold_pair = s._pair_key("GOLD/USDX")
        self.assertEqual(s.latest[gold_pair], (t0, 300))

        # Append > TAIL_BYTES (512 KiB) of BTC/USDX records while GOLD/USDX stays completely quiet.
        btc_b, btc_q, btc_p = s._pair_key("BTC/USDX")
        sample_v2, sample_v1 = [], []
        for i in range(1, 9):
            ts = t0 + i
            price = 6000 + i
            sample_v2.append(A.AttestationV2(s.key, btc_b, btc_q, price, btc_p, ts, s.beacon).sign(s.sec).to_json(market="BTC/USDX"))
            sample_v1.append(A.v1_line(A.v1_sign(s.sec, "BTC/USDX", ts, price, s.price_scale)))
        last_v2 = A.AttestationV2(s.key, btc_b, btc_q, 6009, btc_p, t0 + 1399, s.beacon).sign(s.sec).to_json(market="BTC/USDX")
        last_v1 = A.v1_line(A.v1_sign(s.sec, "BTC/USDX", t0 + 1399, 6009, s.price_scale))
        chunk_v2 = [sample_v2[i % len(sample_v2)] for i in range(1400)] + [last_v2]
        chunk_v1 = [sample_v1[i % len(sample_v1)] for i in range(1400)] + [last_v1]
        with open(s.log_v2, "a") as f:
            f.write("\n".join(chunk_v2) + "\n")
        with open(s.log_v1, "a") as f:
            f.write("\n".join(chunk_v1) + "\n")
        self.assertGreater(os.path.getsize(s.log_v2), S.TAIL_BYTES)

        # Test BOTH state-file restore AND full log scan fallback (with state file removed)
        # while simultaneously renaming GOLD/USDX -> XAU/USDX over the exact same (GOLD, USDX, 5) pair!
        renamed_cfg = self.cfg(
            markets=["XAU/USDX", "BTC/USDX"],
            assets={"XAU": GOLD, "USDX": USDX, "BTC": "unit:BTC"},
            precisions={"XAU": 8, "USDX": 2, "BTC": 8},
            symbols={"XAU": "GOLD", "BTC": "tBTC"},
            max_jump=0.5,
            jump_rounds=3,
        )
        expected_btc_ts = t0 + 1399
        for idx, remove_state in enumerate((False, True)):
            if remove_state and os.path.exists(s.state_path):
                os.unlink(s.state_path)
            restarted = S.Signer(renamed_cfg)
            self.assertEqual(restarted.latest[gold_pair], (t0, 300))
            self.assertEqual(restarted.latest["XAU/USDX"], (t0, 300))
            self.assertEqual(restarted.latest["BTC/USDX"][0], expected_btc_ts)

            # 1) Same-second conflict guard holds for renamed XAU/USDX at t0!
            FEED["GOLD"] = {"price": 3100}
            restarted.source.refresh()
            restarted.source.observed_at = lambda: t0
            self.assertEqual(restarted.tick(), 0)
            self.assertIn("conflict that slashes", restarted.errors["XAU/USDX"])

            # 2) Jump guard reference (300) holds for quiet/renamed XAU/USDX past TAIL_BYTES!
            FEED["GOLD"] = {"price": 30000}
            restarted.source.refresh()
            next_ts = t0 + 2000 + idx
            restarted.source.observed_at = lambda next_ts=next_ts: next_ts
            restarted.tick()
            self.assertIn("max_jump", restarted.errors["XAU/USDX"])
            self.assertEqual(restarted.latest["XAU/USDX"], (t0, 300))
            expected_btc_ts = next_ts

        # 3) Changing precision (5 -> 6, price_scale 1e5 -> 1e6) is a distinct feed tuple
        # and does not treat the 10x scaled integer as a jump or same-second conflict.
        FEED["GOLD"] = {"price": 3000}
        prec6 = S.Signer(self.cfg(precision=6))
        prec6.source.refresh()
        prec6.source.observed_at = lambda: t0
        self.assertEqual(prec6.tick(), 2)
        self.assertEqual(prec6.latest["GOLD/USDX"], (t0, 3000))

    def test_v1_write_failure_does_not_forget_v2_record_across_sibling_sign_and_restart(self):
        s = S.Signer(self.cfg(), create_key=True)
        t0 = int(time.time()) - 10
        s.source.refresh()
        s.source.observed_at = lambda: t0

        real_append = S.append_line
        fail_first_v1 = {"armed": True}

        def flaky_append(path, line):
            if path == s.log_v1 and fail_first_v1["armed"]:
                fail_first_v1["armed"] = False
                raise OSError("simulated disk error writing format-1 log")
            return real_append(path, line)

        S.append_line = flaky_append
        try:
            # GOLD/USDX writes v2 then fails v1; sibling BTC/USDX succeeds and checkpoints `.state`.
            self.assertEqual(s.tick(), 1)
        finally:
            S.append_line = real_append

        self.assertIn("simulated disk error", s.errors["GOLD/USDX"])
        # In-memory state already recorded GOLD/USDX's durable format-2 signature.
        self.assertEqual(s.latest["GOLD/USDX"], (t0, 300))

        # Restart from `.state` + logs, then move GOLD's price at the SAME timestamp `t0`:
        # must refuse the slashable conflict rather than forgetting GOLD/USDX's v2 signature!
        restarted = S.Signer(self.cfg())
        self.assertEqual(restarted.latest["GOLD/USDX"], (t0, 300))
        FEED["GOLD"] = {"price": 3100}
        restarted.source.refresh()
        restarted.source.observed_at = lambda: t0
        self.assertEqual(restarted.tick(), 0)
        self.assertIn("conflict that slashes", restarted.errors["GOLD/USDX"])

    def test_corrupt_state_file_warns_and_falls_back_to_full_log_rescan(self):
        import contextlib
        import io

        s = S.Signer(self.cfg(), create_key=True)
        t0 = int(time.time()) - 30
        s.source.refresh()
        s.source.observed_at = lambda: t0
        self.assertEqual(s.tick(), 2)

        corrupt_cases = [
            "{not valid json",
            json.dumps(["a", "list"]),
            json.dumps({"key": s.key.hex(), "v1": [1, 2, 3], "pairs": {}}),
            json.dumps({"key": s.key.hex(), "v1": {}, "pairs": "not-a-dict"}),
            json.dumps({"key": s.key.hex(), "v1": {}, "pairs": {},
                        "v2_log": {"offset": "not-an-int", "head": "abc"}}),
            json.dumps({"key": s.key.hex(), "v1": {"GOLD/USDX:100000": {"time": True, "price": 300}},
                        "pairs": {}}),
        ]
        for raw_state in corrupt_cases:
            with open(s.state_path, "w") as f:
                f.write(raw_state)
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                restarted = S.Signer(self.cfg())
            self.assertIn("warning: ignoring corrupt state file", buf.getvalue())
            self.assertEqual(restarted.latest["GOLD/USDX"], (t0, 300))
            self.assertEqual(restarted.latest["BTC/USDX"], (t0, 6000))

    def test_v2_fsync_failure_after_partial_write_prevents_state_advance_and_conflict(self):
        s = S.Signer(self.cfg(), create_key=True)
        t0 = int(time.time()) - 60
        s.source.refresh()
        s.source.observed_at = lambda: t0
        self.assertEqual(s.tick(), 2)
        with open(s.state_path) as f:
            clean_offset = json.load(f)["v2_log"]["offset"]

        # Next round at `t1`: `append_line` writes GOLD/USDX's format-2 line to disk
        # and then raises `OSError("fsync failed")`, while sibling BTC/USDX succeeds.
        t1 = t0 + 30
        s.source.observed_at = lambda: t1
        real_append = S.append_line
        fail_v2_once = {"armed": True}

        def fsync_fail_append(path, line):
            if path == s.log_v2 and fail_v2_once["armed"]:
                fail_v2_once["armed"] = False
                with open(path, "a") as fh:
                    fh.write(line + "\n")
                    fh.flush()
                raise OSError("fsync failed")
            return real_append(path, line)

        S.append_line = fsync_fail_append
        try:
            self.assertEqual(s.tick(), 1)
        finally:
            S.append_line = real_append

        self.assertIn("fsync failed", s.errors["GOLD/USDX"])
        # In-memory state already holds `(t1, 300)` even though `append_line` raised.
        self.assertEqual(s.latest["GOLD/USDX"], (t1, 300))
        # `.state` offset was NOT advanced past the partial round!
        with open(s.state_path) as f:
            self.assertEqual(json.load(f)["v2_log"]["offset"], clean_offset)

        # In-process conflict guard refuses a different price at `t1`.
        FEED["GOLD"] = {"price": 3100}
        s.source.refresh()
        s.source.observed_at = lambda: t1
        self.assertEqual(s.tick(), 0)
        self.assertIn("conflict that slashes", s.errors["GOLD/USDX"])

        # Restarting rescans from `clean_offset`, recovers GOLD/USDX `(t1, 300)`,
        # and still refuses the conflicting price at `t1`!
        restarted = S.Signer(self.cfg())
        self.assertEqual(restarted.latest["GOLD/USDX"], (t1, 300))
        self.assertEqual(restarted.latest["BTC/USDX"], (t1, 6000))
        restarted.source.refresh()
        restarted.source.observed_at = lambda: t1
        self.assertEqual(restarted.tick(), 0)
        self.assertIn("conflict that slashes", restarted.errors["GOLD/USDX"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
