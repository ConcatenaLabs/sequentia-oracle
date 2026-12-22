#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license.
"""The bond without a node: the vendored template, the rule's vectors, what the
key signs for its bond, the transaction codec, and what the watcher counts as
a conflict."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, ROOT)

from sequentia_oracle import attestation as A     # noqa: E402
from sequentia_oracle import bond as B            # noqa: E402
from sequentia_oracle import signer as S          # noqa: E402
from sequentia_oracle import tx as T              # noqa: E402
from sequentia_oracle import watcher as W         # noqa: E402

VENDOR = os.path.join(ROOT, "sequentia_oracle", "sequentia_contracts")


def load(path):
    with open(path) as f:
        return json.load(f)


VEC = load(os.path.join(ROOT, "vectors", "attestations.json"))
SEC_A = bytes.fromhex(VEC["keys"]["A"]["secret"])
SEC_B = bytes.fromhex(VEC["keys"]["B"]["secret"])
KEY_A = A.xonly_pubkey(SEC_A)
KEY_B = A.xonly_pubkey(SEC_B)
GOLD = A.asset_from_display(VEC["assets_display"]["GOLD"])
USDX = A.asset_from_display(VEC["assets_display"]["USDX"])
SILVR = A.asset_from_display(VEC["assets_display"]["SILVR"])


def att(sec, price, time, quote=USDX, precision=5, beacon=A.NO_BEACON, base=GOLD):
    a = A.AttestationV2(A.xonly_pubkey(sec), base, quote, price, precision, time, beacon)
    return a.sign(sec, aux=os.urandom(32)).to_dict()


class Vendored(unittest.TestCase):
    def test_the_files_are_the_pinned_copies(self):
        pin = load(os.path.join(VENDOR, "PIN.json"))
        self.assertEqual(len(pin["commit"]), 40)
        for name, f in pin["files"].items():
            with open(os.path.join(VENDOR, name), "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), f["sha256"], name)
        self.assertEqual(B.TEMPLATE_HASH, load(os.path.join(
            VENDOR, "templates", "oracle_bond", "descriptor.json"))["template_hash"])

    def test_bonds_derive_the_vectors(self):
        v = load(os.path.join(B.TEMPLATE_DIR, "vectors.json"))
        for e in v["addresses"]:
            p = e["params"]
            b = B.Bond(p["ORACLE"], A.asset_to_display(bytes.fromhex(p["BOND_ASSET"])), int(p["NOTICE"], 16))
            st = int(e["slots"]["STATE"], 16)
            self.assertEqual(b.spk(st), e["script_pubkey"], e["name"])
            self.assertEqual(b.control_block(st), e["leaves"]["bond"]["control_block"], e["name"])
            self.assertEqual(b.address(st, "tb"), e["address"]["sequentia-testnet"], e["name"])

    def test_the_rule_vectors(self):
        r = load(os.path.join(B.TEMPLATE_DIR, "rules.json"))
        for c in r["conflict"]:
            got = B.conflict(bytes.fromhex(c["bonded"]), {"message": c["m1"], "signature": c["s1"]},
                             {"message": c["m2"], "signature": c["s2"]})
            self.assertEqual(got, c["reason"], c["name"])
        for d in r["digests"]:
            disp = lambda h: bytes.fromhex(h)[::-1].hex()
            dest = bytes.fromhex(d["dest"]) if d["dest"] else None
            got = B.digest(d["kind"], disp(d["genesis"]), disp(d["txid"]), d["vout"], dest)
            self.assertEqual(got.hex(), d["digest"], d["name"])
            self.assertTrue(A.schnorr_verify(bytes.fromhex(d["key"]), got, bytes.fromhex(d["signature"])))


class Notice(unittest.TestCase):
    def test_sequence(self):
        self.assertEqual(B.notice_sequence(1024), (1 << 22) | 2)
        self.assertEqual(B.notice_sequence(1025), (1 << 22) | 3)
        self.assertEqual(B.notice_seconds(B.notice_sequence(30 * 86400)), 5063 * 512)
        for bad in (0, -1, 65536 * 512):
            with self.assertRaises(B.BondError):
                B.notice_sequence(bad)
        for bad in (2, 0x80400002, (1 << 22) | (1 << 23) | 2):
            with self.assertRaisesRegex(B.BondError, "not a time-based relative lock"):
                B.notice_seconds(bad)
            with self.assertRaises(B.BondError):
                B.Bond(KEY_A, "11" * 32, bad)


class Signatures(unittest.TestCase):
    G = "dd" * 32
    TX = "ee" * 32

    def test_a_record_is_what_it_says(self):
        n = B.sign_record(SEC_A, "notice", self.G, self.TX, 1)
        self.assertTrue(B.record_ok(KEY_A, n))
        self.assertFalse(B.record_ok(KEY_B, n), "another key")
        for k, v in (("vout", 2), ("txid", "ef" * 32), ("genesis", "de" * 32), ("kind", "withdraw")):
            self.assertFalse(B.record_ok(KEY_A, dict(n, **{k: v})), k)
        w = B.sign_record(SEC_A, "withdraw", self.G, self.TX, 1, "5120" + "77" * 32)
        self.assertTrue(B.record_ok(KEY_A, w))
        self.assertFalse(B.record_ok(KEY_A, dict(w, to="5120" + "78" * 32)), "another destination")
        self.assertFalse(B.record_ok(KEY_A, dict(w, kind="notice")), "a withdrawal as a notice")
        self.assertFalse(B.record_ok(KEY_A, dict(n, kind="withdraw", to=w["to"], dest=w["dest"])),
                         "a notice as a withdrawal")
        # Neither is a price, nor a price one of them.
        price = A.AttestationV2.decode(bytes.fromhex(att(SEC_A, 1, 1)["message"]))
        self.assertNotEqual(price.digest().hex(), n["digest"])

    def test_the_slash_witness(self):
        r1, r2 = att(SEC_A, 300, 1790000000), att(SEC_A, 240, 1790000000, beacon=b"\x05" * 32)
        p = B.slash_path(r1, r2)
        self.assertIn("1790000000, (300, 0x%s" % ("00" * 32), p)
        self.assertIn("(240, 0x%s, 0x%s)" % ("05" * 32, r2["signature"]), p)


class Codec(unittest.TestCase):
    def test_round_trip(self):
        t = T.Tx(locktime=7)
        t.vin.append(T.TxIn("aa" * 32, 3, 0x00400002))
        t.vin.append(T.TxIn("bb" * 32, 0, 0xfffffffe))
        t.vout = [T.TxOut("cc" * 32, 5, b"\x6a"), T.TxOut("cc" * 32, 2 ** 64 - 1, bytes.fromhex("5120" + "11" * 32)),
                  T.TxOut("dd" * 32, 1000, b"")]
        bare = t.serialize()
        self.assertEqual(bare[4], 0, "no witness, flags 0")
        t.vin[0].witness = [b"\x01" * 100, b"", b"\x02"]
        full = t.serialize()
        back = T.Tx.parse(full.hex())
        self.assertEqual(back.serialize(), full)
        self.assertEqual(back.txid(), t.txid())
        self.assertEqual(back.vin[0].witness, [b"\x01" * 100, b"", b"\x02"])
        self.assertEqual(back.vout[1].amount, 2 ** 64 - 1)
        with self.assertRaises(T.TxError):
            T.Tx.parse(full + b"\x00")
        conf = bytearray(full)
        i = full.index(bytes.fromhex("01" + "cc" * 32))
        conf[i] = 0x0a
        with self.assertRaisesRegex(T.TxError, "confidential"):
            T.Tx.parse(bytes(conf))


class Conflicts(unittest.TestCase):
    """The watcher's index: only a pair the template slashes for is a conflict."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="seqbond-")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def watch(self, records, key=KEY_A):
        path = os.path.join(self.dir, "log")
        with open(path, "w") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")
        w = W.Watcher.__new__(W.Watcher)
        w.state, w.retain, w.timeout = {"seen": {}, "conflicts": [], "slashed": {}}, 1e12, 5
        return w.read({"key": key.hex(), "logs": [path]})

    def test_what_is_and_is_not_a_conflict(self):
        t = 1790000000
        honest = att(SEC_A, 300, t)
        self.assertEqual(self.watch([honest]), {})
        self.assertEqual(self.watch([honest, att(SEC_A, 240, t + 1)]), {}, "two times")
        self.assertEqual(self.watch([honest, att(SEC_A, 300, t, beacon=b"\x09" * 32)]), {}, "one price twice")
        self.assertEqual(self.watch([honest, att(SEC_A, 240, t, quote=SILVR)]), {}, "another pair")
        self.assertEqual(self.watch([honest, att(SEC_A, 2400, t, precision=6)]), {}, "another precision")
        self.assertEqual(self.watch([honest, att(SEC_B, 240, t)]), {}, "another key")
        forged = dict(att(SEC_B, 240, t), key=KEY_A.hex())
        forged["message"] = "02" + KEY_A.hex() + forged["message"][66:]
        self.assertEqual(self.watch([honest, forged]), {}, "the bonded key named, another's signature")
        lie = att(SEC_A, 240, t, beacon=b"\x09" * 32)
        found = self.watch([honest, lie])
        self.assertEqual(len(found), 1)
        (feed, prices), = found.items()
        self.assertEqual(sorted(prices, key=int), ["240", "300"])
        r1, r2 = [prices[p] for p in ("240", "300")]
        self.assertIsNone(B.conflict(KEY_A, r1, r2))

    def test_sources(self):
        recs = [att(SEC_A, 300, 1), att(SEC_A, 301, 2)]
        for name, text in (("nd", "\n".join(json.dumps(r) for r in recs)), ("list", json.dumps(recs)),
                           ("obj", json.dumps({"attestations": recs}))):
            p = os.path.join(self.dir, name)
            with open(p, "w") as f:
                f.write(text)
            self.assertEqual([r["message"] for r in W.fetch(p)], [r["message"] for r in recs], name)

    def test_a_log_of_one_line(self):
        """A log holding one record (a bond log with its declaration and
        nothing else yet, a format-2 log with its first record) is that one
        record, not an object without records."""
        rec = att(SEC_A, 300, 1)
        decl = B.Bond(KEY_A, "bb" * 32, B.notice_sequence(30 * 86400)).declaration()
        for name, line in (("att", rec), ("bond", decl)):
            p = os.path.join(self.dir, name + ".log")
            with open(p, "w") as f:
                f.write(json.dumps(rec if name == "att" else decl, sort_keys=True) + "\n")
            self.assertEqual(W.fetch(p), [line], name)
        p = os.path.join(self.dir, "bond.log")
        self.assertEqual([b.key for b in B.declared(W.fetch(p), KEY_A)], [KEY_A],
                         "the watcher finds the bond of a log that holds only its declaration")


class SignerBond(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="seqbond-")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def cfg(self, **over):
        c = {"keyfile": os.path.join(self.dir, "oracle.key"), "formats": [2], "markets": ["GOLD/USDX"],
             "assets": {"GOLD": "aa" * 32, "USDX": "bb" * 32}, "precisions": {"GOLD": 8, "USDX": 8},
             "source": {"type": "static", "prices": {"GOLD": 3000, "USDX": 1}},
             "bond": {"asset": "bb" * 32, "notice": 30 * 86400}}
        c.update(over)
        return c

    def test_declared_once_and_signs_for_its_coins(self):
        s = S.Signer(self.cfg(), create_key=True)
        rec = s.declare_bond()
        self.assertEqual(rec["kind"], "bond")
        self.assertIsNone(s.declare_bond(), "the same terms are not declared twice")
        self.assertEqual(B.declared(B.read_log(s.bond_log))[0].spk(B.BONDED), rec["bonded"])
        n = s.sign_bond("notice", "aa" * 32 + ":0", "cc" * 32)
        self.assertTrue(B.record_ok(s.key, n))
        w = s.sign_bond("withdraw", "aa" * 32 + ":1", "cc" * 32, "0014" + "33" * 20)
        self.assertTrue(B.record_ok(s.key, w))
        self.assertEqual([r["kind"] for r in B.read_log(s.bond_log)], ["bond", "notice", "withdraw"])
        with self.assertRaises(S.ConfigError):
            s.sign_bond("notice", "zz:0", "cc" * 32)
        with self.assertRaises(S.ConfigError):
            s.sign_bond("withdraw", "aa" * 32 + ":1", "cc" * 32)
        # New terms are a new declaration; the old one stays on record.
        s2 = S.Signer(self.cfg(bond={"asset": "bb" * 32, "notice": 60 * 86400}))
        self.assertIsNotNone(s2.declare_bond())
        self.assertEqual(len(B.declared(B.read_log(s.bond_log))), 2)

    def test_bond_refusals(self):
        S.Signer(self.cfg(), create_key=True)
        for bad, why in (({"asset": "bb" * 32}, "bond.notice is required"),
                         ({"notice": 86400}, "bond.asset is required"),
                         ({"asset": "bb" * 32, "notice": 0}, "positive"),
                         ({"asset": "bb" * 32, "notice": 86400, "amount": 1}, "does not understand")):
            with self.assertRaisesRegex(S.ConfigError, why):
                S.Signer(self.cfg(bond=bad))
        with self.assertRaisesRegex(S.ConfigError, "format-2"):
            S.Signer(self.cfg(formats=[1]))

    def test_two_markets_of_one_pair_are_refused(self):
        with self.assertRaisesRegex(S.ConfigError, "name the same pair"):
            S.Signer(self.cfg(markets=["GOLD/USDX", "XAU/USDX"],
                              assets={"GOLD": "aa" * 32, "XAU": "aa" * 32, "USDX": "bb" * 32},
                              precisions={"GOLD": 8, "XAU": 8, "USDX": 8}), create_key=True)

    def test_one_signer_per_key_file(self):
        a = S.Signer(self.cfg(), create_key=True)
        a.lock()
        b = S.Signer(self.cfg(log_v2=os.path.join(self.dir, "other-v2.log")))
        with self.assertRaisesRegex(S.ConfigError, "One key, one signer"):
            b.lock()

    def test_the_command(self):
        path = os.path.join(self.dir, "signer.json")
        with open(path, "w") as f:
            json.dump(self.cfg(), f)
        S.Signer(self.cfg(), create_key=True)
        cmd = [sys.executable, os.path.join(ROOT, "bin", "sequentia-oracle-signer"), "--config", path]
        out = subprocess.run(cmd + ["--bond-notice", "ab" * 32 + ":3", "--genesis", "cd" * 32],
                             capture_output=True, text=True, check=True).stdout
        n = json.loads(out)
        self.assertEqual((n["kind"], n["vout"]), ("notice", 3))
        key = bytes.fromhex(subprocess.run(cmd + ["--print-pubkey"], capture_output=True, text=True,
                                           check=True).stdout.strip())
        self.assertTrue(B.record_ok(key, n))
        bad = subprocess.run(cmd + ["--bond-withdraw", "ab" * 32 + ":3", "--genesis", "cd" * 32],
                             capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0)


class PoisonCoinsAndBondTool(unittest.TestCase):
    """UTXO filtering against confidential, foreign-asset and dust outputs, and
    per-coin error isolation in the bond CLI."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="seqbond-coins-")
        self.bond = B.Bond(KEY_A, "bb" * 32, B.notice_sequence(30 * 86400))

    def tearDown(self):
        shutil.rmtree(self.dir)

    def _mock_node(self, unspents, rates=None):
        rates = {"bb" * 32: B.RATE_SCALE} if rates is None else rates

        class MockNode:
            def call(self_node, method, *params, wallet=True, **named):
                if method == "scantxoutset":
                    return {"unspents": list(unspents)}
                if method == "getfeeexchangerates":
                    return dict(rates)
                if method == "dumpassetlabels":
                    return {}
                raise AssertionError(f"unexpected RPC {method}")

        return MockNode()

    def test_coins_skips_confidential_foreign_and_dust_outputs(self):
        bonded_spk = self.bond.spk(B.BONDED)
        noticed_spk = self.bond.spk(B.NOTICED)
        floor = B.min_coin_atoms(B.RATE_SCALE)  # 2 * (1400 + 678) = 4156 atoms
        self.assertEqual(floor, 4156)
        unspents = [
            # Confidential output (no `amount` or `asset`, commitments only).
            {"txid": "01" * 32, "vout": 0, "scriptPubKey": bonded_spk,
             "amountcommitment": "09" + "11" * 32, "assetcommitment": "0a" + "22" * 32, "height": 10},
            # Explicit amount paired with a confidential asset commitment.
            {"txid": "02" * 32, "vout": 0, "scriptPubKey": bonded_spk,
             "amount": "100.00000000", "asset": "bb" * 32, "assetcommitment": "0a" + "22" * 32, "height": 10},
            # Boolean, zero and negative amounts.
            {"txid": "03" * 32, "vout": 0, "scriptPubKey": bonded_spk,
             "amount": True, "asset": "bb" * 32, "height": 10},
            {"txid": "04" * 32, "vout": 0, "scriptPubKey": bonded_spk,
             "amount": "0.00000000", "asset": "bb" * 32, "height": 10},
            {"txid": "05" * 32, "vout": 0, "scriptPubKey": bonded_spk,
             "amount": "-10.00000000", "asset": "bb" * 32, "height": 10},
            # Foreign asset at the bond script (collateral spoofing attempt).
            {"txid": "06" * 32, "vout": 0, "scriptPubKey": bonded_spk,
             "amount": "1000000.00000000", "asset": "ff" * 32, "height": 10},
            # 1-atom and just-below-threshold dust outputs of the bond asset.
            {"txid": "07" * 32, "vout": 0, "scriptPubKey": bonded_spk,
             "amount": "0.00000001", "asset": "bb" * 32, "height": 10},
            {"txid": "08" * 32, "vout": 0, "scriptPubKey": bonded_spk,
             "amount": B.whole(floor - 1), "asset": "bb" * 32, "height": 10},
            # Unknown scriptPubKey and malformed outpoint.
            {"txid": "09" * 32, "vout": 0, "scriptPubKey": "5120" + "99" * 32,
             "amount": "50.00000000", "asset": "bb" * 32, "height": 10},
            {"txid": "not-hex", "vout": 0, "scriptPubKey": bonded_spk,
             "amount": "50.00000000", "asset": "bb" * 32, "height": 10},
            # Legitimate coins at exact floor and full bond size.
            {"txid": "0a" * 32, "vout": 1, "scriptPubKey": bonded_spk,
             "amount": B.whole(floor), "asset": "BB" * 32, "height": 11},
            {"txid": "0b" * 32, "vout": 0, "scriptPubKey": noticed_spk,
             "amount": "250.00000000", "asset": "bb" * 32, "height": 12},
        ]
        warnings = []
        got = B.coins(self._mock_node(unspents), self.bond, warn=warnings.append)
        self.assertEqual([(c["txid"], c["vout"], c["amount"], c["state"], c["asset"]) for c in got],
                         [("0a" * 32, 1, floor, B.BONDED, "bb" * 32),
                          ("0b" * 32, 0, 250 * B.RATE_SCALE, B.NOTICED, "bb" * 32)])
        self.assertTrue(any("confidential" in w for w in warnings))
        self.assertTrue(any("foreign-asset" in w for w in warnings))
        self.assertTrue(any("dust" in w for w in warnings))

        # Owner notice/withdrawal (`min_atoms=1`) finds any positive explicit coin of `bond.asset`
        # even when below the slash-fee floor, while still skipping poison outputs.
        owner_coins = B.coins(self._mock_node(unspents), self.bond, min_atoms=1, warn=lambda *_: None)
        self.assertEqual([c["txid"] for c in owner_coins],
                         ["07" * 32, "08" * 32, "0a" * 32, "0b" * 32])

        # When the bond asset is not a fee asset, slashing only requires 2 atoms
        # (1 burned, 1 to the presenter; fee comes from a separate wallet coin).
        self.assertEqual(B.MIN_COIN_ATOMS, 2)
        non_fee_unspents = [
            {"txid": "11" * 32, "vout": 0, "scriptPubKey": bonded_spk,
             "amount": "0.00000001", "asset": "bb" * 32, "height": 1},
            {"txid": "12" * 32, "vout": 0, "scriptPubKey": bonded_spk,
             "amount": "0.00000002", "asset": "bb" * 32, "height": 1},
        ]
        got_nf = B.coins(self._mock_node(non_fee_unspents, rates={"aa" * 32: B.RATE_SCALE}),
                         self.bond, warn=lambda *_: None)
        self.assertEqual([(c["txid"], c["amount"]) for c in got_nf], [("12" * 32, 2)])

    def test_compose_slash_refuses_dust_and_foreign_coins(self):
        node = self._mock_node([], rates={"bb" * 32: B.RATE_SCALE})
        pay_to = "0014" + "44" * 20
        base_coin = {"txid": "aa" * 32, "vout": 0, "state": B.BONDED,
                     "asset": "bb" * 32, "script": self.bond.spk(B.BONDED)}
        with self.assertRaisesRegex(B.BondError, "does not pay the fee"):
            B.compose_slash(node, self.bond, dict(base_coin, amount=2000), pay_to)
        # Unburned half (1500) pays the fee (1400), leaving 100 atoms < 678 dust.
        with self.assertRaisesRegex(B.BondError, "below dust"):
            B.compose_slash(node, self.bond, dict(base_coin, amount=3000), pay_to)
        with self.assertRaisesRegex(B.BondError, "asset does not match"):
            B.compose_slash(node, self.bond, dict(base_coin, amount=100000, asset="cc" * 32), pay_to)
        ok = B.compose_slash(node, self.bond, dict(base_coin, amount=B.min_coin_atoms(B.RATE_SCALE)), pay_to)
        self.assertGreaterEqual(ok.tx.vout[1].amount, B.dust_atoms(B.RATE_SCALE))

    def test_from_record_and_non_strict_declared_reject_poison_lines(self):
        good = self.bond.declaration()
        other = B.Bond(KEY_B, "bb" * 32, B.notice_sequence(30 * 86400)).declaration()
        off_curve = dict(good, key="ff" * 32)
        off_curve.pop("bonded")
        off_curve.pop("noticed")
        with self.assertRaises(B.BondError):
            B.Bond.from_record(off_curve)
        with self.assertRaises(B.BondError):
            B.Bond.from_record(dict(good, notice=12345))
        records = [{"kind": "bond"}, off_curve, other, good, dict(good, bonded="5120" + "00" * 32)]
        with self.assertRaises(B.BondError):
            B.declared(records, KEY_A, strict=True)
        found = B.declared(records, KEY_A, strict=False)
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].same(self.bond))

    def test_bond_cli_status_and_post_ignore_poison_outputs(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import socket
        import threading

        bonded_spk = self.bond.spk(B.BONDED)
        sent_posts = []

        class RpcHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                m = req["method"]
                if m == "getblockhash":
                    res = "dd" * 32
                elif m == "getbestblockhash":
                    res = "ee" * 32
                elif m == "getblockheader":
                    res = {"mediantime": 1790000000}
                elif m == "getfeeexchangerates":
                    res = {"bb" * 32: B.RATE_SCALE}
                elif m == "dumpassetlabels":
                    res = {}
                elif m == "scantxoutset":
                    res = {"unspents": [
                        {"txid": "01" * 32, "vout": 0, "scriptPubKey": bonded_spk,
                         "amountcommitment": "09" + "11" * 32, "assetcommitment": "0a" + "22" * 32},
                        {"txid": "02" * 32, "vout": 0, "scriptPubKey": bonded_spk,
                         "amount": "999999.00000000", "asset": "ff" * 32},
                        {"txid": "03" * 32, "vout": 0, "scriptPubKey": bonded_spk,
                         "amount": "0.00000001", "asset": "bb" * 32},
                    ]}
                elif m == "getnewaddress":
                    res = "ert1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9f3c2z"
                elif m == "getaddressinfo":
                    res = {"unconfidential": "ert1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9f3c2z",
                           "scriptPubKey": "0014" + "11" * 20}
                elif m == "sendtoaddress":
                    sent_posts.append(req["params"])
                    res = "ab" * 32
                else:
                    res = {}
                body = json.dumps({"result": res, "error": None, "id": req["id"]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        srv = ThreadingHTTPServer(("127.0.0.1", port), RpcHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            cookie = os.path.join(self.dir, ".cookie")
            with open(cookie, "w") as f:
                f.write("u:p")
            bond_log = os.path.join(self.dir, "bond.log")
            with open(bond_log, "w") as f:
                f.write(json.dumps(self.bond.declaration()) + "\n")
            cfg_path = os.path.join(self.dir, "bond.json")
            with open(cfg_path, "w") as f:
                json.dump({"rpc": {"url": f"http://127.0.0.1:{port}", "cookie": cookie},
                           "wallet": "oracle-ops", "bond_log": bond_log}, f)
            tool = os.path.join(ROOT, "bin", "sequentia-oracle-bond")
            st = subprocess.run([sys.executable, tool, "--config", cfg_path, "status"],
                                capture_output=True, text=True, check=True)
            parsed = json.loads(st.stdout)
            self.assertEqual(parsed["bonds"][0]["bonded_atoms"], 0)
            self.assertEqual(parsed["bonds"][0]["coins"], [])
            # Dust `--amount` is refused before touching the wallet.
            dust_post = subprocess.run([sys.executable, tool, "--config", cfg_path, "post", "--amount", "0.00000001"],
                                       capture_output=True, text=True)
            self.assertNotEqual(dust_post.returncode, 0)
            self.assertIn("minimum spendable bond", dust_post.stderr)
            # Legitimate `post` succeeds despite poison outputs at the bond script.
            ok_post = subprocess.run([sys.executable, tool, "--config", cfg_path, "post", "--amount", "100"],
                                     capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(ok_post.stdout)["txid"], "ab" * 32)
            self.assertEqual(len(sent_posts), 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_bond_cli_notice_isolates_per_coin_errors(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import socket
        import threading

        bonded_spk = self.bond.spk(B.BONDED)
        genesis = "dd" * 32
        sig1 = B.sign_record(SEC_A, "notice", genesis, "11" * 32, 0)
        sig2 = B.sign_record(SEC_A, "notice", genesis, "22" * 32, 0)

        class RpcHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                m = req["method"]
                err = None
                if m == "getblockhash":
                    res = genesis
                elif m == "getbestblockhash":
                    res = "ee" * 32
                elif m == "getblockheader":
                    res = {"mediantime": 1790000000}
                elif m == "getfeeexchangerates":
                    res = {"bb" * 32: B.RATE_SCALE}
                elif m == "dumpassetlabels":
                    res = {}
                elif m == "scantxoutset":
                    res = {"unspents": [
                        {"txid": "11" * 32, "vout": 0, "scriptPubKey": bonded_spk,
                         "amount": "100.00000000", "asset": "bb" * 32, "height": 1},
                        {"txid": "22" * 32, "vout": 0, "scriptPubKey": bonded_spk,
                         "amount": "200.00000000", "asset": "bb" * 32, "height": 2},
                    ]}
                elif m == "listunspent":
                    res = [{"txid": "33" * 32, "vout": 0, "amount": "10.00000000",
                            "asset": "bb" * 32, "spendable": True, "scriptPubKey": "0014" + "44" * 20}]
                elif m == "getrawchangeaddress":
                    res = "ert1qchange"
                elif m == "getaddressinfo":
                    res = {"scriptPubKey": "0014" + "55" * 20}
                elif m == "signrawtransactionwithwallet":
                    tx = T.Tx.parse(req["params"][0])
                    tx.vin[1].witness = [b"\x30", b"\x02"]
                    res = {"hex": tx.hex(), "complete": True}
                elif m == "sendrawtransaction":
                    tx = T.Tx.parse(req["params"][0])
                    if tx.vin[0].txid == "11" * 32:
                        res, err = None, {"code": -25, "message": "bad-txns-inputs-missingorspent"}
                    else:
                        res = "cc" * 32
                else:
                    res = {}
                body = json.dumps({"result": res, "error": err, "id": req["id"]}).encode()
                self.send_response(200 if err is None else 500)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        srv = ThreadingHTTPServer(("127.0.0.1", port), RpcHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            cookie = os.path.join(self.dir, ".cookie2")
            with open(cookie, "w") as f:
                f.write("u:p")
            fake_seqc = os.path.join(self.dir, "fake-seqc")
            with open(fake_seqc, "w") as f:
                f.write("#!/usr/bin/env python3\nimport json\n"
                        f"print(json.dumps({{'cmr': {B.CMR!r}, 'executed': True, "
                        "'witness_hex': '00', 'program_hex': '01'}))\n")
            os.chmod(fake_seqc, 0o755)
            bond_log = os.path.join(self.dir, "bond2.log")
            with open(bond_log, "w") as f:
                for rec in (self.bond.declaration(), sig1, sig2):
                    f.write(json.dumps(rec) + "\n")
            cfg_path = os.path.join(self.dir, "bond2.json")
            with open(cfg_path, "w") as f:
                json.dump({"rpc": {"url": f"http://127.0.0.1:{port}", "cookie": cookie},
                           "wallet": "oracle-ops", "bond_log": bond_log, "seqc": fake_seqc}, f)
            tool = os.path.join(ROOT, "bin", "sequentia-oracle-bond")
            r = subprocess.run([sys.executable, tool, "--config", cfg_path, "notice"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            out = json.loads(r.stdout)
            self.assertEqual([x["coin"] for x in out["sent"]], ["22" * 32 + ":0"])
            self.assertEqual([x["coin"] for x in out["failed"]], ["11" * 32 + ":0"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_bond_cli_withdraw_handles_mid_run_withdrawable_at_failure_and_sub_slash_coin(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import socket
        import threading

        noticed_spk = self.bond.spk(B.NOTICED)
        dest_spk = "0014" + "77" * 20
        genesis = "dd" * 32
        # Coin 1 has only 1000 atoms (< 4156 slash floor) and a valid withdrawal signature.
        w_sig1 = B.sign_record(SEC_A, "withdraw", genesis, "11" * 32, 0, dest_spk)
        # Coin 2 fails inside `withdrawable_at` (`getblockhash` for height 19).
        # Coin 3 has no signature yet (`needs_signature` non-empty, must NOT mask Coin 2's failure with exit 3).

        class RpcHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                m = req["method"]
                err = None
                if m == "getblockhash":
                    h = req["params"][0]
                    if h == 0:
                        res = genesis
                    elif h == 19:
                        res, err = None, {"code": -1, "message": "pruned block header unavailable"}
                    else:
                        res = "aa" * 32
                elif m == "getbestblockhash":
                    res = "ee" * 32
                elif m == "getblockheader":
                    bhash = req["params"][0]
                    res = {"mediantime": 1800000000 if bhash == "ee" * 32 else 1790000000}
                elif m == "getfeeexchangerates":
                    res = {"bb" * 32: B.RATE_SCALE}
                elif m == "dumpassetlabels":
                    res = {}
                elif m == "scantxoutset":
                    res = {"unspents": [
                        {"txid": "11" * 32, "vout": 0, "scriptPubKey": noticed_spk,
                         "amount": "0.00001000", "asset": "bb" * 32, "height": 10},
                        {"txid": "22" * 32, "vout": 0, "scriptPubKey": noticed_spk,
                         "amount": "100.00000000", "asset": "bb" * 32, "height": 20},
                        {"txid": "33" * 32, "vout": 0, "scriptPubKey": noticed_spk,
                         "amount": "100.00000000", "asset": "bb" * 32, "height": 30},
                    ]}
                elif m == "listunspent":
                    res = [{"txid": "44" * 32, "vout": 0, "amount": "10.00000000",
                            "asset": "bb" * 32, "spendable": True, "scriptPubKey": "0014" + "44" * 20}]
                elif m == "getrawchangeaddress":
                    res = "ert1qchange"
                elif m == "getaddressinfo":
                    addr = req["params"][0]
                    res = {"scriptPubKey": dest_spk if addr == "ert1qdest" else "0014" + "55" * 20}
                elif m == "signrawtransactionwithwallet":
                    tx = T.Tx.parse(req["params"][0])
                    tx.vin[1].witness = [b"\x30", b"\x02"]
                    res = {"hex": tx.hex(), "complete": True}
                elif m == "sendrawtransaction":
                    res = "f9" * 32
                else:
                    res = {}
                body = json.dumps({"result": res, "error": err, "id": req["id"]}).encode()
                self.send_response(200 if err is None else 500)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        srv = ThreadingHTTPServer(("127.0.0.1", port), RpcHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            cookie = os.path.join(self.dir, ".cookie3")
            with open(cookie, "w") as f:
                f.write("u:p")
            fake_seqc = os.path.join(self.dir, "fake-seqc-w")
            with open(fake_seqc, "w") as f:
                f.write("#!/usr/bin/env python3\nimport json\n"
                        f"print(json.dumps({{'cmr': {B.CMR!r}, 'executed': True, "
                        "'witness_hex': '00', 'program_hex': '01'}))\n")
            os.chmod(fake_seqc, 0o755)
            bond_log = os.path.join(self.dir, "bond3.log")
            with open(bond_log, "w") as f:
                for rec in (self.bond.declaration(), w_sig1):
                    f.write(json.dumps(rec) + "\n")
            cfg_path = os.path.join(self.dir, "bond3.json")
            with open(cfg_path, "w") as f:
                json.dump({"rpc": {"url": f"http://127.0.0.1:{port}", "cookie": cookie},
                           "wallet": "oracle-ops", "bond_log": bond_log, "seqc": fake_seqc}, f)
            tool = os.path.join(ROOT, "bin", "sequentia-oracle-bond")
            r = subprocess.run([sys.executable, tool, "--config", cfg_path, "withdraw", "--to", "ert1qdest"],
                               capture_output=True, text=True)
            # Exit code 1 (never 3) when a coin failed, while preserving broadcast txid on stdout!
            self.assertEqual(r.returncode, 1, r.stderr)
            out = json.loads(r.stdout)
            self.assertEqual([(x["coin"], x["txid"]) for x in out["sent"]],
                             [("11" * 32 + ":0", "f9" * 32)])
            self.assertEqual([x["coin"] for x in out["failed"]], ["22" * 32 + ":0"])
            self.assertEqual(len(out["needs_signature"]), 1)
            self.assertIn("33" * 32 + ":0", out["needs_signature"][0])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
