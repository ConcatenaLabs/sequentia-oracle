#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license.
"""The watcher's rounds without a node: a record of an oracle's log is verified
once, however many rounds read it, so a round's cost follows what is new in the
log, not the log's length."""

import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from sequentia_oracle import watcher as W         # noqa: E402


class FakeNode:
    def __init__(self):
        self.calls = 0

    def __getattr__(self, name):
        def call(*a, **k):
            self.calls += 1
            raise AssertionError("no node call is expected while reading logs: %s" % name)
        return call


class VerifiesOnce(unittest.TestCase):
    def test_a_record_is_verified_once(self):
        d = tempfile.mkdtemp()
        log = os.path.join(d, "attestations.log")
        with open(log, "w") as f:
            for i in range(200):
                f.write(json.dumps({"message": "%064x" % i, "signature": "%0128x" % i}) + "\n")
        node = FakeNode()
        w = W.Watcher({"state": os.path.join(d, "state.json")}, node=node)
        oracle = {"key": "11" * 32, "logs": [log], "name": "o"}
        calls = []
        real = W.signed_by
        W.signed_by = lambda key, rec: calls.append(rec) or real(key, rec)
        try:
            w.read(oracle)
            self.assertEqual(len(calls), 200, "the first round verifies every record")
            w.read(oracle)
            self.assertEqual(len(calls), 200, "a second round verifies nothing again")
            with open(log, "a") as f:
                for i in range(200, 202):
                    f.write(json.dumps({"message": "%064x" % i, "signature": "%0128x" % i}) + "\n")
            w.read(oracle)
            self.assertEqual(len(calls), 202, "a round verifies only what is new")
            # another oracle's key over the same log is its own check
            w.read(dict(oracle, key="22" * 32))
            self.assertEqual(len(calls), 404)
        finally:
            W.signed_by = real
        self.assertEqual(node.calls, 0)


class Restarts(unittest.TestCase):
    """A restart verifies nothing an earlier run indexed, and a round that changes
    nothing writes nothing."""

    def test_a_restart_verifies_only_what_is_new(self):
        import test_bond as TB
        d = tempfile.mkdtemp()
        log = os.path.join(d, "attestations.log")
        t = 1790000000
        with open(log, "w") as f:
            for i in range(20):
                f.write(json.dumps(TB.att(TB.SEC_A, 300 + i, t + 60 * i)) + "\n")
        oracle = {"key": TB.KEY_A.hex(), "logs": [log], "name": "o"}
        state = os.path.join(d, "state.json")
        calls = []
        real = W.signed_by
        W.signed_by = lambda key, rec: calls.append(rec) or real(key, rec)
        try:
            w = W.Watcher({"state": state, "retain_days": 100000}, node=FakeNode())
            w.read(oracle); w.save()
            self.assertEqual(len(calls), 20, "the first run verifies every record")
            seen = sum(len(v) for v in w.state["seen"][oracle["key"]].values())
            self.assertEqual(seen, 20)
            mtime = os.stat(state).st_mtime_ns
            w.read(oracle); w.save()
            self.assertEqual(os.stat(state).st_mtime_ns, mtime, "a round that changes nothing writes nothing")
            w2 = W.Watcher({"state": state, "retain_days": 100000}, node=FakeNode())   # a restart
            with open(log, "a") as f:
                f.write(json.dumps(TB.att(TB.SEC_A, 999, t + 60 * 20)) + "\n")
            w2.read(oracle)
            self.assertEqual(len(calls), 21, "after a restart only the new record is verified")
        finally:
            W.signed_by = real


class WatcherHardening(unittest.TestCase):
    """Persisted bond declarations, bounded HTTP fetches, and per-oracle /
    per-coin slashing isolation."""

    def setUp(self):
        import shutil
        self._shutil = shutil
        self.dir = tempfile.mkdtemp(prefix="seqwatch-")

    def tearDown(self):
        self._shutil.rmtree(self.dir)

    def test_fetch_enforces_byte_limit_timeout_redirect_and_container_shape(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import socket
        import threading
        import time

        mode = {"kind": "ok"}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                k = mode["kind"]
                if k == "oversize":
                    body = b"[" + b" " * 2048 + b"]"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif k == "exact":
                    body = b"[]" + b" " * 100
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif k == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:1/secret")
                    self.end_headers()
                elif k == "stall":
                    time.sleep(0.4)
                elif k == "drip":
                    body = b'[{"a": 1}]\n' * 20
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    for b in body[:40]:
                        try:
                            self.wfile.write(bytes([b]))
                            self.wfile.flush()
                        except OSError:
                            return
                        time.sleep(0.05)
                elif k == "bad_container":
                    body = b'{"attestations": null}'
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = b'[{"a": 1}]'
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{port}/log"
        try:
            self.assertEqual(W.fetch(url, timeout=2, max_bytes=1024), [{"a": 1}])
            mode["kind"] = "exact"
            self.assertEqual(W.fetch(url, timeout=2, max_bytes=102), [])
            mode["kind"] = "oversize"
            with self.assertRaisesRegex(ValueError, "more than 1024 bytes"):
                W.fetch(url, timeout=2, max_bytes=1024, tail=False)
            with self.assertRaisesRegex(ValueError, "more than 1024 bytes"):
                W.fetch(url, timeout=2, max_bytes=1024, tail=True)
            mode["kind"] = "redirect"
            with self.assertRaisesRegex(ValueError, "redirected"):
                W.fetch(url, timeout=2, max_bytes=1024)
            mode["kind"] = "stall"
            with self.assertRaises(OSError):
                W.fetch(url, timeout=0.1, max_bytes=1024)
            # Slow-drip response body (each byte 0.05s < 0.22s timeout, total 2.0s > 0.22s)
            # must be cut off by the overall monotonic fetch deadline.
            mode["kind"] = "drip"
            t_start = time.monotonic()
            with self.assertRaises(OSError):
                W.fetch(url, timeout=0.22, max_bytes=1024)
            self.assertLess(time.monotonic() - t_start, 0.65)

            # Slow-drip response HEADERS (1 byte every 0.15s < 0.5s per-read timeout,
            # total 4.5s > 0.5s) must ALSO be cut off within ~0.5s (< 1.0s)!
            hdr_sock = socket.socket()
            hdr_sock.bind(("127.0.0.1", 0))
            hdr_sock.listen(1)
            hdr_port = hdr_sock.getsockname()[1]

            def drip_headers():
                try:
                    conn, _ = hdr_sock.accept()
                except OSError:
                    return
                with conn:
                    try:
                        conn.recv(1024)
                        payload = b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 30 + b"\r\n\r\n[]"
                        for b in payload:
                            conn.sendall(bytes([b]))
                            time.sleep(0.15)
                    except OSError:
                        return

            t_hdr = threading.Thread(target=drip_headers, daemon=True)
            t_hdr.start()
            try:
                t_start = time.monotonic()
                with self.assertRaises(TimeoutError):
                    W.fetch(f"http://127.0.0.1:{hdr_port}/slow-hdr", timeout=0.5, max_bytes=1024)
                self.assertLess(time.monotonic() - t_start, 1.0)
            finally:
                hdr_sock.close()
            mode["kind"] = "bad_container"
            self.assertEqual(W.fetch(url, timeout=2, max_bytes=1024), [])
            for bad_timeout in (0, -1, float("nan"), float("inf"), float("-inf"), True, False):
                with self.assertRaises(ValueError):
                    W.fetch(url, timeout=bad_timeout)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_persisted_bonds_defeat_empty_or_failing_bond_log_and_isolate_coins_and_oracles(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import socket
        import threading
        import test_bond as TB
        from sequentia_oracle import bond as B
        from sequentia_oracle import rpc as R

        bond_a = B.Bond(TB.KEY_A, "bb" * 32, B.notice_sequence(30 * 86400))
        bond_b = B.Bond(TB.KEY_B, "bb" * 32, B.notice_sequence(30 * 86400))
        t = 1790000000
        http_state = {
            "a_bond": json.dumps(bond_a.declaration()).encode(),
            "a_status": 200,
            "a_log": (json.dumps(TB.att(TB.SEC_A, 300, t)) + "\n").encode(),
            "b_bond": json.dumps(bond_b.declaration()).encode(),
            "b_log": (json.dumps(TB.att(TB.SEC_B, 500, t)) + "\n"
                      + json.dumps(TB.att(TB.SEC_B, 550, t)) + "\n").encode(),
        }

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/a/bond":
                    code, body = http_state["a_status"], http_state["a_bond"]
                elif self.path == "/a/log":
                    code, body = 200, http_state["a_log"]
                elif self.path == "/b/bond":
                    code, body = 200, http_state["b_bond"]
                else:
                    code, body = 200, http_state["b_log"]
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        # Fake seqc script that returns a valid execution stub matching B.CMR.
        fake_seqc = os.path.join(self.dir, "fake-seqc")
        with open(fake_seqc, "w") as f:
            f.write("#!/usr/bin/env python3\nimport json, sys\n"
                    f"print(json.dumps({{'cmr': {B.CMR!r}, 'executed': True, "
                    "'witness_hex': '00', 'program_hex': '01'}))\n")
        os.chmod(fake_seqc, 0o755)

        broadcast = []

        class SlashNode:
            def call(self_n, method, *params, wallet=True, **named):
                if method == "getblockhash":
                    return "dd" * 32
                if method == "getfeeexchangerates":
                    return {"bb" * 32: B.RATE_SCALE}
                if method == "dumpassetlabels":
                    return {}
                if method == "getaddressinfo":
                    return {"scriptPubKey": "0014" + "55" * 20}
                if method == "scantxoutset":
                    descs = " ".join(d["desc"] for d in params[1])
                    if bond_a.spk(B.BONDED) in descs:
                        return {"unspents": [
                            # Confidential poison output
                            {"txid": "c0" * 32, "vout": 0, "scriptPubKey": bond_a.spk(B.BONDED),
                             "amountcommitment": "09" + "11" * 32},
                            # Foreign asset poison output
                            {"txid": "f0" * 32, "vout": 0, "scriptPubKey": bond_a.spk(B.BONDED),
                             "amount": "9999.00000000", "asset": "aa" * 32},
                            # Dust poison output
                            {"txid": "d0" * 32, "vout": 0, "scriptPubKey": bond_a.spk(B.BONDED),
                             "amount": "0.00000001", "asset": "bb" * 32},
                            # Smaller legitimate coin (200 units)
                            {"txid": "a2" * 32, "vout": 0, "scriptPubKey": bond_a.spk(B.BONDED),
                             "amount": "200.00000000", "asset": "bb" * 32, "height": 5},
                            # Largest coin (500 units) -- simulate mempool spend failure on this one!
                            {"txid": "a1" * 32, "vout": 0, "scriptPubKey": bond_a.spk(B.BONDED),
                             "amount": "500.00000000", "asset": "bb" * 32, "height": 4},
                        ]}
                    if bond_b.spk(B.BONDED) in descs:
                        return {"unspents": [
                            {"txid": "b1" * 32, "vout": 0, "scriptPubKey": bond_b.spk(B.BONDED),
                             "amount": "300.00000000", "asset": "bb" * 32, "height": 6},
                        ]}
                    return {"unspents": []}
                if method == "sendrawtransaction":
                    raw_hex = params[0]
                    # Reject coin a1 (largest) to verify per-coin isolation still slashes a2!
                    if ("a1" * 32) in bytes.fromhex(raw_hex)[::-1].hex():
                        raise R.RPCError("sendrawtransaction", "bad-txns-inputs-missingorspent")
                    txid = f"{len(broadcast) + 1:064x}"
                    broadcast.append(txid)
                    return txid
                raise AssertionError(f"unexpected {method}")

            def getaddressinfo(self_n, addr):
                return self_n.call("getaddressinfo", addr)

            def sendrawtransaction(self_n, raw):
                return self_n.call("sendrawtransaction", raw)

        state_path = os.path.join(self.dir, "state.json")
        cfg_round1 = {
            "state": state_path, "pay_to": "ert1qtest", "seqc": fake_seqc, "timeout": 2,
            "retain_days": 100000,
            "oracles": [
                {"name": "oracle-a", "key": TB.KEY_A.hex(),
                 "logs": [f"http://127.0.0.1:{port}/a/log"],
                 "bond_log": f"http://127.0.0.1:{port}/a/bond"},
            ],
        }
        try:
            # Round 1: Oracle A is honest; watcher discovers and persists A's bond declaration.
            w1 = W.Watcher(cfg_round1, node=SlashNode())
            self.assertEqual(w1.round(), [])
            with open(state_path) as f:
                saved = json.load(f)
            self.assertEqual(len(saved["bonds"][TB.KEY_A.hex()]), 1)

            # Round 2 (after restart): Oracle A equivocates AND serves `[]` (then HTTP 500 / oversize)
            # on its bond_log, while Oracle B also equivocates.
            http_state["a_bond"] = b"[]"
            http_state["a_log"] = (json.dumps(TB.att(TB.SEC_A, 300, t)) + "\n"
                                   + json.dumps(TB.att(TB.SEC_A, 250, t)) + "\n").encode()
            cfg_round2 = dict(cfg_round1, oracles=cfg_round1["oracles"] + [
                {"name": "oracle-broken", "key": "00" * 31 + "01",
                 "logs": [f"http://127.0.0.1:{port}/a/bond"],
                 "bond_log": f"http://127.0.0.1:{port}/a/bond"},
                {"name": "oracle-b", "key": TB.KEY_B.hex(),
                 "logs": [f"http://127.0.0.1:{port}/b/log"],
                 "bond_log": f"http://127.0.0.1:{port}/b/bond"},
            ])
            w2 = W.Watcher(cfg_round2, node=SlashNode())
            slashed = w2.round()
            # Coin a1 failed RPC broadcast, but coin a2 of Oracle A AND coin b1 of Oracle B were both slashed!
            self.assertEqual([(s["oracle"], s["coin"]) for s in slashed],
                             [(TB.KEY_A.hex(), "a2" * 32 + ":0"),
                              (TB.KEY_B.hex(), "b1" * 32 + ":0")])

            # Even if Oracle A later serves HTTP 500 on bond_log, persisted bond remains intact.
            http_state["a_status"] = 500
            self.assertEqual(len(w2.bonds(cfg_round1["oracles"][0])), 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_pinned_bonds_in_watcher_config(self):
        import test_bond as TB
        from sequentia_oracle import bond as B

        cookie = os.path.join(self.dir, ".cookie")
        with open(cookie, "w") as f:
            f.write("u:p")
        cfg_path = os.path.join(self.dir, "watcher.json")
        base_cfg = {
            "rpc": {"url": "http://127.0.0.1:18200", "cookie": cookie},
            "wallet": "watcher",
            "state": os.path.join(self.dir, "state.json"),
            "oracles": [{
                "name": "pinned",
                "key": TB.KEY_A.hex(),
                "logs": [os.path.join(self.dir, "empty.log")],
                "bonds": [{"asset": "bb" * 32, "notice": 30 * 86400}],
            }],
        }
        with open(cfg_path, "w") as f:
            json.dump(base_cfg, f)
        loaded = W.load_config(cfg_path)
        w = W.Watcher(loaded, node=FakeNode())
        bonds = w.bonds(loaded["oracles"][0])
        self.assertEqual(len(bonds), 1)
        self.assertTrue(bonds[0].same(B.Bond(TB.KEY_A, "bb" * 32, B.notice_sequence(30 * 86400))))

        # Non-positive and non-finite timeouts are refused.
        for bad_t in (0, -5, True):
            with open(cfg_path, "w") as f:
                json.dump(dict(base_cfg, timeout=bad_t), f)
            with self.assertRaises(SystemExit):
                W.load_config(cfg_path)
        for non_finite in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(SystemExit):
                W.Watcher(dict(base_cfg, timeout=non_finite), node=FakeNode())

    def test_large_log_over_max_bytes_streams_tail_and_slashes_conflict(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import socket
        import threading
        import test_bond as TB
        from sequentia_oracle import bond as B

        bond_a = B.Bond(TB.KEY_A, "bb" * 32, B.notice_sequence(30 * 86400))
        t = 1790000000
        filler_line = (json.dumps(TB.att(TB.SEC_A, 300, t - 60)) + "\n").encode()
        repeats = (W.MAX_BYTES // len(filler_line)) + 600
        conflict_tail = (json.dumps(TB.att(TB.SEC_A, 300, t)) + "\n"
                         + json.dumps(TB.att(TB.SEC_A, 240, t)) + "\n").encode()
        big_log = filler_line * repeats + conflict_tail
        self.assertGreater(len(big_log), W.MAX_BYTES + 200_000)
        bond_body = (json.dumps(bond_a.declaration()) + "\n").encode()
        serve_mode = {"range": False}

        class BigLogHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/bond":
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(bond_body)))
                    self.end_headers()
                    self.wfile.write(bond_body)
                    return
                rng = self.headers.get("Range", "")
                if serve_mode["range"] and rng.startswith("bytes=-"):
                    n = int(rng.split("-", 1)[1])
                    start = max(0, len(big_log) - n)
                    part = big_log[start:]
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes {start}-{len(big_log) - 1}/{len(big_log)}")
                    self.send_header("Content-Length", str(len(part)))
                    self.end_headers()
                    self.wfile.write(part)
                    return
                # Server ignores Range and streams full > 8 MiB payload as 200 OK.
                self.send_response(200)
                self.send_header("Content-Length", str(len(big_log)))
                self.end_headers()
                self.wfile.write(big_log)

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        srv = ThreadingHTTPServer(("127.0.0.1", port), BigLogHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        fake_seqc = os.path.join(self.dir, "fake-seqc-big")
        with open(fake_seqc, "w") as f:
            f.write("#!/usr/bin/env python3\nimport json\n"
                    f"print(json.dumps({{'cmr': {B.CMR!r}, 'executed': True, "
                    "'witness_hex': '00', 'program_hex': '01'}))\n")
        os.chmod(fake_seqc, 0o755)

        class OneCoinNode:
            def call(self_n, method, *params, wallet=True, **named):
                if method == "getblockhash":
                    return "dd" * 32
                if method == "getfeeexchangerates":
                    return {"bb" * 32: B.RATE_SCALE}
                if method == "dumpassetlabels":
                    return {}
                if method == "getaddressinfo":
                    return {"scriptPubKey": "0014" + "55" * 20}
                if method == "scantxoutset":
                    return {"unspents": [{
                        "txid": "a9" * 32, "vout": 0, "scriptPubKey": bond_a.spk(B.BONDED),
                        "amount": "500.00000000", "asset": "bb" * 32, "height": 4,
                    }]}
                if method == "sendrawtransaction":
                    return "f1" * 32
                raise AssertionError(f"unexpected {method}")

            def getaddressinfo(self_n, addr):
                return self_n.call("getaddressinfo", addr)

            def sendrawtransaction(self_n, raw):
                return self_n.call("sendrawtransaction", raw)

        try:
            for idx, use_range in enumerate((False, True)):
                serve_mode["range"] = use_range
                w = W.Watcher({
                    "state": os.path.join(self.dir, f"big-state-{idx}.json"),
                    "pay_to": "ert1qtest", "seqc": fake_seqc, "timeout": 10,
                    "retain_days": 100000,
                    "oracles": [{
                        "name": "big-oracle", "key": TB.KEY_A.hex(),
                        "logs": [f"http://127.0.0.1:{port}/log"],
                        "bond_log": f"http://127.0.0.1:{port}/bond",
                    }],
                }, node=OneCoinNode())
                slashed = w.round()
                self.assertEqual(len(slashed), 1, f"use_range={use_range}")
                self.assertEqual(slashed[0]["coin"], "a9" * 32 + ":0")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_bond_declaration_cap_preserves_pinned_newest_and_live_funded_bonds(self):
        import io
        import contextlib
        import test_bond as TB
        from sequentia_oracle import bond as B

        junk = [B.Bond(TB.KEY_A, f"{i + 1:064x}", B.notice_sequence(7 * 86400))
                for i in range(W.MAX_BONDS_PER_ORACLE)]
        real_unpinned = B.Bond(TB.KEY_A, "bb" * 32, B.notice_sequence(30 * 86400))
        real_pinned = B.Bond(TB.KEY_A, "cc" * 32, B.notice_sequence(60 * 86400))

        # 1) 32 junk declarations followed by 1 real bond (unpinned + pinned).
        bond_log = os.path.join(self.dir, "flood-bond.log")
        with open(bond_log, "w") as f:
            for b in junk + [real_unpinned]:
                f.write(json.dumps(b.declaration()) + "\n")

        class FundedNode:
            def call(self_n, method, *params, wallet=True, **named):
                if method == "getfeeexchangerates":
                    return {"bb" * 32: B.RATE_SCALE, "cc" * 32: B.RATE_SCALE}
                if method == "dumpassetlabels":
                    return {}
                if method == "scantxoutset":
                    descs = " ".join(d["desc"] for d in params[1])
                    if real_unpinned.spk(B.BONDED) in descs:
                        return {"unspents": [{
                            "txid": "ab" * 32, "vout": 0,
                            "scriptPubKey": real_unpinned.spk(B.BONDED),
                            "amount": "100.00000000", "asset": "bb" * 32, "height": 1,
                        }]}
                    return {"unspents": []}
                raise AssertionError(f"unexpected {method}")

        oracle_cfg = {
            "name": "flood-oracle", "key": TB.KEY_A.hex(),
            "logs": [os.path.join(self.dir, "empty.log")],
            "bond_log": bond_log,
            "bonds": [{"asset": "cc" * 32, "notice": 60 * 86400}],
        }
        w = W.Watcher({"state": os.path.join(self.dir, "flood-state.json")}, node=FundedNode())
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            found = w.bonds(oracle_cfg)
        self.assertIn("warning:", err_buf.getvalue())
        self.assertIn("dropped", err_buf.getvalue())
        # Pinned bond is unconditionally preserved, plus MAX_BONDS_PER_ORACLE unpinned including real_unpinned!
        self.assertEqual(len(found), 1 + W.MAX_BONDS_PER_ORACLE)
        self.assertTrue(any(b.same(real_pinned) for b in found))
        self.assertTrue(any(b.same(real_unpinned) for b in found))
        self.assertFalse(any(b.same(junk[0]) for b in found))

        # 2) Even if 32 NEW declarations arrive AFTER real_unpinned (100 units) was stored --
        # even when every one of those 32 new junk non-fee bonds is funded with 2 atoms on chain! --
        # real_unpinned's larger live atom balance keeps it ahead of all 2-atom spam!
        funded_spam = [B.Bond(TB.KEY_A, f"{i + 100:064x}", B.notice_sequence(7 * 86400))
                       for i in range(W.MAX_BONDS_PER_ORACLE)]
        spam_by_spk = {b.spk(B.BONDED): b.asset for b in funded_spam}

        class SpamFundedNode:
            def call(self_n, method, *params, wallet=True, **named):
                if method == "getfeeexchangerates":
                    return {"bb" * 32: B.RATE_SCALE, "cc" * 32: B.RATE_SCALE}
                if method == "dumpassetlabels":
                    return {}
                if method == "scantxoutset":
                    descs = " ".join(d["desc"] for d in params[1])
                    if real_unpinned.spk(B.BONDED) in descs:
                        return {"unspents": [{
                            "txid": "ab" * 32, "vout": 0,
                            "scriptPubKey": real_unpinned.spk(B.BONDED),
                            "amount": "100.00000000", "asset": "bb" * 32, "height": 1,
                        }]}
                    for spk, asset in spam_by_spk.items():
                        if spk in descs:
                            return {"unspents": [{
                                "txid": "cd" * 32, "vout": 0,
                                "scriptPubKey": spk,
                                "amount": "0.00000002", "asset": asset, "height": 2,
                            }]}
                    return {"unspents": []}
                raise AssertionError(f"unexpected {method}")

        w.node = SpamFundedNode()
        with open(bond_log, "w") as f:
            for b in funded_spam:
                f.write(json.dumps(b.declaration()) + "\n")
        err_buf2 = io.StringIO()
        with contextlib.redirect_stderr(err_buf2):
            found2 = w.bonds({k: v for k, v in oracle_cfg.items() if k != "bonds"})
        self.assertEqual(len(found2), W.MAX_BONDS_PER_ORACLE)
        self.assertTrue(any(b.same(real_unpinned) for b in found2))
        # The newest 2-atom spam declaration was dropped rather than the older 100-unit real bond.
        self.assertFalse(any(b.same(funded_spam[-1]) for b in found2))
        self.assertIn("dropped", err_buf2.getvalue())


if __name__ == "__main__":
    unittest.main()
